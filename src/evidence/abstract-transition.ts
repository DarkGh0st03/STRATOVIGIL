// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Checking supplied abstract transitions (M4a).
 *
 * A transition is a caller's claim. This module checks it and never makes
 * one: it does not propose, search, order or chain transitions, holds no
 * catalog of operations and infers no effect.
 *
 * - The pre-state is a request of a validated variable environment, with the
 *   overlay of that request, supplied by the caller and validated by its
 *   module.
 * - An effect that is known to exist and not identified, or of a kind this
 *   version does not support, stops the check with an explicit outcome and no
 *   post-state: nothing is guessed in its place.
 * - A value comes only from a variable in force at the request that has a
 *   value (determined, chosen or conditioned). A transition never makes a
 *   choice or adds a condition; otherwise the outcome is `value-undetermined`.
 * - The write set must be exactly the writes the effects give, on the pre
 *   overlay: nothing else is written (frame), nothing is left out.
 * - `applyWriteSet`, the one interpreter of write sets, gives the post-state,
 *   which must have the claimed digest.
 *
 * Pure: the environment, the support and other transitions are not changed.
 * See docs/phase-08/m4a/ABSTRACT_TRANSITION_MODEL.md.
 */
import {
  ABSTRACT_TRANSITION_CONTRACT_VERSION,
  ABSTRACT_TRANSITION_LIMITS,
  ABSTRACT_TRANSITION_SCHEMA,
  AbstractTransition,
  OtherEffect,
  RemoveEffect,
  SetEffect,
  UnidentifiedEffect,
  type AbstractTransitionIssue,
  type AbstractTransitionIssueCode,
  type DomainMember,
  type SlotRef,
  type SlotWrite,
  type StateOverlay,
  type SubjectReading,
  type VariableEnvironment,
} from '../domain/index.js';
import { canonicalBytes, decodeJson, type JsonLimits } from '../foundation/index.js';
import { applyWriteSet, isValidatedStateOverlay, viewSlot } from './overlay.js';
import { isValidatedEvidenceState } from './state.js';
import { isValidatedVariableEnvironment, listRequests, readSubject, viewVariable, type EnvironmentSupport } from './variable-environment.js';

const L = ABSTRACT_TRANSITION_LIMITS;

export type TransitionOutcome =
  /** Every effect is identified, supported and has a value; the write set gives the claimed post-state. */
  | { readonly outcome: 'applied'; readonly transitionId: string; readonly post: StateOverlay; readonly writes: number; readonly variablesRead: readonly string[] }
  /** At least one effect is not identified. No post-state; the other effects are not checked. */
  | { readonly outcome: 'unknown-effect'; readonly transitionId: string; readonly unidentified: readonly string[]; readonly unsupported: readonly string[] }
  /** At least one effect has a kind this version does not support. No post-state. */
  | { readonly outcome: 'unsupported-effect'; readonly transitionId: string; readonly unsupported: readonly string[] }
  /** At least one value depends on a variable without a value at the request. No post-state. */
  | { readonly outcome: 'value-undetermined'; readonly transitionId: string; readonly undetermined: readonly { readonly effectId: string; readonly variableId: string; readonly status: SubjectReading['status']; readonly unknownReason: SubjectReading['unknownReason'] }[] };

export type TransitionResult = { readonly ok: true; readonly value: TransitionOutcome } | { readonly ok: false; readonly issues: readonly AbstractTransitionIssue[] };

export interface TransitionContext {
  readonly environment: VariableEnvironment;
  readonly support: EnvironmentSupport;
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

class Issues {
  readonly list: AbstractTransitionIssue[] = [];
  add(code: AbstractTransitionIssueCode, pointer: string, message: string): void {
    if (this.list.length < L.maxIssues) this.list.push({ code, pointer: pointer.slice(0, 512), message: message.slice(0, 1024) });
  }
}

const refuse = (code: AbstractTransitionIssueCode, pointer: string, message: string): TransitionResult => ({ ok: false, issues: [{ code, pointer, message: message.slice(0, 1024) }] });
const done = (outcome: TransitionOutcome): TransitionResult => ({ ok: true, value: deepFreeze(outcome) });
const pointerOf = (path: readonly PropertyKey[]): string => path.map((p) => `/${String(p).replace(/~/g, '~0').replace(/\//g, '~1')}`).join('');

/** Canonical text of a JSON value; null for a value that has none (NaN, a function, a cycle). */
function textOf(value: unknown): string | null {
  const b = canonicalBytes(value);
  return b.ok ? new TextDecoder().decode(b.value) : null;
}

/** Canonical text of a value the schemas have already parsed. */
function keyOf(value: unknown): string {
  const k = textOf(value);
  if (k === null) throw new Error('abstract transition: a parsed value is not canonicalizable');
  return k;
}

const HAS_VALUE: readonly SubjectReading['status'][] = ['determined', 'chosen', 'conditioned'];

type Effect = { readonly kind: 'set'; readonly e: SetEffect } | { readonly kind: 'remove'; readonly e: RemoveEffect } | { readonly kind: 'unidentified'; readonly e: UnidentifiedEffect } | { readonly kind: 'other'; readonly effectId: string };

function effectOf(value: unknown, pointer: string, issues: Issues): Effect | null {
  const kind = typeof value === 'object' && value !== null ? (value as Record<string, unknown>)['kind'] : undefined;
  const schema = kind === 'set' ? SetEffect : kind === 'remove' ? RemoveEffect : kind === 'unidentified' ? UnidentifiedEffect : OtherEffect;
  const parsed = schema.safeParse(value);
  if (!parsed.success) {
    for (const i of parsed.error.issues.slice(0, 4)) issues.add('malformed', `${pointer}${pointerOf(i.path)}`, i.message);
    return null;
  }
  const v = parsed.data;
  if (v.kind === 'set') return { kind: 'set', e: v as SetEffect };
  if (v.kind === 'remove') return { kind: 'remove', e: v as RemoveEffect };
  if (v.kind === 'unidentified') return { kind: 'unidentified', e: v as UnidentifiedEffect };
  return { kind: 'other', effectId: v.effectId };
}

/** The write an effect gives, from the value read. */
function writeOf(target: SlotRef, value: DomainMember | null): SlotWrite {
  return value === null || value.kind === 'absent' ? { op: 'remove', slot: target } : { op: 'put', slot: target, value: value.value };
}

/**
 * Checks a supplied transition against a validated environment and its
 * support. Effects stop the check in this order: unidentified, unsupported,
 * then values without a value; only a transition with none of them is
 * applied.
 */
export function checkAbstractTransition(value: unknown, context: TransitionContext): TransitionResult {
  // 1. Form and version.
  const schema = typeof value === 'object' && value !== null ? (value as Record<string, unknown>)['schema'] : undefined;
  const family = ABSTRACT_TRANSITION_SCHEMA.slice(0, ABSTRACT_TRANSITION_SCHEMA.lastIndexOf('/') + 1);
  if (typeof schema === 'string' && schema !== ABSTRACT_TRANSITION_SCHEMA && schema.startsWith(family)) return refuse('unsupported-version', '/schema', `${schema.slice(0, 80)} is not supported (supported: ${ABSTRACT_TRANSITION_SCHEMA})`);
  const contract = typeof value === 'object' && value !== null ? (value as Record<string, unknown>)['contractVersion'] : undefined;
  if (schema === ABSTRACT_TRANSITION_SCHEMA && typeof contract === 'string' && contract !== ABSTRACT_TRANSITION_CONTRACT_VERSION) return refuse('unsupported-version', '/contractVersion', `contract version ${contract.slice(0, 80)} is not supported (supported: ${ABSTRACT_TRANSITION_CONTRACT_VERSION})`);
  const effectsField = typeof value === 'object' && value !== null ? (value as Record<string, unknown>)['effects'] : undefined;
  if (Array.isArray(effectsField) && effectsField.length > L.maxEffects) return refuse('bounds', '/effects', `${String(effectsField.length)} effects; at most ${String(L.maxEffects)}`);
  const parsed = AbstractTransition.safeParse(value);
  if (!parsed.success) return { ok: false, issues: parsed.error.issues.slice(0, L.maxIssues).map((i) => ({ code: 'malformed' as const, pointer: pointerOf(i.path).slice(0, 512), message: i.message.slice(0, 1024) })) };
  const t = parsed.data;
  const issues = new Issues();
  const effects: Effect[] = [];
  const ids = new Set<string>();
  for (const [i, raw] of t.effects.entries()) {
    const e = effectOf(raw, `/effects/${String(i)}`, issues);
    if (e === null) continue;
    const id = e.kind === 'other' ? e.effectId : e.e.effectId;
    if (ids.has(id)) issues.add('duplicate-effect', `/effects/${String(i)}/effectId`, `effect ${id} is named twice`);
    ids.add(id);
    effects.push(e);
  }
  if (issues.list.length > 0) return { ok: false, issues: issues.list };

  // 2. Pre-state.
  const { environment: env, support } = context;
  if (!isValidatedVariableEnvironment(env)) return refuse('unvalidated-support', '/context/environment', 'the environment was not built or validated by the variable-environment module');
  if (!isValidatedEvidenceState(support.state) || support.state.stateDigest !== env.root.base.stateDigest) return refuse('unvalidated-support', '/context/support/state', 'the evidence state is not validated or not the base of the environment');
  if (env.environmentDigest !== t.pre.environmentDigest) return refuse('pre-mismatch', '/pre/environmentDigest', 'the environment is not the claimed one');
  const requests = listRequests(env);
  if (!requests.ok) return refuse('unvalidated-support', '/context/environment', requests.issues[0]?.message ?? '');
  const request = requests.value.find((r) => r.request === t.pre.request);
  if (request === undefined) return refuse('request-unknown', '/pre/request', 'no such request in the environment');
  const o = request.overlay;
  if (o.overlayDigest !== t.pre.overlay.overlayDigest || o.parent !== t.pre.overlay.parent || o.generation !== t.pre.overlay.generation) return refuse('pre-mismatch', '/pre/overlay', 'the claimed overlay is not the overlay of the request');
  const pre = support.overlays.find((x): x is StateOverlay => isValidatedStateOverlay(x) && x.overlayDigest === o.overlayDigest);
  if (pre === undefined) return refuse('support-missing', '/context/support/overlays', 'the overlay of the request is not supplied, or not validated by the overlay module');
  if (pre.base.stateDigest !== support.state.stateDigest) return refuse('unvalidated-support', '/context/support/overlays', 'the overlay of the request is on another evidence state');

  // 3. Unidentified and unsupported effects: explicit outcomes, nothing guessed.
  const unidentified = effects.flatMap((e) => (e.kind === 'unidentified' ? [e.e.effectId] : []));
  const unsupported = effects.flatMap((e) => (e.kind === 'other' ? [e.effectId] : []));
  const noPost = (): TransitionResult | null => (t.writeSet !== null || t.post !== null ? refuse('post-mismatch', '/post', 'a post-state is claimed for a transition that has none') : null);
  if (unidentified.length > 0) return noPost() ?? done({ outcome: 'unknown-effect', transitionId: t.transitionId, unidentified, unsupported });
  if (unsupported.length > 0) return noPost() ?? done({ outcome: 'unsupported-effect', transitionId: t.transitionId, unsupported });

  // 4. Targets.
  const changes = effects.filter((e): e is Extract<Effect, { kind: 'set' | 'remove' }> => e.kind === 'set' || e.kind === 'remove');
  const targets = new Map<string, number>();
  for (const [i, e] of changes.entries()) {
    const k = keyOf(e.e.target);
    if (targets.has(k)) issues.add('duplicate-target', `/effects/${String(i)}/target`, `effect ${e.e.effectId} names a target of another effect`);
    targets.set(k, i);
    const s = viewSlot(pre, support.state, e.e.target);
    if (!s.ok) issues.add('target-unknown', `/effects/${String(i)}/target`, `not a slot of the pre-state overlay: ${s.issues[0]?.message ?? ''}`);
  }
  if (issues.list.length > 0) return { ok: false, issues: issues.list };

  // 5. Values, from variables in force at the request.
  const values = new Map<string, DomainMember | null>();
  const undetermined: { effectId: string; variableId: string; status: SubjectReading['status']; unknownReason: SubjectReading['unknownReason'] }[] = [];
  const read = new Set<string>();
  for (const [i, e] of changes.entries()) {
    if (e.kind !== 'set') {
      values.set(e.e.effectId, null);
      continue;
    }
    const view = viewVariable(env, support, e.e.variableId);
    if (!view.ok) {
      const code = view.issues[0]?.code;
      issues.add(code === 'unknown-variable' ? 'variable-unknown' : 'unvalidated-support', `/effects/${String(i)}/variableId`, view.issues[0]?.message ?? '');
      continue;
    }
    const reading = readSubject(env, support, { request: request.request, subject: view.value.declaration.subject });
    if (!reading.ok) {
      issues.add('unvalidated-support', `/effects/${String(i)}/variableId`, reading.issues[0]?.message ?? '');
      continue;
    }
    if (reading.value.variable?.variableId !== e.e.variableId) {
      issues.add('variable-not-in-force', `/effects/${String(i)}/variableId`, 'the variable is not the one in force for its subject at the request');
      continue;
    }
    read.add(e.e.variableId);
    if (HAS_VALUE.includes(reading.value.status) && reading.value.value !== null) values.set(e.e.effectId, reading.value.value);
    else undetermined.push({ effectId: e.e.effectId, variableId: e.e.variableId, status: reading.value.status, unknownReason: reading.value.unknownReason });
  }
  if (issues.list.length > 0) return { ok: false, issues: issues.list };
  if (undetermined.length > 0) return noPost() ?? done({ outcome: 'value-undetermined', transitionId: t.transitionId, undetermined });

  // 6. Write set and frame.
  const ws = t.writeSet;
  if (ws === null || t.post === null) return refuse('missing-write', '/writeSet', 'a transition with identified effects must claim its write set and post-state');
  if (ws['base'] !== pre.overlayDigest) return refuse('write-set-mismatch', '/writeSet/base', 'the write set is not prepared against the overlay of the request');
  const writes = ws['writes'];
  if (!Array.isArray(writes)) return refuse('write-set-mismatch', '/writeSet/writes', 'expected a list of writes');
  const expected = new Map(changes.map((e) => [keyOf(e.e.target), keyOf(writeOf(e.e.target, values.get(e.e.effectId) ?? null))] as const));
  const seen = new Set<string>();
  for (const [i, w] of (writes as unknown[]).entries()) {
    const slot = typeof w === 'object' && w !== null ? (w as Record<string, unknown>)['slot'] : undefined;
    const k = slot === undefined ? '' : (textOf(slot) ?? '');
    const want = expected.get(k);
    const text = textOf(w);
    if (text === null) issues.add('write-set-mismatch', `/writeSet/writes/${String(i)}`, 'the write is not a JSON value');
    else if (want === undefined) issues.add('frame-violation', `/writeSet/writes/${String(i)}`, 'a write on a slot that no effect names');
    else if (seen.has(k)) issues.add('write-set-mismatch', `/writeSet/writes/${String(i)}`, 'a second write on the same slot');
    else if (text !== want) issues.add('write-set-mismatch', `/writeSet/writes/${String(i)}`, 'the write is not the one its effect gives');
    seen.add(k);
  }
  for (const [i, e] of changes.entries()) if (!seen.has(keyOf(e.e.target))) issues.add('missing-write', `/effects/${String(i)}`, `effect ${e.e.effectId} has no write`);
  if (issues.list.length > 0) return { ok: false, issues: issues.list };

  // 7. Post-state.
  const applied = applyWriteSet(pre, ws);
  if (!applied.ok) return { ok: false, issues: applied.issues.slice(0, L.maxIssues).map((i) => ({ code: 'write-set-mismatch' as const, pointer: `/writeSet${i.pointer}`.slice(0, 512), message: `${i.code}: ${i.message}`.slice(0, 1024) })) };
  if (applied.value.overlayDigest !== t.post.overlayDigest) return refuse('post-mismatch', '/post/overlayDigest', 'the write set gives another overlay than the claimed post-state');
  return done({ outcome: 'applied', transitionId: t.transitionId, post: applied.value, writes: changes.length, variablesRead: [...read].sort() });
}

const JSON_LIMITS: JsonLimits = { maxBytes: L.maxSerializedBytes, maxDepth: 16, maxStringLength: 4096, maxMembers: 64, maxElements: 1024, maxNodes: 200_000, maxNumberLength: 64 };

/** Reads a serialized transition under the read bounds and checks it. */
export function readAbstractTransition(bytes: Uint8Array, context: TransitionContext): TransitionResult {
  const d = decodeJson(bytes, JSON_LIMITS);
  if (!d.ok) return refuse(d.error.category === 'out-of-bound' ? 'bounds' : 'decode', d.error.pointer ?? '', d.error.message);
  return checkAbstractTransition(d.value, context);
}
