// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Independent verification of transition history records (M4a; MC4).
 *
 * The engine checks a supplied transition history and records its
 * conclusion. This module reconstructs that conclusion from the history, the
 * variable environment, its support and the M1 adapter output, and compares
 * it with the record field by field. It imports no engine code (`validation`,
 * `graph`): the walk over the steps, the reading of every operation claim
 * against the catalog, the identity of targets and principals, the overlay
 * chain, the binding of the evidence state and the starting overlay to the
 * environment, and the constraints of sessions are written here again. It shares,
 * as trusted code, the domain contracts, foundation (canonicalization,
 * digests, bounded JSON), the operation catalog (`transitions`) and the
 * abstract transition checker and slot views (`evidence`); a defect there
 * affects both sides and is bound by the build identity.
 *
 * - VERIFIED: every check passes and the reconstructed conclusion equals the
 *   record.
 * - FAILED: a digest recomputed from a supplied artifact, a version, or the
 *   reconstructed conclusion differs from the record. A record of the
 *   earlier engine (history checker 0.1.0) is INCONCLUSIVE instead: a
 *   version not reconstructed, not a wrong conclusion.
 * - INCONCLUSIVE: an artifact cannot be read under the bounds, or the
 *   environment, its support or the M1 adapter output was not validated by
 *   its module.
 *
 * Pure. See docs/phase-08/m4a/HISTORY_VERIFICATION_MODEL.md.
 */
import {
  AssumeRoleStep,
  INITIAL_SESSION,
  LaunchInstanceStep,
  ReadObjectStep,
  M1_SUBJECT_KIND,
  OPERATION_CLAIM_CONTRACT_VERSION,
  OPERATION_CLAIM_LIMITS,
  OPERATION_CLAIM_SCHEMA,
  OperationClaim,
  OperationStep,
  TRANSITION_HISTORY_LIMITS,
  TRANSITION_HISTORY_RECORD_LIMITS,
  TransitionHistory,
  TransitionHistoryRecord,
  type HistoryConclusion,
  type HistoryPrincipalRecord,
  type HistoryStepRecord,
  type HistoryVerificationStatus,
  type M1OverlayAdapterOutput,
  type SlotRef,
  type VariableEnvironment,
} from '../domain/index.js';
import { checkAbstractTransition, checkEnvironmentSupport, encodeM1SlotKey, encodeM1Subject, isValidatedM1AdapterOutput, isValidatedVariableEnvironment, viewSlot, viewSlotAsOf, type EnvironmentSupport } from '../evidence/index.js';
import { canonicalBytes, canonicalDigest, decodeJson, type JsonLimits } from '../foundation/index.js';
import { OPERATION_CATALOG_VERSION, UNSUPPORTED_OPERATIONS, inParameterDomain, operationEntry, parameterDomain, requiredParameters, slotKeyOf, undischargedPreconditions, type OperationEntry, type UndischargedPrecondition } from '../transitions/index.js';

export const HISTORY_VERIFIER_VERSION = '0.7.0';

/** The versions of the engine whose conclusions this verifier reconstructs. */
const RECONSTRUCTS = Object.freeze([Object.freeze({ catalog: OPERATION_CATALOG_VERSION, interpreter: '0.2.0', checker: '0.6.0' })]);
/**
 * Earlier engines. Checker 0.1.0 did not bind the evidence state of the M1
 * output and the starting overlay of a history to the environment.
 * Interpreter 0.1.0 took the prior content of a slot from evidence that was no
 * longer fresh, and a shared state reference from an earlier request. Checker
 * 0.3.0 knew no history that begins in a session, checker 0.4.0 no
 * launch of an instance, and checker 0.5.0 no reading of an object. Their
 * records are not reconstructed here: a version this verifier does not
 * reconstruct, not a wrong conclusion.
 */
const EARLIER = Object.freeze([['0.1.0', '0.1.0'], ['0.1.0', '0.2.0'], ['0.1.0', '0.3.0'], ['0.2.0', '0.3.0'], ['0.2.0', '0.4.0'], ['0.2.0', '0.5.0']].map(([interpreter, checker]) => Object.freeze({ catalog: OPERATION_CATALOG_VERSION, interpreter, checker })));

export interface HistoryVerificationContext {
  readonly environment: VariableEnvironment;
  readonly support: EnvironmentSupport;
  readonly m1: M1OverlayAdapterOutput;
}

export interface HistoryCheck {
  readonly id: string;
  readonly status: 'pass' | 'fail' | 'inconclusive';
  readonly detail: string;
}

export interface HistoryVerification {
  readonly status: HistoryVerificationStatus;
  readonly verifierVersion: typeof HISTORY_VERIFIER_VERSION;
  readonly checks: readonly HistoryCheck[];
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

/** Canonical text of a value, or null when it is not canonicalizable. */
function canon(value: unknown): string | null {
  const b = canonicalBytes(value);
  return b.ok ? new TextDecoder().decode(b.value) : null;
}

function digest(value: unknown): string | null {
  const d = canonicalDigest(value);
  return d.ok ? d.value : null;
}

const sorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort();
const entityType = (identityId: string): string => identityId.split(':')[4] ?? '';
function uniqueIdRecorded(identityId: string): boolean {
  const i = identityId.lastIndexOf('#');
  return i >= 0 && i < identityId.length - 1 && identityId.slice(i + 1) !== 'unknown';
}

// Operation claims, read again --------------------------------------------------

type ClaimReading =
  | { readonly kind: 'refused'; readonly codes: readonly string[] }
  | { readonly kind: 'unsupported'; readonly operation: string; readonly reason: string }
  | { readonly kind: 'unknown'; readonly reasons: readonly string[]; readonly request: string; readonly preOverlay: string }
  | { readonly kind: 'modelled'; readonly operation: string; readonly request: string; readonly preOverlay: string; readonly postOverlay: string; readonly undischarged: readonly UndischargedPrecondition[] };

const refused = (...codes: string[]): ClaimReading => ({ kind: 'refused', codes });

function exactKeys(record: Readonly<Record<string, unknown>>, names: readonly string[]): boolean {
  const have = Object.keys(record).sort();
  const want = sorted(names);
  return have.length === want.length && have.every((k, i) => k === want[i]);
}

/** Reads one operation claim as the catalog documents it. */
function readClaim(value: unknown, ctx: HistoryVerificationContext): ClaimReading {
  const get = (k: string): unknown => (typeof value === 'object' && value !== null ? (value as Record<string, unknown>)[k] : undefined);
  const schema = get('schema');
  const prefix = OPERATION_CLAIM_SCHEMA.slice(0, OPERATION_CLAIM_SCHEMA.lastIndexOf('/') + 1);
  if (typeof schema === 'string' && schema !== OPERATION_CLAIM_SCHEMA && schema.startsWith(prefix)) return refused('unsupported-version');
  const contract = get('contractVersion');
  if (schema === OPERATION_CLAIM_SCHEMA && typeof contract === 'string' && contract !== OPERATION_CLAIM_CONTRACT_VERSION) return refused('unsupported-version');
  for (const k of ['parameters', 'values']) {
    const r = get(k);
    if (typeof r === 'object' && r !== null && !Array.isArray(r) && Object.keys(r).length > OPERATION_CLAIM_LIMITS.maxParameters) return refused('bounds');
  }
  const parsed = OperationClaim.safeParse(value);
  if (!parsed.success) return refused('malformed');
  const claim = parsed.data;
  if (claim.catalogVersion !== OPERATION_CATALOG_VERSION) return refused('unsupported-version');
  const entry = operationEntry(claim.operation);
  if (entry === null) return { kind: 'unsupported', operation: claim.operation, reason: Object.hasOwn(UNSUPPORTED_OPERATIONS, claim.operation) ? (UNSUPPORTED_OPERATIONS[claim.operation] ?? '') : 'not in the operation catalog' };
  if (!parametersDocumented(entry, claim.parameters, claim.values)) return refused('parameter-invalid');

  const { m1, environment, support } = ctx;
  if (m1.state.stateDigest !== support.state.stateDigest) return refused('unvalidated-support');
  const subject = m1.subjects.find((s) => s.owner === claim.target.identityId);
  if (subject === undefined) return refused('identity-unbound');
  const identity: string[] = [];
  if (subject.existence === 'unresolved') identity.push('identity-unresolved');
  else {
    if (entityType(claim.target.identityId) !== entry.target) return refused('identity-type-mismatch');
    if (subject.existence !== 'current') identity.push('identity-not-current');
    if (!uniqueIdRecorded(claim.target.identityId)) identity.push('identity-without-unique-id');
  }

  const abstract = checkAbstractTransition(claim.transition, { environment, support });
  if (!abstract.ok) return refused('transition-invalid');
  const t = claim.transition as { readonly effects: readonly Record<string, unknown>[]; readonly pre: { readonly request: string; readonly overlay: { readonly overlayDigest: string } } };
  const request = t.pre.request;
  const preOverlay = t.pre.overlay.overlayDigest;

  // The one documented effect, against the identified effects supplied.
  const slot: SlotRef = { subjectKind: M1_SUBJECT_KIND, subject: encodeM1Subject(claim.target.identityId), slotClass: entry.slotClass, slotKey: encodeM1SlotKey(slotKeyOf(entry, claim.parameters)) };
  const variable = entry.value === null ? null : (claim.values[entry.value.parameter] ?? null);
  const documented = canon(entry.effect === 'set' ? { kind: 'set', target: slot, variableId: variable } : { kind: 'remove', target: slot });
  const identified = t.effects.filter((e) => e['kind'] !== 'unidentified').map((e) => canon(e['kind'] === 'set' ? { kind: 'set', target: e['target'], variableId: e['variableId'] } : e['kind'] === 'remove' ? { kind: 'remove', target: e['target'] } : e));
  if (identified.length !== 1 || identified[0] !== documented || documented === null) return refused('effect-mismatch');

  const pre = support.overlays.find((o) => o.overlayDigest === preOverlay);
  const before = pre === undefined ? null : viewSlot(pre, support.state, slot);
  if (before === null || !before.ok) return refused('transition-invalid');
  // An observation that is not fresh, or that nobody assessed, says nothing of the state before the step.
  const observed = pre === undefined || support.assessment === null ? null : viewSlotAsOf(pre, support.state, support.assessment, slot);
  const prior = before.value.modelled !== null ? before.value.modelled.status : observed?.ok === true ? observed.value.current.status : 'unknown';
  const o = abstract.value;
  if (o.outcome === 'unsupported-effect') return refused('effect-mismatch');
  if (o.outcome === 'unknown-effect') return { kind: 'unknown', reasons: [...identity, 'unknown-effect'], request, preOverlay };
  if (o.outcome === 'value-undetermined') return { kind: 'unknown', reasons: [...identity, 'value-undetermined'], request, preOverlay };
  if (entry.value !== null) {
    const written = viewSlot(o.post, support.state, slot);
    if (!written.ok || written.value.modelled?.status !== 'present') return refused('value-mismatch');
    const must = entry.value.equalsParameter === null ? null : claim.parameters[entry.value.equalsParameter];
    if (must !== null && written.value.modelled.value !== must) return refused('value-mismatch');
  }
  if (identity.length > 0) return { kind: 'unknown', reasons: identity, request, preOverlay };
  return { kind: 'modelled', operation: claim.operation, request, preOverlay, postOverlay: o.post.overlayDigest, undischarged: undischargedPreconditions(entry, prior) };
}

function parametersDocumented(entry: OperationEntry, parameters: Readonly<Record<string, string>>, values: Readonly<Record<string, string>>): boolean {
  const { identifying, values: valueNames } = requiredParameters(entry);
  if (!exactKeys(parameters, identifying) || !exactKeys(values, valueNames)) return false;
  return Object.entries(parameters).every(([name, v]) => {
    const domain = parameterDomain(entry, name);
    return domain === null || inParameterDomain(domain, v);
  });
}

// Histories, walked again --------------------------------------------------------

/** Why an identity does not establish a principal of the given types; null when it does; undefined when it is not one. */
function principalState(m1: M1OverlayAdapterOutput, identityId: string, types: readonly string[]): string | null | undefined {
  const subject = m1.subjects.find((s) => s.owner === identityId);
  if (subject === undefined) return undefined;
  if (subject.existence === 'unresolved') return 'unresolved';
  if (!types.includes(entityType(identityId))) return undefined;
  if (subject.existence !== 'current') return 'not-current';
  if (!uniqueIdRecorded(identityId)) return 'without-unique-id';
  return null;
}

type ParsedStep = { readonly kind: 'operation'; readonly s: OperationStep } | { readonly kind: 'assume-role'; readonly s: AssumeRoleStep } | { readonly kind: 'launch-instance'; readonly s: LaunchInstanceStep } | { readonly kind: 'read-object'; readonly s: ReadObjectStep };

/** The conclusion the engine must have reached about a parsed history. */
function reconstruct(h: TransitionHistory, ctx: HistoryVerificationContext): HistoryConclusion {
  const codes: string[] = [];
  const steps: ParsedStep[] = [];
  const seen = new Set<string>(h.initial.session === undefined ? [] : [INITIAL_SESSION]);
  for (const raw of h.steps) {
    const kind = typeof raw === 'object' && raw !== null ? (raw as Record<string, unknown>)['kind'] : undefined;
    if (kind === 'operation') {
      const r = OperationStep.safeParse(raw);
      if (!r.success) codes.push('malformed');
      else {
        if (seen.has(r.data.stepId)) codes.push('duplicate-step');
        seen.add(r.data.stepId);
        steps.push({ kind: 'operation', s: r.data });
      }
    } else if (kind === 'assume-role') {
      const r = AssumeRoleStep.safeParse(raw);
      if (!r.success) codes.push('malformed');
      else {
        if (seen.has(r.data.stepId)) codes.push('duplicate-step');
        seen.add(r.data.stepId);
        steps.push({ kind: 'assume-role', s: r.data });
      }
    } else if (kind === 'launch-instance') {
      const r = LaunchInstanceStep.safeParse(raw);
      if (!r.success) codes.push('malformed');
      else {
        if (seen.has(r.data.stepId)) codes.push('duplicate-step');
        seen.add(r.data.stepId);
        steps.push({ kind: 'launch-instance', s: r.data });
      }
    } else if (kind === 'read-object') {
      const r = ReadObjectStep.safeParse(raw);
      if (!r.success) codes.push('malformed');
      else {
        if (seen.has(r.data.stepId)) codes.push('duplicate-step');
        seen.add(r.data.stepId);
        steps.push({ kind: 'read-object', s: r.data });
      }
    } else codes.push('malformed');
  }
  const refuse = (...c: string[]): HistoryConclusion => ({ outcome: 'refused', codes: sorted(c) });
  if (codes.length > 0) return refuse(...codes);
  if (h.pre.environmentDigest !== ctx.environment.environmentDigest) return refuse('pre-mismatch');
  // The identities are read from the evidence state of the environment, and the history starts at an overlay it names.
  const env = ctx.environment;
  if (ctx.m1.state.stateDigest !== env.root.base.stateDigest) return refuse('pre-mismatch');
  const points = new Set([env.root.overlay.overlayDigest, ...env.steps.map((s) => s.overlay.overlayDigest)]);
  if (!points.has(h.pre.overlayDigest)) return refuse('pre-mismatch');
  // A user begins with its own credentials, a role in the session that is declared.
  const declared = h.initial.session ?? null;
  const start = principalState(ctx.m1, h.initial.identityId, declared === null ? ['user'] : ['role']);
  if (start === undefined) return refuse('target-invalid');

  const done: HistoryStepRecord[] = [];
  const unchecked = (i: number): string[] => steps.slice(i + 1).map((x) => x.s.stepId);
  const reasons: { stepId: string | null; reason: string; detail: string[] }[] = [];
  const unknown = (i: number): HistoryConclusion => ({ outcome: 'unknown', historyId: h.historyId, steps: done, reasons, unchecked: unchecked(i) });
  if (start !== null) {
    reasons.push({ stepId: null, reason: 'principal-not-established', detail: [start] });
    return unknown(-1);
  }

  let who: HistoryPrincipalRecord = {
    identityId: h.initial.identityId,
    session: declared === null ? null : INITIAL_SESSION,
    sourceIdentity: declared?.sourceIdentity ?? null,
    transitiveTagKeys: sorted(declared?.transitiveTagKeys ?? []),
    sessionPolicy: declared?.sessionPolicy === true,
  };
  let overlay = h.pre.overlayDigest;
  const open = new Set<UndischargedPrecondition>();
  for (const [i, step] of steps.entries()) {
    if (step.s.actor.identityId !== who.identityId || step.s.actor.session !== who.session) return refuse('actor-mismatch');
    if (step.kind === 'operation') {
      const c = readClaim(step.s.claim, ctx);
      if (c.kind === 'refused') return refuse(...c.codes.map((x) => `claim-invalid:${x}`));
      if (c.kind === 'unsupported') {
        reasons.push({ stepId: step.s.stepId, reason: 'operation-unsupported', detail: [c.operation, c.reason] });
        return unknown(i);
      }
      if (c.preOverlay !== overlay) return refuse('binding-mismatch');
      if (c.kind === 'unknown') {
        reasons.push({ stepId: step.s.stepId, reason: 'operation-unknown', detail: [...c.reasons] });
        return unknown(i);
      }
      for (const u of c.undischarged) open.add(u);
      done.push({ stepId: step.s.stepId, kind: 'operation', operation: c.operation, request: c.request, preOverlay: overlay, postOverlay: c.postOverlay, undischarged: [...c.undischarged] });
      overlay = c.postOverlay;
      continue;
    }
    if (step.kind === 'read-object') {
      open.add('authorization').add('call-succeeds');
      done.push({ stepId: step.s.stepId, kind: 'read-object' });
      continue;
    }
    const target = principalState(ctx.m1, step.s.target.identityId, ['role']);
    if (target === undefined) return refuse('target-invalid');
    if (target !== null) {
      reasons.push({ stepId: step.s.stepId, reason: 'principal-not-established', detail: [target] });
      return unknown(i);
    }
    if (step.kind === 'launch-instance') {
      // The service gives the instance its session: the caller hands nothing on to it.
      who = { identityId: step.s.target.identityId, session: step.s.stepId, sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false };
      open.add('authorization').add('call-succeeds');
      done.push({ stepId: step.s.stepId, kind: 'launch-instance', principal: who });
      continue;
    }
    const s = step.s;
    const chained = who.session !== null;
    const source = chained ? who.sourceIdentity : null;
    const carried = chained ? who.transitiveTagKeys : [];
    if (source !== null && s.sourceIdentity !== null && s.sourceIdentity !== source) {
      if (s.sourceIdentity.toLowerCase() === source.toLowerCase()) {
        reasons.push({ stepId: s.stepId, reason: 'source-identity-case', detail: [source, s.sourceIdentity] });
        return unknown(i);
      }
      return { outcome: 'constraint-violated', historyId: h.historyId, steps: done, violation: { stepId: s.stepId, constraint: 'source-identity', inherited: source, requested: s.sourceIdentity, sources: ['IAM-SI', 'STS-AR'] }, unchecked: unchecked(i) };
    }
    const clash = s.sessionTags.find((k) => carried.some((c) => c.toLowerCase() === k.toLowerCase()));
    if (clash !== undefined) {
      const inherited = carried.find((c) => c.toLowerCase() === clash.toLowerCase()) ?? clash;
      return { outcome: 'constraint-violated', historyId: h.historyId, steps: done, violation: { stepId: s.stepId, constraint: 'transitive-tag-key', inherited, requested: clash, sources: ['STS-AR'] }, unchecked: unchecked(i) };
    }
    if (chained && who.sessionPolicy) reasons.push({ stepId: s.stepId, reason: 'session-policy-persistence', detail: [who.session ?? ''] });
    who = { identityId: s.target.identityId, session: s.stepId, sourceIdentity: s.sourceIdentity ?? source, transitiveTagKeys: sorted([...carried, ...s.transitiveTagKeys]), sessionPolicy: s.sessionPolicy || (chained && who.sessionPolicy) };
    open.add('authorization');
    open.add('call-succeeds');
    done.push({ stepId: s.stepId, kind: 'assume-role', principal: who, chained });
  }
  if (reasons.length > 0) return unknown(steps.length - 1);
  return { outcome: 'consistent', historyId: h.historyId, steps: done, final: { principal: who, overlayDigest: overlay }, undischarged: [...open].sort(), authority: 'hypothetical' };
}

// The verification ----------------------------------------------------------------

function verdict(checks: HistoryCheck[]): HistoryVerification {
  const status: HistoryVerificationStatus = checks.some((c) => c.status === 'fail') ? 'FAILED' : checks.some((c) => c.status === 'inconclusive') ? 'INCONCLUSIVE' : 'VERIFIED';
  return deepFreeze({ status, verifierVersion: HISTORY_VERIFIER_VERSION, checks });
}

/**
 * Verifies the record of a history against the history, the environment,
 * its support and the M1 adapter output.
 */
export function verifyTransitionHistoryRecord(input: { readonly record: unknown; readonly history: unknown; readonly context: HistoryVerificationContext }): HistoryVerification {
  const checks: HistoryCheck[] = [];
  const add = (id: string, status: HistoryCheck['status'], detail: string): void => {
    checks.push({ id, status, detail: detail.slice(0, 512) });
  };
  const { context: ctx } = input;

  // Structure of the record, and its own digest.
  const rec = TransitionHistoryRecord.safeParse(input.record);
  if (!rec.success) {
    add('record:structure', 'inconclusive', 'the record does not parse under its contract');
    return verdict(checks);
  }
  const record = rec.data;
  const { recordDigest, ...body } = record;
  add('record:structure', 'pass', 'the record parses under its contract');
  add('record:digest', digest(body) === recordDigest ? 'pass' : 'fail', 'the record digest is recomputed from its content');

  // Evidence: only what its own module validated.
  const evidenceOk = isValidatedVariableEnvironment(ctx.environment) && isValidatedM1AdapterOutput(ctx.m1) && checkEnvironmentSupport(ctx.environment, ctx.support).ok;
  add('evidence:validated', evidenceOk ? 'pass' : 'inconclusive', 'the environment, its support and the M1 adapter output were validated by their modules');
  add('binding:environment', record.environmentDigest === ctx.environment.environmentDigest ? 'pass' : 'fail', 'the record is bound to the supplied environment');
  add('binding:evidence-state', record.m1StateDigest === ctx.m1.state.stateDigest ? 'pass' : 'fail', 'the record is bound to the evidence state of the supplied M1 adapter output');
  const named = canon(record.versions);
  const versions = RECONSTRUCTS.some((r) => named === canon(r));
  if (!versions && EARLIER.some((r) => named === canon(r))) add('binding:versions', 'inconclusive', `the record names an earlier engine (${named ?? ''}), which this verifier does not reconstruct (${canon(RECONSTRUCTS) ?? ''})`);
  else add('binding:versions', versions ? 'pass' : 'fail', `the record names the versions this verifier reconstructs (${canon(RECONSTRUCTS) ?? ''})`);

  // The history.
  const hist = TransitionHistory.safeParse(input.history);
  if (!hist.success) {
    add('history:structure', 'inconclusive', 'the history does not parse under its contract');
    return verdict(checks);
  }
  add('history:structure', 'pass', 'the history parses under its contract');
  add('binding:history', record.historyDigest !== null && digest(hist.data) === record.historyDigest ? 'pass' : 'fail', 'the history digest is recomputed from the supplied history');
  if (!evidenceOk) return verdict(checks);

  // The conclusion, reconstructed.
  const again = reconstruct(hist.data, ctx);
  const equal = canon(again) !== null && canon(again) === canon(record.conclusion);
  add('conclusion', equal ? 'pass' : 'fail', equal ? `the reconstructed conclusion (${again.outcome}) equals the record` : `the reconstructed conclusion (${again.outcome}) differs from the record (${record.conclusion.outcome})`);
  return verdict(checks);
}

const RECORD_JSON: JsonLimits = { maxBytes: TRANSITION_HISTORY_RECORD_LIMITS.maxSerializedBytes, maxDepth: 16, maxStringLength: 4096, maxMembers: 64, maxElements: 4096, maxNodes: 500_000, maxNumberLength: 64 };
const HISTORY_JSON: JsonLimits = { maxBytes: TRANSITION_HISTORY_LIMITS.maxSerializedBytes, maxDepth: 24, maxStringLength: 4096, maxMembers: 64, maxElements: 1024, maxNodes: 2_000_000, maxNumberLength: 64 };

/** Reads a record and a history under the verifier's bounds and verifies them. */
export function verifyTransitionHistoryRecordBytes(record: Uint8Array, history: Uint8Array, context: HistoryVerificationContext): HistoryVerification {
  const r = decodeJson(record, RECORD_JSON);
  if (!r.ok) return verdict([{ id: 'record:read', status: 'inconclusive', detail: `the record cannot be read: ${r.error.message}`.slice(0, 512) }]);
  const h = decodeJson(history, HISTORY_JSON);
  if (!h.ok) return verdict([{ id: 'history:read', status: 'inconclusive', detail: `the history cannot be read: ${h.error.message}`.slice(0, 512) }]);
  return verifyTransitionHistoryRecord({ record: r.value, history: h.value, context });
}
