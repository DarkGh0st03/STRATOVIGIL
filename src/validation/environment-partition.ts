// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Partitions of the request context a verified environment declares (M4b).
 *
 * The context of a partition is not stated by the caller: every condition key
 * is read, through a supplied key map, from the subject it stands for in a
 * validated variable environment, at one request.
 *
 * | Reading | Context of the key |
 * | --- | --- |
 * | determined, chosen, conditioned | D: the value, or the absence |
 * | open choice | A, over the declared domain |
 * | environmental | V, over the declared domain |
 * | unknown, not mapped, not representable | U, with the reason |
 *
 * The key map is the caller's claim that a key stands for a subject. It is
 * bound, and every reading made through it says `caller-supplied`; it is not
 * evidence, and a consumer may not present it as established.
 *
 * A domain without a justified completeness bounds nothing. A value that
 * rests on an assumption names it.
 *
 * **Binding.** The result carries the digests of everything it was computed
 * from: evidence state, environment, overlay, request, assessment, profile,
 * policies, key map and, when given, the history and the step after which it
 * is read. `reuseEnvironmentPartition` recomputes the record from the present
 * inputs and refuses a result when any component differs. Two branches of one
 * environment have two digests, so neither takes the result of the other.
 *
 * **Post-states.** A supplied history is checked first and must be
 * `consistent`; the request must be over the overlay after the named
 * operation. The check is the engine's own (`basis: structurally-checked`),
 * not an independent verification: `application/verified-post-state.ts` is the
 * entry point for a consumer that needs a verified history. No history is built, extended or searched, and nothing here says
 * that a request is authorized.
 *
 * Each request is read alone: that one variable holds at two requests is not
 * carried from one partition to another.
 */
import { VariableSubject, type DomainMember, type SubjectReading, type VariableDomain } from '../domain/index.js';
import { checkEnvironmentSupport, listRequests, readSubject } from '../evidence/index.js';
import { canonicalDigest } from '../foundation/index.js';
import { DEFAULT_ATOM_LIMITS, extractAtoms, normalizeKey, type Atom, type AtomLimits } from './atoms.js';
import { ENVIRONMENT_PARTITION_VERSION } from './condition-versions.js';
import { pointOf, unionSets, type Fragment, type ValueSet } from './fragment-algebra.js';
import { fragmentProfile, fragmentProfileDigest } from './fragment-profile.js';
import type { OperationContext } from './operational-transition.js';
import { DEFAULT_PARTITION_LIMITS, partitionRequest, type KeyContext, type PartitionLimits, type RequestPartition } from './partitions.js';
import { residualsOf, type StatementResidual } from './residual.js';
import { TRANSITION_HISTORY_CHECKER_VERSION, checkTransitionHistory } from './transition-history.js';

export { ENVIRONMENT_PARTITION_VERSION };

/** Which subject of the environment a condition key stands for. An environment declares scalars: a multivalued key has no subject and is unknown. */
export type KeyMapping = { readonly key: string; readonly valued: 'single'; readonly subject: unknown } | { readonly key: string; readonly valued: 'multi' };

export interface EnvironmentPartitionInput {
  /** The adapter output is read only with a history; null when there is none to supply. */
  readonly context: Omit<OperationContext, 'm1'> & { readonly m1: OperationContext['m1'] | null };
  /** The request of the environment the conditions are read at. */
  readonly request: string;
  readonly keys: readonly KeyMapping[];
  /** Parsed policy documents, in order. */
  readonly policies: readonly unknown[];
  /** A supplied history and the operation step after which the request stands; null for a request read by itself. */
  readonly after: { readonly history: unknown; readonly stepId: string } | null;
  readonly limits?: { readonly atoms: AtomLimits; readonly partitions: PartitionLimits };
}

/** Everything a partition was computed from. */
export interface PartitionBinding {
  readonly version: typeof ENVIRONMENT_PARTITION_VERSION;
  readonly stateDigest: string;
  readonly environmentDigest: string;
  readonly overlayDigest: string;
  readonly request: string;
  readonly assessmentDigest: string | null;
  readonly profileDigest: string;
  readonly policiesDigest: string;
  readonly keyMapDigest: string;
  readonly history: { readonly historyDigest: string; readonly checkerVersion: string; readonly stepId: string; readonly basis: 'structurally-checked' } | null;
}

export type UnknownContextReason = 'not-mapped' | 'multivalued-not-declarable' | 'domain-not-representable' | 'value-form' | NonNullable<SubjectReading['unknownReason']>;

export interface ContextReading {
  readonly key: string;
  readonly classification: 'D' | 'A' | 'V' | 'U';
  readonly variableId: string | null;
  /** Who says that the key stands for the subject it was read from. Nothing here establishes it. */
  readonly mapping: 'caller-supplied' | 'none';
  readonly unknownReason: UnknownContextReason | null;
  /** The declared assumptions the context of the key rests on. */
  readonly assumptions: readonly string[];
}

export interface EnvironmentPartition {
  readonly binding: PartitionBinding;
  readonly bindingDigest: string;
  readonly readings: readonly ContextReading[];
  readonly partition: RequestPartition;
  /** The residuals of every policy, in order. */
  readonly residuals: readonly (readonly StatementResidual[])[];
  readonly authority: 'hypothetical';
}

export type EnvironmentPartitionIssueCode = 'environment' | 'unknown-request' | 'key-map' | 'policy' | 'history-refused' | 'history-not-consistent' | 'step' | 'request-not-after-step' | 'not-produced-here' | 'binding-changed';
export interface EnvironmentPartitionIssue {
  readonly code: EnvironmentPartitionIssueCode;
  readonly detail: string;
}
export type EnvironmentPartitionResult = { readonly ok: true; readonly value: EnvironmentPartition } | { readonly ok: false; readonly issues: readonly EnvironmentPartitionIssue[] };

const refuse = (code: EnvironmentPartitionIssueCode, detail: string): { readonly ok: false; readonly issues: readonly EnvironmentPartitionIssue[] } => ({ ok: false, issues: [{ code, detail }] });
const PRODUCED = new WeakSet<EnvironmentPartition>();

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

function digestOf(value: unknown): string | null {
  const d = canonicalDigest(value);
  return d.ok ? d.value : null;
}

type Bound = { readonly ok: true; readonly binding: PartitionBinding; readonly keys: ReadonlyMap<string, VariableSubject | null> } | { readonly ok: false; readonly issues: readonly EnvironmentPartitionIssue[] };

/** The binding record of the present inputs, with every check that does not need a partition. */
function bind(input: EnvironmentPartitionInput): Bound {
  const { context, request, after } = input;
  const { environment, support } = context;
  const requests = listRequests(environment);
  if (!requests.ok) return refuse('environment', requests.issues[0]?.code ?? 'refused');
  const at = requests.value.find((r) => r.request === request);
  if (at === undefined) return refuse('unknown-request', 'no such request in the environment');
  if (support.state.stateDigest !== environment.root.base.stateDigest) return refuse('environment', 'state-mismatch');

  const keys = new Map<string, VariableSubject | null>();
  for (const m of input.keys) {
    const key = normalizeKey(m.key);
    if (keys.has(key)) return refuse('key-map', `${key} is mapped twice`);
    if (m.valued === 'multi') {
      keys.set(key, null);
      continue;
    }
    const s = VariableSubject.safeParse(m.subject);
    if (!s.success) return refuse('key-map', `${key} has a malformed subject`);
    keys.set(key, s.data);
  }
  const keyMapDigest = digestOf([...keys].sort(([a], [b]) => (a < b ? -1 : 1)));
  const policiesDigest = digestOf(input.policies);
  if (policiesDigest === null || keyMapDigest === null) return refuse('policy', 'the policies are not canonicalizable');

  const supported = checkEnvironmentSupport(environment, support);
  if (!supported.ok) return refuse('environment', supported.issues[0]?.code ?? 'refused');

  let history: PartitionBinding['history'] = null;
  if (after !== null) {
    const { m1 } = context;
    if (m1 === null) return refuse('history-refused', 'no-adapter-output');
    const h = checkTransitionHistory(after.history, { environment, support, m1 });
    if (!h.ok) return refuse('history-refused', h.issues[0]?.code ?? 'refused');
    if (h.value.outcome !== 'consistent') return refuse('history-not-consistent', h.value.outcome);
    const step = h.value.steps.find((s) => s.stepId === after.stepId);
    if (step?.kind !== 'operation') return refuse('step', 'the step is not an operation of the history');
    if (at.overlay.overlayDigest !== step.postOverlay) return refuse('request-not-after-step', 'the request is not over the overlay after the step');
    history = { historyDigest: h.value.historyDigest, checkerVersion: TRANSITION_HISTORY_CHECKER_VERSION, stepId: after.stepId, basis: 'structurally-checked' };
  }
  const limits = limitsOf(input);
  return {
    ok: true,
    keys,
    binding: {
      version: ENVIRONMENT_PARTITION_VERSION,
      stateDigest: support.state.stateDigest,
      environmentDigest: environment.environmentDigest,
      overlayDigest: at.overlay.overlayDigest,
      request,
      assessmentDigest: support.assessment?.assessmentDigest ?? null,
      profileDigest: fragmentProfileDigest(fragmentProfile(limits.atoms, limits.partitions)),
      policiesDigest,
      keyMapDigest,
      history,
    },
  };
}

const limitsOf = (input: EnvironmentPartitionInput) => input.limits ?? { atoms: DEFAULT_ATOM_LIMITS, partitions: DEFAULT_PARTITION_LIMITS };

/** The text a condition compares, or null when the documentation gives no text form (null, fractions, large numbers). */
function textOf(value: Extract<DomainMember, { kind: 'value' }>['value']): string | null {
  if (typeof value === 'string') return value;
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  return typeof value === 'number' && Number.isSafeInteger(value) ? value.toFixed(0) : null;
}

type Read = { readonly ctx: KeyContext; readonly reason: UnknownContextReason | null; readonly assumptions: readonly string[] };
const unknown = (reason: UnknownContextReason): Read => ({ ctx: { classification: 'U' }, reason, assumptions: [] });

/** The values of a domain for the operators of a key, or why it has no such form. */
function domainOf(domain: VariableDomain, atoms: readonly Atom[]): { readonly fragment: Fragment; readonly assumptions: readonly string[] } | UnknownContextReason {
  if (domain.kind === 'unsupported' || domain.kind === 'entities') return 'domain-not-representable';
  // Members of an open list, or of one nobody says is complete, exclude nothing.
  if (domain.kind === 'open' || domain.completeness === null) return { fragment: { absent: true, present: { kind: 'all' } }, assumptions: [] };
  const family = atoms.find((a) => a.family !== 'null')?.family ?? 'string';
  let present: ValueSet = { kind: 'none' };
  let absent = false;
  for (const m of domain.members) {
    if (m.kind === 'absent') {
      absent = true;
      continue;
    }
    const text = textOf(m.value);
    if (text === null) return 'value-form';
    if (family === 'string' || family === 'null') {
      present = unionSets(present, { kind: 'finite', values: [text] });
      continue;
    }
    const p = pointOf(family, text);
    if (p === null) return 'value-form';
    present = unionSets(present, { kind: 'intervals', family, parts: [[p, p]] });
  }
  return { fragment: { absent, present }, assumptions: [domain.completeness.assumptionId] };
}

/** Begins the assumption that a value declared from evidence is what the cited records mean; the variable follows. */
export const EVIDENCE_CORRESPONDENCE = 'evidence-correspondence';

function contextOf(r: SubjectReading, atoms: readonly Atom[]): Read {
  const v = r.variable;
  const declaration = v?.declaration;
  switch (r.status) {
    case 'determined':
    case 'chosen':
    case 'conditioned': {
      if (r.value === null) return unknown('value-form');
      const text = r.value.kind === 'absent' ? null : textOf(r.value.value);
      if (r.value.kind === 'value' && text === null) return unknown('value-form');
      const why = declaration?.justification;
      // That the value follows from the cited records is declared and not checked: it is an assumption like any other.
      const assumed = why?.kind === 'declared-assumption' ? [why.assumptionId] : why?.kind === 'evidence' ? [`${EVIDENCE_CORRESPONDENCE}:${v?.variableId ?? ''}`] : [];
      // A condition may stand at an earlier request of a shared instance: every one with this value is named.
      const conditions = r.status === 'conditioned' ? (v?.conditions ?? []).map((c) => c.assumptionId) : [];
      return { ctx: { classification: 'D', state: text === null ? { kind: 'absent' } : { kind: 'value', value: text } }, reason: null, assumptions: [...new Set([...assumed, ...conditions])].sort() };
    }
    case 'choice-open':
    case 'environmental': {
      if (declaration === undefined || (declaration.classification !== 'A' && declaration.classification !== 'V')) return unknown('domain-not-representable');
      const d = domainOf(declaration.domain, atoms);
      if (typeof d === 'string') return unknown(d);
      return { ctx: { classification: r.status === 'choice-open' ? 'A' : 'V', domain: d.fragment }, reason: null, assumptions: d.assumptions };
    }
    case 'unknown':
      return unknown(r.unknownReason ?? 'not-declared');
  }
}

/** The partition and the residuals of policies for the context an environment declares at one request. */
export function partitionEnvironment(input: EnvironmentPartitionInput): EnvironmentPartitionResult {
  const bound = bind(input);
  if (!bound.ok) return bound;
  const bindingDigest = digestOf(bound.binding);
  if (bindingDigest === null) return refuse('environment', 'the binding is not canonicalizable');
  const limits = limitsOf(input);
  const extractions = input.policies.map((p) => extractAtoms(p, limits.atoms));
  const tested = new Set(extractions.flatMap((e) => [...e.atoms.map((a) => a.keyNormalized), ...e.unsupported.flatMap((u) => (u.key === null ? [] : [normalizeKey(u.key)]))]));
  // Without a prototype: a key named `__proto__` is a key like any other.
  const context = Object.create(null) as Record<string, KeyContext>;
  const readings: ContextReading[] = [];
  for (const key of [...tested].sort()) {
    const atoms = extractions.flatMap((e) => e.atoms.filter((a) => a.keyNormalized === key));
    const subject = bound.keys.get(key);
    let read: Read;
    let variableId: string | null = null;
    if (subject === undefined) read = unknown('not-mapped');
    else if (subject === null) read = { ...unknown('multivalued-not-declarable'), ctx: { valued: 'multi', classification: 'U' } };
    else {
      const r = readSubject(input.context.environment, input.context.support, { request: input.request, subject });
      if (!r.ok) return refuse('environment', `${key}: ${r.issues[0]?.code ?? 'refused'}`);
      variableId = r.value.variable?.variableId ?? null;
      read = contextOf(r.value, atoms);
    }
    context[key] = read.ctx;
    readings.push({ key, classification: read.ctx.classification, variableId, mapping: subject === undefined ? 'none' : 'caller-supplied', unknownReason: read.reason, assumptions: read.assumptions });
  }
  const residuals: (readonly StatementResidual[])[] = [];
  for (const [i, p] of input.policies.entries()) {
    const r = residualsOf(p, context, limits);
    if (!r.ok) return refuse('policy', `policy ${String(i)}: ${r.reason}`);
    residuals.push(r.residuals);
  }
  const value: EnvironmentPartition = deepFreeze({ binding: bound.binding, bindingDigest, readings, partition: partitionRequest(extractions, context, limits.partitions), residuals, authority: 'hypothetical' });
  PRODUCED.add(value);
  return { ok: true, value };
}

/** The components of two binding records that differ. */
function changed(a: PartitionBinding, b: PartitionBinding): string[] {
  return (Object.keys(a) as (keyof PartitionBinding)[]).filter((k) => digestOf(a[k]) !== digestOf(b[k]));
}

/**
 * The same partition, for the present inputs, or the reason it cannot be used
 * for them. The record is recomputed from the inputs; the one the partition
 * carries is only compared with it.
 */
export function reuseEnvironmentPartition(value: EnvironmentPartition, input: EnvironmentPartitionInput): EnvironmentPartitionResult {
  if (!PRODUCED.has(value)) return refuse('not-produced-here', 'the partition was not produced by this module');
  const now = bind(input);
  if (!now.ok) return now;
  const differences = changed(value.binding, now.binding);
  return differences.length === 0 ? { ok: true, value } : { ok: false, issues: differences.map((detail) => ({ code: 'binding-changed', detail })) };
}
