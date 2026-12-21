// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Freshness of an evidence state (M4a): policies, assessments and time-aware
 * read views of the contracts in `domain/state-freshness.ts`, over the
 * unchanged evidence state (`state.ts`) and overlay (`overlay.ts`).
 *
 * Properties, covered by test/evidence/state-freshness*.test.ts and
 * overlay-freshness.test.ts:
 * - explicit: the analysis time comes from the policy; no clock is read;
 * - one time model: the calculation is `freshnessAt`, shared with the M1
 *   freshness rule;
 * - complete and bound: an assessment holds one entry for each record and
 *   names the exact state and the exact policy it was computed from;
 * - recomputed: a stored assessment is accepted only when it equals the one
 *   computed here from the state and the policy that the caller supplies. A
 *   self-digest, or the policy inside the assessment, is never enough;
 * - supported: every definite observed proposition of a time-aware view has
 *   at least one fresh, definite record, which the view names. A stale record
 *   does not become its opposite, and no record is preferred for being later;
 * - nothing lost: the untimed content, the original conflict and every
 *   record that was left out stay visible, with the reason;
 * - read-only: states, overlays, records and provenance are never changed.
 *
 * A time-aware view can be more determinate than the untimed one: when only
 * one side of a conflict is fresh, the view holds that side. This describes
 * the evidence at the analysis time; it does not resolve the conflict, which
 * the view still shows.
 *
 * An evidence state does not say where it comes from. For a state derived by
 * an adapter use `assessAdapterFreshness` (`adapter-freshness.ts`), which
 * also binds the analysis time to that of the adapter input.
 */
import {
  STATE_FRESHNESS_ASSESSMENT_SCHEMA,
  STATE_FRESHNESS_CONTRACT_VERSION,
  STATE_FRESHNESS_LIMITS,
  STATE_FRESHNESS_POLICY_SCHEMA,
  StateFreshnessAssessment,
  StateFreshnessPolicy,
  type EvidenceState,
  type Freshness,
  type FreshnessBinding,
  type JudgedRecord,
  type KeyAsOf,
  type ListingAsOf,
  type ListingView,
  type ListingViewAsOf,
  type ObservedRecord,
  type OverlayFreshnessBinding,
  type SlotAsOf,
  type SlotClassViewAsOf,
  type SlotView,
  type SlotViewAsOf,
  type StateFreshnessAssessmentBody,
  type StateFreshnessIssue,
  type StateFreshnessIssueCode,
  type StateKey,
  type StateOverlay,
  type StateViewAsOf,
} from '../domain/index.js';
import { canonicalBytes, canonicalDigest, canonicalize, decodeJson, type JsonLimits } from '../foundation/index.js';
import { boundKeyOf, listSlots, slotDeclarationOf, viewSlot, viewSlotClass } from './overlay.js';
import { freshnessAt } from './rules.js';
import { agreementOf, conflictsOf, isValidatedEvidenceState, recordsOfKey, viewKey } from './state.js';

/** Version of the rules implemented here (policy checks, assessment, time-aware views). */
export const STATE_FRESHNESS_VERSION = '0.1.0';

export type StateFreshnessResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issues: readonly StateFreshnessIssue[] };

const F = STATE_FRESHNESS_LIMITS;

const readLimits = (maxBytes: number, maxElements: number): JsonLimits => Object.freeze({ maxBytes, maxDepth: F.maxDepth, maxStringLength: 1024, maxMembers: 16, maxElements, maxNodes: 100_000, maxNumberLength: 32 });

/** Bounds of a decoded policy or assessment (checked before any schema validation). */
export const STATE_FRESHNESS_POLICY_READ_LIMITS = readLimits(F.maxPolicyBytes, F.maxSourceOverrides);
export const STATE_FRESHNESS_ASSESSMENT_READ_LIMITS = readLimits(F.maxAssessmentBytes, F.maxRecords);

// ---------------------------------------------------------------------------
// Helpers (same conventions as state.ts)

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** The schemas admit only canonicalizable content; a refusal here is a defect, not an input problem. */
function must<T>(r: { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: string }): T {
  if (!r.ok) throw new Error(`state freshness: ${r.error}`);
  return r.value;
}

const canonicalText = (value: unknown): string => must(canonicalize(value));
const digestOf = (value: unknown): string => must(canonicalDigest(value));

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

class Issues {
  readonly list: StateFreshnessIssue[] = [];
  private overflow = false;
  add(code: StateFreshnessIssueCode, pointer: string, message: string): void {
    if (this.list.length < F.maxIssues - 1) this.list.push({ code, pointer: pointer.slice(0, 512), message: message.slice(0, 1024) });
    else if (!this.overflow) {
      this.overflow = true;
      this.list.push({ code: 'bounds', pointer: '', message: `more than ${String(F.maxIssues - 1)} issues; the rest are not listed` });
    }
  }
}

const fail = <T>(issues: readonly StateFreshnessIssue[]): StateFreshnessResult<T> => ({ ok: false, issues });
const refuse = <T>(code: StateFreshnessIssueCode, pointer: string, message: string): StateFreshnessResult<T> => fail([{ code, pointer, message }]);

const pointerOf = (path: readonly PropertyKey[]): string => path.map((p) => `/${String(p).replace(/~/g, '~0').replace(/\//g, '~1')}`).join('');

interface SchemaError {
  readonly issues: readonly { readonly code: string; readonly path: readonly PropertyKey[]; readonly message: string }[];
}

function schemaIssues(error: SchemaError): StateFreshnessIssue[] {
  const issues = new Issues();
  for (const i of error.issues) issues.add(i.code === 'too_big' ? 'bounds' : 'malformed', pointerOf(i.path), i.message);
  return issues.list;
}

const field = (value: unknown, name: string): unknown => (typeof value === 'object' && value !== null ? (value as Record<string, unknown>)[name] : undefined);

/** Another version of the contract `schema`, named as such instead of as a malformed document. */
function otherVersion(value: unknown, schema: string): StateFreshnessResult<never> | null {
  const family = schema.slice(0, schema.lastIndexOf('/') + 1);
  const named = field(value, 'schema');
  if (typeof named === 'string' && named !== schema && named.startsWith(family)) return refuse('unsupported-version', '/schema', `${named.slice(0, 80)} is not supported (supported: ${schema})`);
  const contract = field(value, 'contractVersion');
  if (named === schema && typeof contract === 'string' && contract !== STATE_FRESHNESS_CONTRACT_VERSION) return refuse('unsupported-version', '/contractVersion', `contract version ${contract.slice(0, 80)} is not supported (supported: ${STATE_FRESHNESS_CONTRACT_VERSION})`);
  return null;
}

/** Refuses a list over its bound before any element is looked at. */
function tooLong(value: unknown, name: string, max: number): StateFreshnessResult<never> | null {
  const list = field(value, name);
  return Array.isArray(list) && list.length > max ? refuse('bounds', `/${name}`, `${String(list.length)} elements; at most ${String(max)}`) : null;
}

function decoded(bytes: Uint8Array, limits: JsonLimits): StateFreshnessResult<unknown> {
  const d = decodeJson(bytes, limits);
  return d.ok ? d : refuse(d.error.category === 'out-of-bound' ? 'bounds' : 'decode', d.error.pointer ?? '', d.error.message);
}

// ---------------------------------------------------------------------------
// Policy

export interface IdentifiedFreshnessPolicy {
  /** The policy in canonical order, deeply frozen. */
  readonly policy: StateFreshnessPolicy;
  /** Digest of the canonical policy. */
  readonly policyDigest: string;
}

const inOrder = (p: StateFreshnessPolicy): StateFreshnessPolicy => ({ ...p, perSource: [...p.perSource].sort((a, b) => byText(a.sourceId, b.sourceId)) });

/** Checks a policy document and returns it in canonical order with its identity. The order of the overrides is not content. */
export function createStateFreshnessPolicy(value: unknown): StateFreshnessResult<IdentifiedFreshnessPolicy> {
  const early = otherVersion(value, STATE_FRESHNESS_POLICY_SCHEMA) ?? tooLong(value, 'perSource', F.maxSourceOverrides);
  if (early !== null) return early;
  const parsed = StateFreshnessPolicy.safeParse(value);
  if (!parsed.success) return fail(schemaIssues(parsed.error));
  const seen = new Set<string>();
  const issues = new Issues();
  parsed.data.perSource.forEach((o, i) => {
    if (seen.has(o.sourceId)) issues.add('duplicate-source', `/perSource/${String(i)}/sourceId`, `source ${o.sourceId} has two overrides`);
    seen.add(o.sourceId);
  });
  if (issues.list.length > 0) return fail(issues.list);
  const policy = deepFreeze(inOrder(parsed.data));
  return { ok: true, value: Object.freeze({ policy, policyDigest: digestOf(policy) }) };
}

/** Reads a serialized policy under the read bounds and checks it as `createStateFreshnessPolicy` does. */
export function readStateFreshnessPolicy(bytes: Uint8Array): StateFreshnessResult<IdentifiedFreshnessPolicy> {
  const d = decoded(bytes, STATE_FRESHNESS_POLICY_READ_LIMITS);
  return d.ok ? createStateFreshnessPolicy(d.value) : d;
}

// ---------------------------------------------------------------------------
// Assessment

/** Assessments computed by this module, with the freshness of each record. By object identity; they are deeply frozen. */
const COMPUTED = new WeakMap<object, ReadonlyMap<string, Freshness>>();

/** Whether `value` is an assessment computed by this module (identity check, constant time). */
export function isComputedStateFreshness(value: unknown): value is StateFreshnessAssessment {
  return typeof value === 'object' && value !== null && COMPUTED.has(value);
}

const UNVALIDATED_STATE = { code: 'unvalidated-state', pointer: '', message: 'the evidence state was not validated by its module; validate it first' } as const;

/**
 * Classifies every record of a validated evidence state under a policy
 * document. Pure: the same state and policy give the same assessment. The
 * state is not changed, and freshness is recorded apart from availability.
 */
export function assessStateFreshness(state: EvidenceState, policy: unknown): StateFreshnessResult<StateFreshnessAssessment> {
  if (!isValidatedEvidenceState(state)) return fail([UNVALIDATED_STATE]);
  const checked = createStateFreshnessPolicy(policy);
  if (!checked.ok) return checked;
  const p = checked.value.policy;
  const declared = new Set(state.scope.sources);
  const issues = new Issues();
  for (const o of p.perSource) if (!declared.has(o.sourceId)) issues.add('unknown-source', '/perSource', `source ${o.sourceId} is not declared by the evidence state`);
  if (issues.list.length > 0) return fail(issues.list);

  const overrides = new Map(p.perSource.map((o) => [o.sourceId, o.maxAgeSeconds] as const));
  const byRecord = new Map<string, Freshness>();
  const records = state.records.map((r): StateFreshnessAssessment['records'][number] => {
    const { sourceId, observedAt } = r.provenance;
    const own = overrides.get(sourceId);
    const maxAgeSeconds = own ?? p.defaultMaxAgeSeconds;
    const freshness = freshnessAt({ asOf: p.asOf, maxAgeSeconds, toleranceSeconds: p.futureToleranceSeconds }, observedAt);
    byRecord.set(r.recordId, freshness);
    return { recordId: r.recordId, sourceId, observedAt, maxAgeSeconds, maxAgeOrigin: own === undefined ? 'default' : 'source', freshness };
  });
  const body: StateFreshnessAssessmentBody = {
    schema: STATE_FRESHNESS_ASSESSMENT_SCHEMA,
    contractVersion: STATE_FRESHNESS_CONTRACT_VERSION,
    state: { stateDigest: state.stateDigest, observedDigest: state.observedDigest },
    policy: p,
    policyDigest: checked.value.policyDigest,
    records,
  };
  const assessment = deepFreeze<StateFreshnessAssessment>({ ...body, assessmentDigest: digestOf(body) });
  COMPUTED.set(assessment, byRecord);
  return { ok: true, value: assessment };
}

/** RFC 8785 canonical bytes of an assessment computed by this module. */
export function serializeStateFreshness(assessment: StateFreshnessAssessment): StateFreshnessResult<Uint8Array> {
  if (!isComputedStateFreshness(assessment)) return fail([UNVALIDATED_ASSESSMENT]);
  return { ok: true, value: must(canonicalBytes(assessment)) };
}

/**
 * Checks a stored or received assessment: it is computed again from `state`
 * and `policy`, and must be equal. `policy` is the one the caller expects; it
 * is not taken from the assessment. Returns the computed assessment.
 */
export function validateStateFreshness(value: unknown, state: EvidenceState, policy: unknown): StateFreshnessResult<StateFreshnessAssessment> {
  const computed = assessStateFreshness(state, policy);
  if (!computed.ok) return computed;
  const expected = computed.value;
  const early = otherVersion(value, STATE_FRESHNESS_ASSESSMENT_SCHEMA) ?? tooLong(value, 'records', F.maxRecords) ?? tooLong(field(value, 'policy'), 'perSource', F.maxSourceOverrides);
  if (early !== null) return early;
  const parsed = StateFreshnessAssessment.safeParse(value);
  if (!parsed.success) return fail(schemaIssues(parsed.error));
  const claimed = parsed.data;
  if (canonicalText(claimed.state) !== canonicalText(expected.state)) return refuse('state-mismatch', '/state', `the assessment is about evidence state ${claimed.state.stateDigest}, not ${expected.state.stateDigest}`);
  if (digestOf(inOrder(claimed.policy)) !== expected.policyDigest) return refuse('policy-mismatch', '/policy', 'the assessment was made under another policy than the expected one');
  if (claimed.records.length !== expected.records.length) return refuse('integrity-mismatch', '/records', `${String(claimed.records.length)} entries for ${String(expected.records.length)} records of the state`);
  const at = expected.records.findIndex((e, i) => canonicalText(e) !== canonicalText(claimed.records[i]));
  if (at !== -1) return refuse('integrity-mismatch', `/records/${String(at)}`, `the entry is not the one computed for record ${expected.records[at]?.recordId ?? ''}`);
  if (canonicalText(claimed) !== canonicalText(expected)) return refuse('integrity-mismatch', '', 'the policy order or a digest is not the computed one');
  return computed;
}

/** Reads a serialized assessment under the read bounds and checks it as `validateStateFreshness` does. */
export function readStateFreshness(bytes: Uint8Array, state: EvidenceState, policy: unknown): StateFreshnessResult<StateFreshnessAssessment> {
  const d = decoded(bytes, STATE_FRESHNESS_ASSESSMENT_READ_LIMITS);
  return d.ok ? validateStateFreshness(d.value, state, policy) : d;
}

// ---------------------------------------------------------------------------
// Time-aware views

const UNVALIDATED_ASSESSMENT = { code: 'unvalidated-assessment', pointer: '', message: 'the assessment was not computed by this module (assessStateFreshness, validateStateFreshness or readStateFreshness)' } as const;

/** The freshness of each record, for an assessment of exactly this validated state. */
function judged(state: EvidenceState, assessment: StateFreshnessAssessment): StateFreshnessResult<ReadonlyMap<string, Freshness>> {
  if (!isValidatedEvidenceState(state)) return fail([UNVALIDATED_STATE]);
  const freshness = typeof assessment === 'object' ? COMPUTED.get(assessment) : undefined;
  if (freshness === undefined) return fail([UNVALIDATED_ASSESSMENT]);
  if (assessment.state.stateDigest !== state.stateDigest) return refuse('state-mismatch', '/state', 'the assessment is about another evidence state');
  return { ok: true, value: freshness };
}

const bindingOf = (a: StateFreshnessAssessment): FreshnessBinding => ({ assessmentDigest: a.assessmentDigest, stateDigest: a.state.stateDigest, policyDigest: a.policyDigest, asOf: a.policy.asOf });

function judge(freshness: ReadonlyMap<string, Freshness>, recordId: string): JudgedRecord {
  const f = freshness.get(recordId);
  if (f === undefined) throw new Error(`state freshness: record ${recordId} has no entry in an assessment of its own state`);
  return { recordId, freshness: f };
}

function keyAsOf(state: EvidenceState, freshness: ReadonlyMap<string, Freshness>, key: unknown): StateFreshnessResult<KeyAsOf> {
  const observed = viewKey(state, key);
  if (!observed.ok) return observed;
  const records = recordsOfKey(state, observed.value.key);
  const support: ObservedRecord[] = [];
  const excluded: JudgedRecord[] = [];
  const unavailable: JudgedRecord[] = [];
  for (const r of records) {
    const j = judge(freshness, r.recordId);
    if (r.observation.status === 'unavailable') unavailable.push(j);
    else if (j.freshness === 'fresh') support.push(r);
    else excluded.push(j);
  }
  const { status, value } = agreementOf(support);
  return {
    ok: true,
    value: {
      key: observed.value.key,
      status,
      value,
      unknownReason: status !== 'unknown' ? null : records.length === 0 ? 'no-observation' : excluded.length === 0 ? 'unavailable' : 'not-fresh',
      records: support.map((r) => r.recordId),
      excluded,
      unavailable,
      conflict: conflictsOf(support)[0] ?? null,
      originalConflict: conflictsOf(records)[0] ?? null,
      observed: observed.value,
    },
  };
}

/**
 * The view of one key at the analysis time of `assessment`. Only fresh,
 * definite records support a proposition; two that disagree are a conflict,
 * also when they come from one source.
 */
export function viewKeyAsOf(state: EvidenceState, assessment: StateFreshnessAssessment, key: unknown): StateFreshnessResult<StateViewAsOf> {
  const freshness = judged(state, assessment);
  if (!freshness.ok) return freshness;
  const v = keyAsOf(state, freshness.value, key);
  return v.ok ? { ok: true, value: deepFreeze({ assessment: bindingOf(assessment), ...v.value }) } : v;
}

/** The completeness of a listing: declared complete, and every basis record still fresh. No other record is looked for as a basis. */
function listingAsOf(freshness: ReadonlyMap<string, Freshness>, declared: ListingAsOf['declared']): ListingAsOf {
  const basis = declared.basis.map((id) => judge(freshness, id));
  const downgradedBy = declared.completeness === 'complete' ? basis.filter((b) => b.freshness !== 'fresh') : [];
  return { declared, basis, completeness: downgradedBy.length > 0 ? 'incomplete' : declared.completeness, downgradedBy };
}

function currentOf(base: EvidenceState, overlay: StateOverlay, freshness: ReadonlyMap<string, Freshness>, view: SlotView): SlotAsOf['current'] {
  const bound: StateKey | null = boundKeyOf(overlay, view.slot);
  if (bound !== null) {
    // A bound slot has the content of its key and nothing else: a complete listing says nothing about a slot it names.
    const k = keyAsOf(base, freshness, bound);
    if (!k.ok) throw new Error('state freshness: the view of a bound key failed on a validated base');
    const { status, value } = k.value;
    return { status: status === 'observed' ? (value?.status === 'present' ? 'present' : 'known-absent') : status, origin: 'binding', value, unknownReason: k.value.unknownReason, key: k.value, listing: null };
  }
  const nothing = { origin: 'none', status: 'unknown', value: null, key: null } as const;
  if (view.cardinality === 'singleton') return { ...nothing, unknownReason: 'unbound', listing: null };
  const listing = listingAsOf(freshness, slotDeclarationOf(overlay, view));
  if (listing.completeness === 'complete') return { status: 'known-absent', origin: 'listing', value: null, unknownReason: null, key: null, listing };
  return { ...nothing, unknownReason: listing.downgradedBy.length > 0 ? 'listing-not-fresh' : 'listing-incomplete', listing };
}

function slotAsOf(base: EvidenceState, overlay: StateOverlay, freshness: ReadonlyMap<string, Freshness>, view: SlotView): SlotAsOf {
  const current = currentOf(base, overlay, freshness, view);
  const { modelled } = view;
  const resolved: SlotAsOf['resolved'] =
    modelled !== null
      ? { status: modelled.status, value: modelled.value, origin: 'modelled' }
      : { status: current.status, value: current.value?.status === 'present' ? current.value.value : null, origin: current.origin === 'none' ? 'none' : 'observed' };
  return { slot: view.slot, cardinality: view.cardinality, observed: view.observed, current, modelled, resolved };
}

const overlayBindingOf = (a: StateFreshnessAssessment, o: StateOverlay): OverlayFreshnessBinding => ({ ...bindingOf(a), overlayDigest: o.overlayDigest });

/**
 * The view of one slot at the analysis time. Hypothetical writes have no
 * observation time: they appear in `modelled` and `resolved`, never in
 * `current`.
 */
export function viewSlotAsOf(overlay: StateOverlay, base: EvidenceState, assessment: StateFreshnessAssessment, slot: unknown): StateFreshnessResult<SlotViewAsOf> {
  const view = viewSlot(overlay, base, slot);
  if (!view.ok) return view;
  const freshness = judged(base, assessment);
  if (!freshness.ok) return freshness;
  return { ok: true, value: deepFreeze({ assessment: overlayBindingOf(assessment, overlay), ...slotAsOf(base, overlay, freshness.value, view.value) }) };
}

const declaredOf = (v: ListingView): ListingAsOf['declared'] => ({ completeness: v.completeness, origin: v.completenessOrigin, basis: v.basis });

/** The page `listSlots` gives for `query`, with the listing and every slot at the analysis time. Slots whose evidence expired stay listed. */
export function listSlotsAsOf(overlay: StateOverlay, base: EvidenceState, assessment: StateFreshnessAssessment, query: unknown): StateFreshnessResult<ListingViewAsOf> {
  const page = listSlots(overlay, base, query);
  if (!page.ok) return page;
  const freshness = judged(base, assessment);
  if (!freshness.ok) return freshness;
  const { owner, slotClass, cardinality, total, entries, nextAfter } = page.value;
  return {
    ok: true,
    value: deepFreeze({
      assessment: overlayBindingOf(assessment, overlay),
      owner,
      slotClass,
      cardinality,
      listing: listingAsOf(freshness.value, declaredOf(page.value)),
      total,
      entries: entries.map((e) => slotAsOf(base, overlay, freshness.value, e)),
      nextAfter,
    }),
  };
}

/**
 * What is known of the slots of an owner and class at the analysis time. A
 * class that a complete listing closed is open again when a basis record is
 * not fresh; an open class stays open, and a singleton class keeps its one
 * position whatever the age of its content. Agrees with `viewSlotAsOf` and
 * `listSlotsAsOf`, which read the same declaration and the same assessment.
 */
export function viewSlotClassAsOf(overlay: StateOverlay, base: EvidenceState, assessment: StateFreshnessAssessment, query: unknown): StateFreshnessResult<SlotClassViewAsOf> {
  const view = viewSlotClass(overlay, base, query);
  if (!view.ok) return view;
  const freshness = judged(base, assessment);
  if (!freshness.ok) return freshness;
  const { owner, slotClass, cardinality, knowledge, reason, declared } = view.value;
  const listing = listingAsOf(freshness.value, declared);
  const expired = listing.downgradedBy.length > 0;
  return {
    ok: true,
    value: deepFreeze({
      assessment: overlayBindingOf(assessment, overlay),
      owner,
      slotClass,
      cardinality,
      knowledge: expired ? 'open' : knowledge,
      reason: expired ? 'listing-not-fresh' : reason,
      listing,
      observed: { knowledge, reason },
    }),
  };
}
