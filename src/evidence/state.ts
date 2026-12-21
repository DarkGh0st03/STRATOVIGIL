// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Immutable evidence state (M4a state foundation): pure construction,
 * append-only update, read view, canonical serialization and checked read
 * of the contracts in `domain/evidence-state.ts`.
 *
 * Properties, each covered by test/evidence/evidence-state*.test.ts:
 * - deterministic: the state, its digests and its bytes depend only on the
 *   content, never on the order of input lists;
 * - immutable and isolated: every returned state is deeply frozen and shares
 *   nothing mutable with its input; deriving two states from one parent
 *   leaves the parent and each sibling unchanged;
 * - preserving: an update never removes or rewrites an observed record, and
 *   every record keeps the reference of its original evidence bytes;
 * - atomic: an update with any issue is rejected as a whole, with every
 *   issue found (bounded), and nothing is derived from it;
 * - scoped: every source, reviewer, subject kind and basis reference must be
 *   declared or observed; anything else is rejected, never ignored;
 * - conservative: disagreeing observations are all kept as a conflict,
 *   unavailable data is not a contradiction, a key without observation is
 *   unknown, and hypotheses never change an observed status or digest.
 *
 * - structured: invalid content is an issue, never an exception; content that
 *   the foundation cannot canonicalize or decode is rejected by the schemas
 *   and never normalized (M4A-S-R1);
 * - validated boundary: `applyStateUpdate`, `viewKey` and
 *   `serializeEvidenceState` accept only a state returned by this module
 *   (create, update, read or validate), recorded in a module-private
 *   registry; any other object, however well typed, is `unvalidated-state`.
 *   `validateEvidenceState` checks an in-memory value as `readEvidenceState`
 *   checks bytes (M4A-S-R2). A validated state is deeply frozen, so it cannot
 *   change after the check.
 *
 * Validation establishes internal consistency only: every invariant holds
 * and the derived content matches the body. It does not establish ancestry
 * (`parent` is a digest that is not resolved or checked against any stored
 * state) and does not authenticate the original evidence (`provenance` names
 * a source and the digest of its bytes; neither the source nor the bytes are
 * verified here).
 *
 * No authorization semantics, IAM operation, transition effect or path.
 */
import {
  EVIDENCE_STATE_CONTRACT_VERSION,
  EVIDENCE_STATE_LIMITS,
  EVIDENCE_STATE_SCHEMA,
  EvidenceState,
  EvidenceStateSeed,
  EvidenceStateUpdate,
  StateKey,
  type EvidenceStateBody,
  type ObservedRecord,
  type Proposition,
  type ReviewAnnotation,
  type StateConflict,
  type StateIssue,
  type StateIssueCode,
  type StateScope,
  type StateView,
} from '../domain/index.js';
import { canonicalBytes, canonicalDigest, canonicalize, decodeJson, type JsonLimits } from '../foundation/index.js';

/** Version of the state rules implemented here (construction, update, derivation, view). */
export const EVIDENCE_STATE_VERSION = '0.2.0';

export type StateResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issues: readonly StateIssue[] };

const L = EVIDENCE_STATE_LIMITS;

/** Bounds of a decoded state document (checked before any schema validation). */
export const EVIDENCE_STATE_READ_LIMITS: JsonLimits = Object.freeze({
  maxBytes: L.maxSerializedBytes,
  maxDepth: L.maxDepth,
  maxStringLength: L.maxTextLength,
  maxMembers: 32,
  maxElements: L.maxRecords,
  maxNodes: 1_000_000,
  maxNumberLength: 64,
});

// ---------------------------------------------------------------------------
// Helpers

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** Key identity. Subjects are printable ASCII, so the NUL separator cannot occur inside a component. */
const keyOf = (k: StateKey): string => `${k.subjectKind}\u0000${k.subject}\u0000${k.attribute}`;

/**
 * Raised only inside this module when the foundation refuses to canonicalize
 * a value, and turned into a `malformed` issue by `structured`. The schemas
 * admit only canonicalizable content, so this is a second line of defence.
 */
class NotCanonical extends Error {}

function canonicalText(value: unknown): string {
  const c = canonicalize(value);
  if (!c.ok) throw new NotCanonical(c.error);
  return c.value;
}

function digestOf(value: unknown): string {
  const d = canonicalDigest(value);
  if (!d.ok) throw new NotCanonical(d.error);
  return d.value;
}

/** Runs a public operation; a canonicalization refusal becomes a structured issue instead of an exception. */
function structured<T>(operation: () => StateResult<T>): StateResult<T> {
  try {
    return operation();
  } catch (caught) {
    if (caught instanceof NotCanonical) return fail([{ code: 'malformed', pointer: '', message: `not canonicalizable (RFC 8785): ${caught.message}`.slice(0, L.maxTextLength) }]);
    throw caught;
  }
}

/**
 * States validated by this module: returned by `complete`, hence checked and
 * deeply frozen. Membership is by object identity, so a copy, a spread, a
 * proxy or a deserialized object is not a member however well typed.
 */
const VALIDATED = new WeakSet<object>();

const UNVALIDATED: readonly StateIssue[] = Object.freeze([
  Object.freeze({
    code: 'unvalidated-state' as const,
    pointer: '',
    message: 'the state was not validated by this module (createEvidenceState, applyStateUpdate, readEvidenceState or validateEvidenceState); validate it first',
  }),
]);

/** Whether `value` is a state validated by this module (identity check, constant time). */
export function isValidatedEvidenceState(value: unknown): value is EvidenceState {
  return typeof value === 'object' && value !== null && VALIDATED.has(value);
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

class Issues {
  readonly list: StateIssue[] = [];
  private overflow = false;
  add(code: StateIssueCode, pointer: string, message: string): void {
    if (this.list.length < L.maxIssues - 1) this.list.push({ code, pointer: pointer.slice(0, 512), message: message.slice(0, L.maxTextLength) });
    else if (!this.overflow) {
      this.overflow = true;
      this.list.push({ code: 'bounds', pointer: '', message: `more than ${String(L.maxIssues - 1)} issues; the rest are not listed` });
    }
  }
  get empty(): boolean {
    return this.list.length === 0;
  }
}

const pointerOf = (path: readonly PropertyKey[]): string => path.map((p) => `/${String(p).replace(/~/g, '~0').replace(/\//g, '~1')}`).join('');

/** The part of a schema validation error used here (structural, so this module does not depend on the schema library). */
interface SchemaError {
  readonly issues: readonly { readonly code: string; readonly path: readonly PropertyKey[]; readonly message: string }[];
}

function schemaIssues(error: SchemaError, prefix = ''): StateIssue[] {
  const issues = new Issues();
  for (const i of error.issues) issues.add(i.code === 'too_big' ? 'bounds' : 'malformed', prefix + pointerOf(i.path), i.message);
  return issues.list;
}

const fail = <T>(issues: readonly StateIssue[]): StateResult<T> => ({ ok: false, issues });

// ---------------------------------------------------------------------------
// Assembly: invariants, canonical order and derived content

interface Located<T> {
  readonly item: T;
  readonly at: string;
}

interface BodyDraft {
  readonly scope: StateScope;
  readonly scopeAt: string;
  readonly parent: string | null;
  readonly generation: number;
  readonly records: readonly Located<ObservedRecord>[];
  readonly annotations: readonly Located<ReviewAnnotation>[];
}

function sortedUnique(list: readonly string[], at: string, what: string, issues: Issues): string[] {
  const seen = new Set<string>();
  list.forEach((x, i) => {
    if (seen.has(x)) issues.add('duplicate-id', `${at}/${String(i)}`, `${what} ${x} is listed twice`);
    seen.add(x);
  });
  return [...seen].sort(byText);
}

/** Checks every invariant of a body and returns it in canonical order, or the issues found. */
function assemble(draft: BodyDraft): StateResult<EvidenceStateBody> {
  const issues = new Issues();
  const s = draft.scope;
  const scope: StateScope = {
    scopeId: s.scopeId,
    subjectKinds: sortedUnique(s.subjectKinds, `${draft.scopeAt}/subjectKinds`, 'subject kind', issues),
    sources: sortedUnique(s.sources, `${draft.scopeAt}/sources`, 'source', issues),
    reviewers: sortedUnique(s.reviewers, `${draft.scopeAt}/reviewers`, 'reviewer', issues),
  };
  const kinds = new Set(scope.subjectKinds);
  const sources = new Set(scope.sources);
  const reviewers = new Set(scope.reviewers);
  for (const r of scope.reviewers) if (sources.has(r)) issues.add('scope-overlap', `${draft.scopeAt}/reviewers`, `${r} is declared both as a source and as a reviewer`);

  if (draft.records.length > L.maxRecords) issues.add('bounds', '/records', `more than ${String(L.maxRecords)} records`);
  if (draft.annotations.length > L.maxAnnotations) issues.add('bounds', '/annotations', `more than ${String(L.maxAnnotations)} annotations`);

  const recordIds = new Set<string>();
  for (const { item: r, at } of draft.records) {
    if (recordIds.has(r.recordId)) issues.add('duplicate-id', `${at}/recordId`, `record id ${r.recordId} is used twice`);
    recordIds.add(r.recordId);
    if (!kinds.has(r.key.subjectKind)) issues.add('out-of-scope-subject-kind', `${at}/key/subjectKind`, `subject kind ${r.key.subjectKind} is not declared in the scope`);
    if (!sources.has(r.provenance.sourceId)) issues.add('out-of-scope-source', `${at}/provenance/sourceId`, `source ${r.provenance.sourceId} is not declared in the scope`);
  }
  const annotationIds = new Set<string>();
  const annotations: ReviewAnnotation[] = [];
  for (const { item: a, at } of draft.annotations) {
    if (annotationIds.has(a.annotationId) || recordIds.has(a.annotationId)) issues.add('duplicate-id', `${at}/annotationId`, `id ${a.annotationId} is already used by a record or an annotation`);
    annotationIds.add(a.annotationId);
    if (!kinds.has(a.key.subjectKind)) issues.add('out-of-scope-subject-kind', `${at}/key/subjectKind`, `subject kind ${a.key.subjectKind} is not declared in the scope`);
    if (!reviewers.has(a.author)) issues.add('out-of-scope-reviewer', `${at}/author`, `reviewer ${a.author} is not declared in the scope`);
    const basis = sortedUnique(a.basis, `${at}/basis`, 'basis record', issues);
    for (const b of basis) if (!recordIds.has(b)) issues.add('unknown-basis', `${at}/basis`, `basis ${b} is not an observed record of this state (an annotation cannot be a basis)`);
    annotations.push({ ...a, basis });
  }
  if (!issues.empty) return fail(issues.list);
  return {
    ok: true,
    value: {
      schema: EVIDENCE_STATE_SCHEMA,
      contractVersion: EVIDENCE_STATE_CONTRACT_VERSION,
      scope,
      parent: draft.parent,
      generation: draft.generation,
      records: draft.records.map((r) => r.item).sort((a, b) => byText(a.recordId, b.recordId)),
      annotations: annotations.sort((a, b) => byText(a.annotationId, b.annotationId)),
    },
  };
}

/** The conflicts among `records` (every key with disagreeing definite observations). Used inside this module directory only. */
export function conflictsOf(records: readonly ObservedRecord[]): StateConflict[] {
  type Group = { observation: Proposition; records: string[] };
  const byKey = new Map<string, { key: StateKey; values: Map<string, Group> }>();
  for (const r of records) {
    if (r.observation.status === 'unavailable') continue;
    const k = keyOf(r.key);
    const entry = byKey.get(k) ?? { key: r.key, values: new Map<string, Group>() };
    byKey.set(k, entry);
    const observation: Proposition = r.observation;
    const v = canonicalText(observation);
    const value = entry.values.get(v) ?? { observation, records: [] };
    entry.values.set(v, value);
    value.records.push(r.recordId);
  }
  return [...byKey.entries()]
    .filter(([, e]) => e.values.size > 1)
    .sort(([a], [b]) => byText(a, b))
    .map(([, e]) => ({
      key: { subjectKind: e.key.subjectKind, subject: e.key.subject, attribute: e.key.attribute },
      values: [...e.values.entries()].sort(([a], [b]) => byText(a, b)).map(([, v]) => ({ observation: v.observation, records: [...v.records].sort(byText) })),
    }));
}

/** Adds the derived content, checks the output bound, freezes the result and records it as validated. */
function complete(body: EvidenceStateBody): StateResult<EvidenceState> {
  const state: EvidenceState = {
    ...body,
    conflicts: conflictsOf(body.records),
    observedDigest: digestOf({ schema: body.schema, scope: body.scope, records: body.records }),
    stateDigest: digestOf(body),
  };
  const bytes = canonicalBytes(state);
  if (!bytes.ok) throw new NotCanonical(bytes.error);
  if (bytes.value.length > L.maxSerializedBytes) return fail([{ code: 'bounds', pointer: '', message: `the state exceeds ${String(L.maxSerializedBytes)} canonical bytes` }]);
  deepFreeze(state);
  VALIDATED.add(state);
  return { ok: true, value: state };
}

const located = <T>(list: readonly T[], at: string): Located<T>[] => list.map((item, i) => ({ item, at: `${at}/${String(i)}` }));

// ---------------------------------------------------------------------------
// Public operations

/** Builds a seed state (generation 0, no parent) from a seed document. */
export function createEvidenceState(seed: unknown): StateResult<EvidenceState> {
  return structured(() => create(seed));
}

function create(seed: unknown): StateResult<EvidenceState> {
  const parsed = EvidenceStateSeed.safeParse(seed);
  if (!parsed.success) return fail(schemaIssues(parsed.error));
  const s = parsed.data;
  const body = assemble({ scope: s.scope, scopeAt: '/scope', parent: null, generation: 0, records: located(s.records, '/records'), annotations: located(s.annotations, '/annotations') });
  return body.ok ? complete(body.value) : body;
}

/**
 * Derives a new state from `state` and an update document. The update is
 * applied entirely or not at all; `state` is never changed. `state` must be
 * validated by this module (`unvalidated-state` otherwise).
 */
export function applyStateUpdate(state: EvidenceState, update: unknown): StateResult<EvidenceState> {
  if (!isValidatedEvidenceState(state)) return fail(UNVALIDATED);
  return structured(() => derive(state, update));
}

function derive(state: EvidenceState, update: unknown): StateResult<EvidenceState> {
  const parsed = EvidenceStateUpdate.safeParse(update);
  if (!parsed.success) return fail(schemaIssues(parsed.error));
  const u = parsed.data;
  const issues = new Issues();
  if (u.base !== state.stateDigest) issues.add('base-mismatch', '/base', 'the update was not prepared against this state');
  if (state.generation >= L.maxGeneration) issues.add('generation-limit', '', `the state is at generation ${String(L.maxGeneration)}`);
  const recordIds = new Set(state.records.map((r) => r.recordId));
  const annotationIds = new Set(state.annotations.map((a) => a.annotationId));
  u.records.forEach((r, i) => {
    if (recordIds.has(r.recordId)) issues.add('record-exists', `/records/${String(i)}/recordId`, `record ${r.recordId} already exists; observed records are never replaced`);
  });
  u.annotations.forEach((a, i) => {
    if (annotationIds.has(a.annotationId)) issues.add('annotation-exists', `/annotations/${String(i)}/annotationId`, `annotation ${a.annotationId} already exists`);
  });
  const withdrawn = new Set<string>();
  u.withdrawAnnotations.forEach((id, i) => {
    const at = `/withdrawAnnotations/${String(i)}`;
    if (withdrawn.has(id)) issues.add('duplicate-id', at, `annotation ${id} is withdrawn twice`);
    else if (!annotationIds.has(id)) issues.add('unknown-annotation', at, recordIds.has(id) ? `${id} is an observed record; records cannot be withdrawn` : `annotation ${id} does not exist in this state`);
    withdrawn.add(id);
  });
  if (!issues.empty) return fail(issues.list);
  const body = assemble({
    scope: state.scope,
    scopeAt: '/scope',
    parent: state.stateDigest,
    generation: state.generation + 1,
    records: [...located(state.records, 'base:/records'), ...located(u.records, '/records')],
    annotations: [...located(state.annotations.filter((a) => !withdrawn.has(a.annotationId)), 'base:/annotations'), ...located(u.annotations, '/annotations')],
  });
  return body.ok ? complete(body.value) : body;
}

/** What a state holds about one key, in canonical order. */
interface KeyContent {
  readonly records: ObservedRecord[];
  readonly annotations: ReviewAnnotation[];
}

const NOTHING: KeyContent = Object.freeze({ records: [], annotations: [] });

/** Records and annotations by key; validated states are frozen, so the index is computed once. */
const BY_KEY = new WeakMap<EvidenceState, ReadonlyMap<string, KeyContent>>();

function contentOf(state: EvidenceState, key: StateKey): KeyContent {
  let index = BY_KEY.get(state);
  if (index === undefined) {
    const built = new Map<string, KeyContent>();
    const at = (k: StateKey): KeyContent => {
      const id = keyOf(k);
      const entry = built.get(id) ?? { records: [], annotations: [] };
      built.set(id, entry);
      return entry;
    };
    for (const r of state.records) at(r.key).records.push(r);
    for (const a of state.annotations) at(a.key).annotations.push(a);
    index = built;
    BY_KEY.set(state, index);
  }
  return index.get(keyOf(key)) ?? NOTHING;
}

/** The records of one key of a validated state, sorted by id. Used inside this module directory only. */
export const recordsOfKey = (state: EvidenceState, key: StateKey): readonly ObservedRecord[] => contentOf(state, key).records;

/**
 * What definite observations of one key say together: nothing, one agreed
 * proposition, or a conflict. No observation outweighs another. Used inside
 * this module directory only.
 */
export function agreementOf(definite: readonly ObservedRecord[]): { readonly status: StateView['status']; readonly value: Proposition | null } {
  const distinct = new Map(definite.map((r) => [canonicalText(r.observation), r.observation] as const));
  if (distinct.size > 1) return { status: 'conflicting', value: null };
  const only = [...distinct.values()][0];
  return only === undefined || only.status === 'unavailable' ? { status: 'unknown', value: null } : { status: 'observed', value: only };
}

/** The read view of one key: observed status from records only, hypotheses apart. `state` must be validated by this module. */
export function viewKey(state: EvidenceState, key: unknown): StateResult<StateView> {
  if (!isValidatedEvidenceState(state)) return fail(UNVALIDATED);
  return structured(() => view(state, key));
}

function view(state: EvidenceState, key: unknown): StateResult<StateView> {
  const parsed = StateKey.safeParse(key);
  if (!parsed.success) return fail(schemaIssues(parsed.error, '/key'));
  const { records, annotations } = contentOf(state, parsed.data);
  const definite = records.filter((r) => r.observation.status !== 'unavailable');
  const unavailable = records.filter((r) => r.observation.status === 'unavailable').map((r) => r.recordId);
  const { status, value } = agreementOf(definite);
  const ids = definite.map((r) => r.recordId);
  return {
    ok: true,
    value: deepFreeze({
      key: { subjectKind: parsed.data.subjectKind, subject: parsed.data.subject, attribute: parsed.data.attribute },
      status,
      value,
      unknownReason: status !== 'unknown' ? null : records.length === 0 ? 'no-observation' : 'unavailable',
      records: ids.slice(0, L.maxViewRecords),
      unavailable: unavailable.slice(0, L.maxViewRecords),
      truncated: ids.length > L.maxViewRecords || unavailable.length > L.maxViewRecords,
      hypotheses: annotations.map((a) => ({ annotationId: a.annotationId, authority: a.authority, proposition: a.proposition })),
    }),
  };
}

/** RFC 8785 canonical bytes of a state validated by this module. */
export function serializeEvidenceState(state: EvidenceState): StateResult<Uint8Array> {
  if (!isValidatedEvidenceState(state)) return fail(UNVALIDATED);
  return structured(() => {
    const bytes = canonicalBytes(state);
    if (!bytes.ok) throw new NotCanonical(bytes.error);
    return { ok: true, value: bytes.value };
  });
}

/**
 * Reads a serialized state under the read bounds. Every invariant is checked
 * and the derived content is recomputed: a state whose stored conflicts,
 * digests or order disagree with its body is an integrity error. This checks
 * internal consistency only, not ancestry or the authenticity of the
 * evidence (see the module comment).
 */
export function readEvidenceState(bytes: Uint8Array): StateResult<EvidenceState> {
  const decoded = decodeJson(bytes, EVIDENCE_STATE_READ_LIMITS);
  if (!decoded.ok) return fail([{ code: decoded.error.category === 'out-of-bound' ? 'bounds' : 'decode', pointer: decoded.error.pointer ?? '', message: decoded.error.message }]);
  return structured(() => check(decoded.value));
}

/**
 * Checks an in-memory value as `readEvidenceState` checks bytes, and returns
 * a validated state: `value` itself if it is already validated by this
 * module, otherwise a new deeply frozen state. `value` is never changed or
 * frozen. Internal consistency only, as for `readEvidenceState`.
 */
export function validateEvidenceState(value: unknown): StateResult<EvidenceState> {
  if (isValidatedEvidenceState(value)) return { ok: true, value };
  return structured(() => check(value));
}

function check(value: unknown): StateResult<EvidenceState> {
  const parsed = EvidenceState.safeParse(value);
  if (!parsed.success) return fail(schemaIssues(parsed.error));
  const s = parsed.data;
  const body = assemble({ scope: s.scope, scopeAt: '/scope', parent: s.parent, generation: s.generation, records: located(s.records, '/records'), annotations: located(s.annotations, '/annotations') });
  if (!body.ok) return body;
  if (body.value.parent === null && body.value.generation !== 0) return fail([{ code: 'integrity-mismatch', pointer: '/generation', message: 'a state without parent must be generation 0' }]);
  if (body.value.parent !== null && body.value.generation === 0) return fail([{ code: 'integrity-mismatch', pointer: '/parent', message: 'a generation-0 state has no parent' }]);
  const expected = complete(body.value);
  if (!expected.ok) return expected;
  const mismatch = (['records', 'annotations', 'scope', 'conflicts', 'observedDigest', 'stateDigest'] as const).filter((f) => canonicalText(expected.value[f]) !== canonicalText(s[f]));
  if (mismatch.length > 0) return fail([{ code: 'integrity-mismatch', pointer: `/${mismatch[0] ?? ''}`, message: `stored ${mismatch.join(', ')} do not match the content (recomputed)` }]);
  return expected;
}
