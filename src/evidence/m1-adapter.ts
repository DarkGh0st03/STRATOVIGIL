// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Defensive M1 → overlay adapter (M4a): translates the policy-slot and
 * listing evidence of one M1 snapshot into a validated evidence state and a
 * seed overlay over it, with bounded correspondence tables
 * (`domain/m1-overlay-adapter.ts`). Pure; no input is changed.
 *
 * Properties, each covered by test/evidence/m1-adapter*.test.ts:
 * - evidence-bound: the snapshot is accepted only if it is exactly the M1
 *   normalization (`normalize`) of the supplied bundle bytes (digest-bound by
 *   `bundleRaw`), validated by `validateBundle`, under the supplied ingest
 *   configuration and the document dispositions the snapshot records.
 *   Listing facts (items, pagination, filters, partial results) are read
 *   from the validated bundle, never inferred from the aggregated listing.
 *   Supplied document bytes are checked against their recorded disposition;
 *   the output says how many were checked;
 * - faithful: one record per M1 observation and role, with the M1 source,
 *   observation time (`unknown` stays `unknown`) and bundle reference. A
 *   slot or listing whose M1 applicability is not `current` gives only
 *   `unavailable` records, with the reason; the observed M1 status and
 *   completeness are kept in the tables, never degraded or upgraded;
 * - existence and content apart: each slot has an existence key (bound to
 *   the overlay slot, one binding per position) and a content key (not
 *   bound, named by the slot table). Content values carry the kind of the M1
 *   slot document and the digest M1 compares, so contents M1 finds different
 *   stay different (conflicting) and a rejected or unretained document never
 *   hides the existence of its slot;
 * - completeness: an overlay listing is declared `complete` only when M1
 *   observed it complete and it is current, with the complete parts as basis;
 *   otherwise `incomplete`. The enumerated members are the M1 listing items;
 *   bound slots are not taken as members;
 * - cross-checked: the overlay view of every M1 slot must agree with its
 *   current M1 status (and conflicts); any disagreement rejects the output;
 * - deterministic and encoded: subjects, slot names, attributes and record
 *   ids are digests over typed, domain-separated canonical input; every
 *   collision found is rejected;
 * - bounded: every bound is checked before construction; an input over a
 *   bound is rejected, never truncated;
 * - validated boundary: views accept only outputs returned by this module.
 *
 * It does not interpret policies, evaluate authorization or model any
 * operation, transition or path. Group evidence is out of scope.
 */
import {
  BUNDLE_LIMITS,
  EVIDENCE_STATE_SEED_SCHEMA,
  IngestConfig,
  M1_ADAPTER_LIMITS,
  M1_ADAPTER_SCOPE_ID,
  M1_ADAPTER_WRITER,
  M1_OVERLAY_ADAPTER_CONTRACT_VERSION,
  M1_OVERLAY_ADAPTER_SCHEMA,
  M1_SINGLETON_CLASSES,
  M1_SUBJECT_KIND,
  MAX_RETAINED_DOCUMENT_BYTES,
  M1OverlayAdapterOutput,
  STATE_OVERLAY_SEED_SCHEMA,
  SlotClass,
  Snapshot as SnapshotSchema,
  type DocumentDisposition,
  type EvidenceState,
  type ListingCoverage,
  type ListingDeclaration,
  type M1AdapterIssue,
  type M1AdapterIssueCode,
  type M1ListingEntry,
  type M1OverlayAdapterBody,
  type M1RecordEntry,
  type M1RecordRole,
  type M1SlotEntry,
  type M1SubjectEntry,
  type ObservedRecord,
  type ObservedValue,
  type OverlaySlotKey,
  type PolicySlot,
  type SlotBinding,
  type SlotDocument,
  type SlotKey,
  type SlotView,
  type Snapshot,
  type SourceObservation,
  type StateKey,
  type StateOverlay,
  type StateView,
} from '../domain/index.js';
import { canonicalBytes, canonicalDigest, canonicalize, decodeJson, sha256Hex, type JsonLimits } from '../foundation/index.js';
import { currentListingCompleteness } from './applicability.js';
import { classifyDocument } from './documents.js';
import { normalize } from './normalize.js';
import { createStateOverlay, validateStateOverlay, viewSlot } from './overlay.js';
import { NORMALIZER_VERSION } from './rules.js';
import { createEvidenceState, validateEvidenceState, viewKey } from './state.js';
import { validateBundle, type ValidatedObservation } from './validate.js';

/** Version of the adapter rules implemented here (encodings, record derivation, cross-checks). */
export const M1_ADAPTER_VERSION = '0.1.0';

export type AdapterResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issues: readonly M1AdapterIssue[] };

const L = M1_ADAPTER_LIMITS;

/** Bounds of a decoded adapter output (checked before any schema validation). */
export const M1_ADAPTER_READ_LIMITS: JsonLimits = Object.freeze({
  maxBytes: L.maxSerializedBytes,
  maxDepth: L.maxDepth,
  maxStringLength: 4096,
  maxMembers: 32,
  maxElements: L.maxMembersPerListing,
  maxNodes: 2_000_000,
  maxNumberLength: 64,
});

/** Input of `adaptM1Snapshot`. The snapshot and the configuration are untrusted values; nothing is changed. */
export interface M1AdapterInput {
  readonly snapshot: unknown;
  /** The exact bundle bytes the snapshot names by `bundleRaw`. */
  readonly bundleBytes: Uint8Array;
  /** The ingest configuration the snapshot was normalized under. */
  readonly config: unknown;
  /** Optional document bytes by file name, each checked against its recorded disposition. */
  readonly documents?: ReadonlyMap<string, Uint8Array>;
}

// ---------------------------------------------------------------------------
// Helpers

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

class Rejected extends Error {
  readonly issues: readonly M1AdapterIssue[];
  constructor(issues: readonly M1AdapterIssue[]) {
    super('rejected');
    this.issues = issues;
  }
}

/** A message cut to the text bound without splitting a surrogate pair. */
function bounded(text: string, max: number = L.maxTextLength): string {
  if (text.length <= max) return text;
  const cut = text.slice(0, max);
  const last = cut.charCodeAt(cut.length - 1);
  return last >= 0xd800 && last <= 0xdbff ? cut.slice(0, -1) : cut;
}

class Issues {
  readonly list: M1AdapterIssue[] = [];
  private overflow = false;
  add(code: M1AdapterIssueCode, pointer: string, message: string): void {
    if (this.list.length < L.maxIssues - 1) this.list.push({ code, pointer: bounded(pointer, 512), message: bounded(message) });
    else if (!this.overflow) {
      this.overflow = true;
      this.list.push({ code: 'bounds', pointer: '', message: `more than ${String(L.maxIssues - 1)} issues; the rest are not listed` });
    }
  }
  get empty(): boolean {
    return this.list.length === 0;
  }
}

const reject = (code: M1AdapterIssueCode, pointer: string, message: string): never => {
  throw new Rejected([{ code, pointer: bounded(pointer, 512), message: bounded(message) }]);
};

const pointerOf = (path: readonly PropertyKey[]): string => path.map((p) => `/${String(p).replace(/~/g, '~0').replace(/\//g, '~1')}`).join('');

interface SchemaError {
  readonly issues: readonly { readonly code: string; readonly path: readonly PropertyKey[]; readonly message: string }[];
}

function schemaIssues(error: SchemaError, prefix: string): M1AdapterIssue[] {
  const issues = new Issues();
  for (const i of error.issues) issues.add(i.code === 'too_big' ? 'bounds' : 'malformed', prefix + pointerOf(i.path), i.message);
  return issues.list;
}

const fail = <T>(issues: readonly M1AdapterIssue[]): AdapterResult<T> => ({ ok: false, issues: Object.freeze(issues.map((i) => Object.freeze({ ...i }))) });

function canonicalText(value: unknown): string {
  const c = canonicalize(value);
  if (!c.ok) return reject('malformed', '', `not canonicalizable (RFC 8785): ${c.error}`);
  return c.value;
}

function digestOf(value: unknown): string {
  const d = canonicalDigest(value);
  if (!d.ok) return reject('malformed', '', `not canonicalizable (RFC 8785): ${d.error}`);
  return d.value;
}

function structured<T>(operation: () => AdapterResult<T>): AdapterResult<T> {
  try {
    return operation();
  } catch (caught) {
    if (caught instanceof Rejected) return fail(caught.issues);
    throw caught;
  }
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

/** Adapter outputs validated by this module, by object identity. */
const VALIDATED = new WeakSet<object>();

/** Whether `value` is an adapter output validated by this module (identity check). */
export function isValidatedM1AdapterOutput(value: unknown): value is M1OverlayAdapterOutput {
  return typeof value === 'object' && value !== null && VALIDATED.has(value);
}

const UNVALIDATED: readonly M1AdapterIssue[] = Object.freeze([
  Object.freeze({ code: 'unvalidated-output' as const, pointer: '', message: 'the adapter output was not validated by this module (adaptM1Snapshot, readM1AdapterOutput or validateM1AdapterOutput); validate it first' }),
]);

// ---------------------------------------------------------------------------
// Encodings (domain-separated, typed, canonical)

const D_SUBJECT = 'stratovigil.m1-adapter.subject/v1';
const D_SLOT_KEY = 'stratovigil.m1-adapter.slot-key/v1';
const D_PART = 'stratovigil.m1-adapter.listing-part/v1';
const D_RECORD = 'stratovigil.m1-adapter.record/v1';
const D_FACTS = 'stratovigil.m1-adapter.listing-facts/v1';
const D_CONTENT = 'stratovigil.m1-adapter.slot-content/v1';

const SINGLETON = new Set<string>(M1_SINGLETON_CLASSES);
const cardinalityOf = (slotClass: SlotClass): 'singleton' | 'multi' => (SINGLETON.has(slotClass) ? 'singleton' : 'multi');

/** The subject of an M1 owner: a digest of the complete identity id (or unresolved alias), whatever its length. */
export function encodeM1Subject(owner: string): string {
  return `id-${digestOf({ d: D_SUBJECT, owner })}`;
}

/** The overlay slot key of an M1 slot key: the singleton position, or a tagged digest of the typed key. */
export function encodeM1SlotKey(slotKey: SlotKey): OverlaySlotKey {
  if (slotKey.by === 'singleton') return { by: 'singleton' };
  const tag = slotKey.by === 'name' ? 'n' : slotKey.by === 'policy-arn' ? 'p' : 'o';
  return { by: 'name', name: `${tag}-${digestOf({ d: D_SLOT_KEY, slotKey })}` };
}

const slotNameOf = (k: OverlaySlotKey): string => (k.by === 'singleton' ? 'singleton' : k.name);
const existenceAttribute = (slotClass: string, k: OverlaySlotKey): string => `e:${slotClass}:${slotNameOf(k)}`;
const contentAttribute = (slotClass: string, k: OverlaySlotKey): string => `c:${slotClass}:${slotNameOf(k)}`;
const partAttribute = (slotClass: string, observationId: string): string => `l:${slotClass}:${digestOf({ d: D_PART, observationId })}`;
const recordIdOf = (observationId: string, role: M1RecordRole, key: StateKey): string => `r-${digestOf({ d: D_RECORD, observationId, role, key })}`;

const present = (value: string | boolean): ObservedValue => ({ status: 'present', value });
const unavailable = (reason: string): ObservedValue => ({ status: 'unavailable', reason: bounded(reason.length === 0 ? 'unavailable' : reason) });

/** Kinds of a content value; only `document-accepted` and `attached-policy` are usable content. */
const USABLE_CONTENT = ['document-accepted:', 'attached-policy:'];

/** Content value of one slot observation: the kind of the M1 slot document and the digest of what M1 compares. */
export function contentValue(content: SlotDocument | null): string {
  const kind = content === null ? 'none' : content.state === 'document' ? `document-${content.document.state}` : content.state;
  return `${kind}:sha256:${digestOf({ d: D_CONTENT, content })}`;
}

const notCurrent = (a: PolicySlot['applicability']): string => `not current (${a.state})${a.reason === null ? '' : `: ${a.reason}`}`;

// ---------------------------------------------------------------------------
// Input verification: the snapshot must be the M1 normalization of the supplied evidence

interface Verified {
  readonly snapshot: Snapshot;
  readonly byObservation: ReadonlyMap<string, ValidatedObservation>;
  readonly observations: ReadonlyMap<string, SourceObservation>;
  readonly dispositions: ReadonlyMap<string, DocumentDisposition>;
  readonly verifiedDocuments: number;
}

export function checkDocument(file: string, bytes: Uint8Array, d: DocumentDisposition): string | null {
  if (d.state === 'not-retained') {
    if (d.reason === 'over-retention-bound' && bytes.byteLength > MAX_RETAINED_DOCUMENT_BYTES && d.observedSize === bytes.byteLength) return null;
    return `document ${file} is recorded as not retained (${d.reason}), which the supplied bytes contradict`;
  }
  if (d.raw.sha256 !== sha256Hex(bytes) || d.raw.size !== bytes.byteLength) return `document ${file}: the supplied bytes are not the recorded raw evidence`;
  const classified = classifyDocument(bytes);
  if (d.state === 'accepted') {
    if (classified.state !== 'accepted' || sha256Hex(classified.canonical) !== d.canonical.sha256 || classified.canonical.byteLength !== d.canonical.size) return `document ${file}: recorded as accepted with another canonical form`;
    return null;
  }
  if (classified.state === 'accepted' || classified.error.code !== d.code) return `document ${file}: recorded as rejected (${d.code}), which the supplied bytes contradict`;
  return null;
}

/** Every input bound, checked before any evidence is decoded or renormalized. */
function checkBounds(s: Snapshot): void {
  const issues = new Issues();
  if (s.policySlots.length > L.maxSlots) issues.add('bounds', '/snapshot/policySlots', `more than ${String(L.maxSlots)} policy slots`);
  if (s.listings.length > L.maxListings) issues.add('bounds', '/snapshot/listings', `more than ${String(L.maxListings)} listings`);
  let members = 0;
  s.listings.forEach((l, i) => {
    if (l.parts.length > L.maxPartsPerListing) issues.add('bounds', `/snapshot/listings/${String(i)}/parts`, `more than ${String(L.maxPartsPerListing)} parts`);
    if (l.items.length > L.maxMembersPerListing) issues.add('bounds', `/snapshot/listings/${String(i)}/items`, `more than ${String(L.maxMembersPerListing)} listed slots`);
    members += l.items.length;
  });
  if (members > L.maxMembers) issues.add('bounds', '/snapshot/listings', `more than ${String(L.maxMembers)} listed slots over all listings`);
  if (!issues.empty) throw new Rejected(issues.list);
}

function verifyInput(input: M1AdapterInput): Verified {
  const parsedSnapshot = SnapshotSchema.safeParse(input.snapshot);
  if (!parsedSnapshot.success) throw new Rejected(schemaIssues(parsedSnapshot.error, '/snapshot'));
  const parsedConfig = IngestConfig.safeParse(input.config);
  if (!parsedConfig.success) throw new Rejected(schemaIssues(parsedConfig.error, '/config'));
  const s = parsedSnapshot.data;
  checkBounds(s);
  if (s.normalizer.version !== NORMALIZER_VERSION) reject('unsupported', '/snapshot/normalizer/version', `snapshot normalized by version ${s.normalizer.version}; this adapter verifies against ${NORMALIZER_VERSION}`);
  const bytes = input.bundleBytes as unknown;
  if (!(bytes instanceof Uint8Array)) return reject('malformed', '/bundleBytes', 'the bundle bytes must be a Uint8Array');
  if (bytes.byteLength > BUNDLE_LIMITS.maxBytes) reject('bounds', '/bundleBytes', `the bundle exceeds ${String(BUNDLE_LIMITS.maxBytes)} bytes`);
  if (bytes.byteLength !== s.bundleRaw.size || sha256Hex(bytes) !== s.bundleRaw.sha256) reject('evidence-mismatch', '/bundleBytes', 'the bundle bytes are not the raw evidence the snapshot names (bundleRaw)');
  s.observations.forEach((o, i) => {
    if (o.bundleRaw.sha256 !== s.bundleRaw.sha256 || o.bundleRaw.size !== s.bundleRaw.size) reject('evidence-mismatch', `/snapshot/observations/${String(i)}/bundleRaw`, `observation ${o.observationId} names another bundle`);
  });

  // Dispositions as the snapshot records them, one per file.
  const dispositions = new Map<string, DocumentDisposition>();
  s.observations.forEach((o, i) => {
    o.documents.forEach((d, j) => {
      const prev = dispositions.get(d.file);
      if (prev !== undefined && canonicalText(prev) !== canonicalText(d)) reject('evidence-mismatch', `/snapshot/observations/${String(i)}/documents/${String(j)}`, `document ${d.file} has two different dispositions`);
      dispositions.set(d.file, d);
    });
  });
  let verifiedDocuments = 0;
  const suppliedValue = input.documents as unknown;
  if (suppliedValue !== undefined && !(suppliedValue instanceof Map)) return reject('malformed', '/documents', 'the documents must be a Map from file name to bytes');
  const supplied = input.documents ?? new Map<string, Uint8Array>();
  const issues = new Issues();
  for (const file of [...supplied.keys()].sort(byText)) {
    const fileBytes = supplied.get(file);
    const d = dispositions.get(file);
    if (d === undefined || !(fileBytes instanceof Uint8Array)) {
      issues.add('evidence-mismatch', '/documents', `document ${file} is not named by the snapshot or is not bytes`);
      continue;
    }
    const problem = checkDocument(file, fileBytes, d);
    if (problem === null) verifiedDocuments++;
    else issues.add('evidence-mismatch', '/documents', problem);
  }
  if (!issues.empty) throw new Rejected(issues.list);

  // Bundle validation and renormalization with the M1 components.
  const decoded = decodeJson(bytes, BUNDLE_LIMITS);
  if (!decoded.ok) return reject(decoded.error.category === 'out-of-bound' ? 'bounds' : 'decode', `/bundleBytes${decoded.error.pointer ?? ''}`, decoded.error.message);
  const validated = validateBundle(decoded.value);
  if (!validated.ok) {
    const list = new Issues();
    for (const i of validated.issues) list.add('evidence-mismatch', `/bundleBytes${i.pointer}`, `bundle does not validate: ${i.code}: ${i.message}`);
    throw new Rejected(list.list);
  }
  const again = normalize({ validated: validated.value, bundleRaw: s.bundleRaw, config: parsedConfig.data, semanticConfigDigest: s.semanticConfigDigest, documents: dispositions });
  const differing = (Object.keys(again) as (keyof Snapshot)[]).filter((k) => canonicalText(again[k]) !== canonicalText(s[k]));
  if (differing.length > 0) {
    reject('evidence-mismatch', `/snapshot/${differing[0] ?? ''}`, `the snapshot is not the M1 normalization of the bundle, configuration and recorded document dispositions (differs in: ${differing.join(', ')})`);
  }
  return {
    snapshot: s,
    byObservation: new Map(validated.value.observations.map((v) => [v.input.observationId, v] as const)),
    observations: new Map(s.observations.map((o) => [o.observationId, o] as const)),
    dispositions,
    verifiedDocuments,
  };
}

// ---------------------------------------------------------------------------
// Construction

interface Builder {
  readonly v: Verified;
  readonly subjects: Map<string, M1SubjectEntry>;
  readonly ownersBySubject: Map<string, string>;
  readonly records: ObservedRecord[];
  readonly recordTable: M1RecordEntry[];
  readonly recordIds: Set<string>;
  /** Canonical texts of the items of one listing observation (or of one aggregated listing, by listing id). */
  readonly itemTexts: Map<string, ReadonlySet<string>>;
}

function subjectOf(b: Builder, owner: string, existence: M1SubjectEntry['existence']): string {
  const known = b.subjects.get(owner);
  if (known !== undefined) {
    if (known.existence !== existence) reject('derivation-mismatch', '/snapshot', `owner ${owner} has two existences in the snapshot`);
    return known.subject;
  }
  const subject = encodeM1Subject(owner);
  const other = b.ownersBySubject.get(subject);
  if (other !== undefined && other !== owner) reject('encoding-collision', '/snapshot', `owners ${other} and ${owner} encode to one subject`);
  if (b.subjects.size >= L.maxSubjects) reject('bounds', '/snapshot', `more than ${String(L.maxSubjects)} owners`);
  b.ownersBySubject.set(subject, owner);
  b.subjects.set(owner, { subject, owner, existence });
  return subject;
}

function addRecord(b: Builder, observationId: string, role: M1RecordRole, key: StateKey, observation: ObservedValue): string {
  const o = b.v.observations.get(observationId);
  if (o === undefined) return reject('evidence-mismatch', '/snapshot', `evidence ${observationId} is not an observation of the snapshot`);
  const recordId = recordIdOf(observationId, role, key);
  if (b.recordIds.has(recordId)) reject('encoding-collision', '/snapshot', `record id ${recordId} derived twice`);
  if (b.records.length >= L.maxRecords) reject('bounds', '/snapshot', `more than ${String(L.maxRecords)} records`);
  b.recordIds.add(recordId);
  b.records.push({ recordId, key, observation, provenance: { sourceId: o.sourceId, observedAt: o.observedAt, evidence: { kind: 'raw', sha256: b.v.snapshot.bundleRaw.sha256, size: b.v.snapshot.bundleRaw.size } } });
  b.recordTable.push({ recordId, observationId, rawPointer: o.rawPointer, role });
  return recordId;
}

function textsOf(b: Builder, id: string, items: () => readonly SlotKey[]): ReadonlySet<string> {
  const known = b.itemTexts.get(id);
  if (known !== undefined) return known;
  const texts = new Set(items().map((i) => canonicalText(i)));
  b.itemTexts.set(id, texts);
  return texts;
}

/** Canonical item texts of one listing observation, as read from the validated bundle. */
function partItems(b: Builder, observationId: string): ReadonlySet<string> {
  return textsOf(b, `part\u0000${observationId}`, () => {
    const v = b.v.byObservation.get(observationId);
    return v?.content?.kind === 'slot-listing' ? v.content.value.items : [];
  });
}

/** Canonical item texts of one aggregated M1 listing (the union of its usable parts). */
const listingItems = (b: Builder, l: ListingCoverage): ReadonlySet<string> => textsOf(b, `listing\u0000${l.listingId}`, () => l.items);

const ownerClass = (owner: string, slotClass: string): string => `${owner}\u0000${slotClass}`;

interface ListingWork {
  readonly listing: ListingCoverage;
  readonly entry: M1ListingEntry;
}

function buildListing(b: Builder, l: ListingCoverage, at: string): ListingWork {
  const subject = subjectOf(b, l.owner, l.ownerExistence);
  const cardinality = cardinalityOf(l.slotClass);
  const current = l.applicability.state === 'current';
  const parts = l.parts.map((p, i) => {
    const v = b.v.byObservation.get(p.observationId);
    if (v === undefined || v.input.subject.kind !== 'slot-listing' || v.input.subject.slotClass !== l.slotClass) {
      return reject('evidence-mismatch', `${at}/parts/${String(i)}`, `part ${p.observationId} is not a listing observation of class ${l.slotClass}`);
    }
    const content = v.content?.kind === 'slot-listing' ? v.content.value : null;
    const key: StateKey = { subjectKind: M1_SUBJECT_KIND, subject, attribute: partAttribute(l.slotClass, p.observationId) };
    let observation: ObservedValue;
    if (!current) observation = unavailable(`listing ${notCurrent(l.applicability)}`);
    else if (!p.usable || content === null) observation = unavailable(`listing part not usable: ${p.reasons.join('; ')}`);
    // The original listing facts as the source reported them (items, pagination, filters, partial results).
    else observation = present(`listing:sha256:${digestOf({ d: D_FACTS, facts: content })}`);
    const recordId = addRecord(b, p.observationId, 'listing-part', key, observation);
    return { observationId: p.observationId, recordId, usable: p.usable, completeness: p.completeness, presentRecord: observation.status === 'present' };
  });
  const currentComplete = currentListingCompleteness(l) === 'complete';
  let declared: M1ListingEntry['declared'] = 'not-declared';
  let basis: string[] = [];
  if (cardinality === 'multi') {
    declared = currentComplete ? 'complete' : 'incomplete';
    basis = parts.filter((p) => p.presentRecord && (!currentComplete || p.completeness === 'complete')).map((p) => p.recordId).sort(byText);
    if (currentComplete && basis.length === 0) reject('derivation-mismatch', at, 'a current complete listing without a usable complete part');
  }
  return {
    listing: l,
    entry: {
      subject,
      slotClass: l.slotClass,
      cardinality,
      observedCompleteness: l.completeness,
      applicability: l.applicability,
      declared,
      basis,
      parts: parts.map((p) => ({ observationId: p.observationId, recordId: p.recordId, usable: p.usable, completeness: p.completeness })),
      members: l.items.map((k) => ({ ...k })),
    },
  };
}

interface SlotWork {
  readonly slot: PolicySlot | null;
  readonly entry: M1SlotEntry;
}

/**
 * Existence evidence a listing gives one slot: each usable part that lists
 * the slot says it exists; each usable complete part of a complete listing
 * that omits it says it is absent. Mirrors the M1 slot rules.
 */
function listingExistence(b: Builder, listing: ListingCoverage | undefined, slotKey: SlotKey, key: StateKey): string[] {
  if (listing === undefined) return [];
  const wanted = canonicalText(slotKey);
  const ids: string[] = [];
  for (const p of listing.parts) {
    if (!p.usable) continue;
    if (listing.status === 'ok' && partItems(b, p.observationId).has(wanted)) ids.push(addRecord(b, p.observationId, 'listing-existence', key, present(true)));
    else if (listing.completeness === 'complete' && p.completeness === 'complete') ids.push(addRecord(b, p.observationId, 'listing-existence', key, { status: 'absent' }));
  }
  return ids;
}

function buildSlot(b: Builder, s: PolicySlot, listing: ListingCoverage | undefined, at: string): SlotWork {
  const subject = subjectOf(b, s.owner, s.ownerExistence);
  const cardinality = cardinalityOf(s.slotClass);
  if ((cardinality === 'singleton') !== (s.slotKey.by === 'singleton')) reject('unsupported', `${at}/slotKey`, `slot class ${s.slotClass} does not take a ${s.slotKey.by} key`);
  const encoded = encodeM1SlotKey(s.slotKey);
  const eKey: StateKey = { subjectKind: M1_SUBJECT_KIND, subject, attribute: existenceAttribute(s.slotClass, encoded) };
  const cKey: StateKey = { subjectKind: M1_SUBJECT_KIND, subject, attribute: contentAttribute(s.slotClass, encoded) };
  const current = s.applicability.state === 'current';
  const ids: string[] = [];
  for (const observationId of s.evidence) {
    const v = b.v.byObservation.get(observationId);
    const o = b.v.observations.get(observationId);
    if (v === undefined || o === undefined) return reject('evidence-mismatch', `${at}/evidence`, `evidence ${observationId} is not an observation of the bundle`);
    if (v.input.subject.kind === 'slot-listing') continue; // listing evidence: see listingExistence
    if (v.input.subject.kind !== 'policy-slot') return reject('evidence-mismatch', `${at}/evidence`, `evidence ${observationId} is not about a slot or a listing`);
    const usable = current && o.freshness === 'fresh';
    const why = !current ? notCurrent(s.applicability) : `not fresh (${o.freshness})`;
    const existence: ObservedValue = !usable ? unavailable(why) : o.status === 'ok' ? present(true) : o.status === 'evidenced-absent' ? { status: 'absent' } : unavailable(o.reason ?? o.status);
    ids.push(addRecord(b, observationId, 'slot-existence', eKey, existence));
    if (usable && o.status === 'evidenced-absent') continue; // an absent slot has no content
    let content: SlotDocument | null = null;
    if (v.content?.kind === 'policy-slot') {
      const { documentFile, attachedPolicy } = v.content.value;
      if (documentFile !== null) {
        const d = b.v.dispositions.get(documentFile);
        content = d === undefined ? { state: 'none', reason: 'document disposition missing' } : { state: 'document', document: d };
      } else if (attachedPolicy !== null) content = { state: 'attached-policy', target: attachedPolicy };
    }
    const contentObservation: ObservedValue = !usable ? unavailable(why) : o.status === 'ok' ? present(contentValue(content)) : unavailable(o.reason ?? o.status);
    ids.push(addRecord(b, observationId, 'slot-content', cKey, contentObservation));
  }
  if (current) ids.push(...listingExistence(b, listing, s.slotKey, eKey));
  if (ids.length > L.maxRecordsPerSlot) reject('bounds', `${at}/evidence`, `more than ${String(L.maxRecordsPerSlot)} records for one slot`);
  const listedBy = listing !== undefined && listing.status === 'ok' && listingItems(b, listing).has(canonicalText(s.slotKey)) ? listing : undefined;
  return {
    slot: s,
    entry: {
      subject,
      slotClass: s.slotClass,
      slotKey: { ...s.slotKey },
      slotName: encoded.by === 'singleton' ? null : encoded.name,
      existenceAttribute: eKey.attribute,
      contentAttribute: cKey.attribute,
      origin: 'm1-slot',
      m1Status: s.status,
      applicability: s.applicability,
      listed: listedBy === undefined ? 'no' : listedBy.applicability.state === 'current' ? 'current' : 'not-current',
      records: ids.sort(byText),
    },
  };
}

/** The empty singleton position of a complete, current singleton listing that M1 identified no slot for. */
function buildSingletonAbsence(b: Builder, w: ListingWork, at: string): SlotWork {
  const l = w.listing;
  const encoded: OverlaySlotKey = { by: 'singleton' };
  const eKey: StateKey = { subjectKind: M1_SUBJECT_KIND, subject: w.entry.subject, attribute: existenceAttribute(l.slotClass, encoded) };
  const ids: string[] = [];
  for (const p of l.parts) if (p.usable && p.completeness === 'complete') ids.push(addRecord(b, p.observationId, 'listing-existence', eKey, { status: 'absent' }));
  if (ids.length === 0) reject('derivation-mismatch', at, 'a current complete singleton listing without a usable complete part');
  return {
    slot: null,
    entry: {
      subject: w.entry.subject,
      slotClass: l.slotClass,
      slotKey: { by: 'singleton' },
      slotName: null,
      existenceAttribute: eKey.attribute,
      contentAttribute: contentAttribute(l.slotClass, encoded),
      origin: 'singleton-listing',
      m1Status: null,
      applicability: l.applicability,
      listed: 'no',
      records: ids.sort(byText),
    },
  };
}

const slotRefOf = (e: Pick<M1SlotEntry, 'subject' | 'slotClass' | 'slotName'>) => ({
  subjectKind: M1_SUBJECT_KIND,
  subject: e.subject,
  slotClass: e.slotClass,
  slotKey: e.slotName === null ? ({ by: 'singleton' } as const) : ({ by: 'name', name: e.slotName } as const),
});

const slotClassDeclarations = () => [...SlotClass.options].sort(byText).map((slotClass) => ({ slotClass, subjectKind: M1_SUBJECT_KIND, cardinality: cardinalityOf(slotClass) }));

/**
 * Cross-check: the overlay view of every M1 slot agrees with its M1 status as
 * it applies now. A not-current slot is unknown; a presence conflict is
 * conflicting; content M1 calls known is one usable content value; content
 * M1 calls conflicting is conflicting.
 */
function crossCheck(snapshot: Snapshot, state: EvidenceState, overlay: StateOverlay, works: readonly SlotWork[]): void {
  const conflicts = new Set(snapshot.conflicts.map((c) => `${c.subject}\u0000${c.predicate}`));
  const issues = new Issues();
  for (const w of works) {
    const view = viewSlot(overlay, state, slotRefOf(w.entry));
    if (!view.ok) {
      issues.add('derivation-mismatch', '/slots', `no overlay view for a bound slot: ${view.issues[0]?.message ?? ''}`);
      continue;
    }
    const got = view.value.observed.status;
    const s = w.slot;
    if (s === null) {
      if (got !== 'known-absent') issues.add('derivation-mismatch', '/slots', `empty singleton position of a complete listing viewed as ${got}`);
      continue;
    }
    const current = s.applicability.state === 'current';
    const expected = !current ? 'unknown' : conflicts.has(`${s.slotId}\u0000slot.presence`) ? 'conflicting' : s.status === 'known-absent' ? 'known-absent' : s.status === 'unknown' ? 'unknown' : 'present';
    if (got !== expected) issues.add('derivation-mismatch', '/slots', `slot ${s.slotId}: overlay view ${got}, M1 status as it applies now ${expected}`);
    const content = viewKey(state, { subjectKind: M1_SUBJECT_KIND, subject: w.entry.subject, attribute: w.entry.contentAttribute });
    if (!content.ok) {
      issues.add('derivation-mismatch', '/slots', `no content view for slot ${s.slotId}`);
      continue;
    }
    const value = content.value.value?.status === 'present' ? content.value.value.value : null;
    const usable = typeof value === 'string' && USABLE_CONTENT.some((k) => value.startsWith(k));
    if (!current && content.value.status !== 'unknown') issues.add('derivation-mismatch', '/slots', `slot ${s.slotId} is not current but its content is ${content.value.status}`);
    if (current && s.status === 'present' && !(content.value.status === 'observed' && usable)) issues.add('derivation-mismatch', '/slots', `slot ${s.slotId}: M1 content known, content view ${content.value.status}`);
    if (current && s.status === 'present-content-unknown' && usable && content.value.status === 'observed') issues.add('derivation-mismatch', '/slots', `slot ${s.slotId}: M1 content unknown, content view usable`);
    if (current && conflicts.has(`${s.slotId}\u0000slot.content`) && content.value.status !== 'conflicting') issues.add('derivation-mismatch', '/slots', `slot ${s.slotId}: M1 content conflict, content view ${content.value.status}`);
  }
  if (!issues.empty) throw new Rejected(issues.list);
}

function wrapped(code: 'state-rejected' | 'overlay-rejected', issues: readonly { readonly code: string; readonly pointer: string; readonly message: string }[]): never {
  const list = new Issues();
  for (const i of issues) list.add(code, i.pointer, `${i.code}: ${i.message}`);
  throw new Rejected(list.list);
}

function adapt(input: M1AdapterInput): AdapterResult<M1OverlayAdapterOutput> {
  const v = verifyInput(input);
  const s = v.snapshot;
  const b: Builder = { v, subjects: new Map(), ownersBySubject: new Map(), records: [], recordTable: [], recordIds: new Set(), itemTexts: new Map() };

  const listingWorks = s.listings.map((l, i) => buildListing(b, l, `/snapshot/listings/${String(i)}`));
  const listingByOwner = new Map(s.listings.map((l) => [ownerClass(l.owner, l.slotClass), l] as const));
  const slotWorks = s.policySlots.map((p, i) => buildSlot(b, p, listingByOwner.get(ownerClass(p.owner, p.slotClass)), `/snapshot/policySlots/${String(i)}`));
  const withSlot = new Set(s.policySlots.map((p) => ownerClass(p.owner, p.slotClass)));
  listingWorks.forEach((w, i) => {
    const l = w.listing;
    if (w.entry.cardinality === 'singleton' && currentListingCompleteness(l) === 'complete' && l.items.length === 0 && !withSlot.has(ownerClass(l.owner, l.slotClass))) {
      slotWorks.push(buildSingletonAbsence(b, w, `/snapshot/listings/${String(i)}`));
    }
  });
  if (slotWorks.length > L.maxSlots) reject('bounds', '/snapshot/policySlots', `more than ${String(L.maxSlots)} bound slots`);

  // Slot encodings: one position per (owner, class, key), collisions rejected.
  const positions = new Map<string, string>();
  for (const w of slotWorks) {
    const position = `${w.entry.subject}\u0000${w.entry.slotClass}\u0000${w.entry.slotName ?? ''}`;
    const original = canonicalText(w.entry.slotKey);
    const prev = positions.get(position);
    if (prev !== undefined) reject(prev === original ? 'derivation-mismatch' : 'encoding-collision', '/snapshot/policySlots', prev === original ? `slot ${original} appears twice` : `slot keys ${prev} and ${original} encode to one slot`);
    positions.set(position, original);
  }

  const sources = [...new Set(s.observations.map((o) => o.sourceId))].sort(byText);
  if (sources.length === 0) reject('unsupported', '/snapshot/observations', 'the snapshot has no observation to adapt');
  const state = createEvidenceState({
    schema: EVIDENCE_STATE_SEED_SCHEMA,
    scope: { scopeId: M1_ADAPTER_SCOPE_ID, subjectKinds: [M1_SUBJECT_KIND], sources, reviewers: [] },
    records: [...b.records].sort((x, y) => byText(x.recordId, y.recordId)),
    annotations: [],
  });
  if (!state.ok) return wrapped('state-rejected', state.issues);

  const bindings: SlotBinding[] = slotWorks.map((w) => ({ slot: slotRefOf(w.entry), key: { subjectKind: M1_SUBJECT_KIND, subject: w.entry.subject, attribute: w.entry.existenceAttribute } }));
  const listings: ListingDeclaration[] = listingWorks
    .filter((w) => w.entry.declared !== 'not-declared')
    .map((w) => ({ owner: { subjectKind: M1_SUBJECT_KIND, subject: w.entry.subject }, slotClass: w.entry.slotClass, completeness: w.entry.declared === 'complete' ? 'complete' : 'incomplete', basis: w.entry.basis }));
  const overlay = createStateOverlay(state.value, {
    schema: STATE_OVERLAY_SEED_SCHEMA,
    base: { stateDigest: state.value.stateDigest, observedDigest: state.value.observedDigest },
    scope: { overlayId: M1_ADAPTER_SCOPE_ID, slotClasses: slotClassDeclarations(), writers: [M1_ADAPTER_WRITER] },
    bindings,
    listings,
  });
  if (!overlay.ok) return wrapped('overlay-rejected', overlay.issues);

  crossCheck(s, state.value, overlay.value, slotWorks);

  const body: M1OverlayAdapterBody = {
    schema: M1_OVERLAY_ADAPTER_SCHEMA,
    contractVersion: M1_OVERLAY_ADAPTER_CONTRACT_VERSION,
    input: {
      snapshotDigest: digestOf(s),
      bundleId: s.bundleId,
      bundleRaw: { kind: 'raw', sha256: s.bundleRaw.sha256, size: s.bundleRaw.size },
      semanticConfigDigest: s.semanticConfigDigest,
      analysisAsOf: s.analysisAsOf,
      normalizerVersion: s.normalizer.version,
      documents: { named: v.dispositions.size, verified: v.verifiedDocuments },
    },
    state: state.value,
    overlay: overlay.value,
    subjects: [...b.subjects.values()].sort((x, y) => byText(x.subject, y.subject)),
    slots: slotWorks.map((w) => w.entry).sort((x, y) => byText(slotOrder(x), slotOrder(y))),
    listings: listingWorks.map((w) => w.entry).sort((x, y) => byText(listingOrder(x), listingOrder(y))),
    records: [...b.recordTable].sort((x, y) => byText(x.recordId, y.recordId)),
  };
  return seal(body, state.value, overlay.value);
}

const slotOrder = (e: M1SlotEntry): string => `${e.subject}\u0000${e.slotClass}\u0000${e.slotName ?? ''}`;
const listingOrder = (e: M1ListingEntry): string => `${e.subject}\u0000${e.slotClass}`;

/** Adds the digest, checks the output bound, freezes the result and records it as validated. */
function seal(body: M1OverlayAdapterBody, state: EvidenceState, overlay: StateOverlay): AdapterResult<M1OverlayAdapterOutput> {
  // The validated state and overlay are kept by identity, so the views of their modules accept them.
  const output: M1OverlayAdapterOutput = deepFreeze({ ...body, state, overlay, artifactDigest: digestOf({ ...body, state, overlay }) });
  const bytes = canonicalBytes(output);
  if (!bytes.ok) return reject('malformed', '', bytes.error);
  if (bytes.value.length > L.maxSerializedBytes) return reject('bounds', '', `the adapter output exceeds ${String(L.maxSerializedBytes)} canonical bytes`);
  VALIDATED.add(output);
  return { ok: true, value: output };
}

/**
 * Translates the policy-slot and listing evidence of an M1 snapshot into an
 * evidence state, a seed overlay and correspondence tables. The snapshot
 * must be the M1 normalization of the supplied bundle bytes under the
 * supplied configuration; anything else is rejected with structured issues.
 */
export function adaptM1Snapshot(input: M1AdapterInput): AdapterResult<M1OverlayAdapterOutput> {
  return structured(() => adapt(input));
}

// ---------------------------------------------------------------------------
// Serialization and checked read

/** RFC 8785 canonical bytes of an output validated by this module. */
export function serializeM1AdapterOutput(output: M1OverlayAdapterOutput): AdapterResult<Uint8Array> {
  if (!isValidatedM1AdapterOutput(output)) return fail(UNVALIDATED);
  const bytes = canonicalBytes(output);
  return bytes.ok ? { ok: true, value: bytes.value } : fail([{ code: 'malformed', pointer: '', message: bytes.error }]);
}

/** Reads a serialized output under the read bounds and checks it as `validateM1AdapterOutput` does. */
export function readM1AdapterOutput(bytes: Uint8Array): AdapterResult<M1OverlayAdapterOutput> {
  const decoded = decodeJson(bytes, M1_ADAPTER_READ_LIMITS);
  if (!decoded.ok) return fail([{ code: decoded.error.category === 'out-of-bound' ? 'bounds' : 'decode', pointer: decoded.error.pointer ?? '', message: decoded.error.message }]);
  return structured(() => check(decoded.value));
}

/**
 * Checks an in-memory output: the evidence state and the overlay are
 * validated by their modules, every encoding is recomputed from the original
 * value in the tables, the tables must match the records, bindings and
 * listing declarations exactly (each slot citing exactly the records of its
 * keys, each listing-part record cited by exactly one listing), and the
 * digest must match. Internal
 * consistency only: the M1 evidence itself is checked by `adaptM1Snapshot`.
 */
export function validateM1AdapterOutput(value: unknown): AdapterResult<M1OverlayAdapterOutput> {
  if (isValidatedM1AdapterOutput(value)) return { ok: true, value };
  return structured(() => check(value));
}

function check(value: unknown): AdapterResult<M1OverlayAdapterOutput> {
  const parsed = M1OverlayAdapterOutput.safeParse(value);
  if (!parsed.success) return fail(schemaIssues(parsed.error, ''));
  const o = parsed.data;
  const state = validateEvidenceState(o.state);
  if (!state.ok) return wrapped('state-rejected', state.issues);
  const overlay = validateStateOverlay(o.overlay, state.value);
  if (!overlay.ok) return wrapped('overlay-rejected', overlay.issues);
  const issues = new Issues();
  const bad = (pointer: string, message: string): void => {
    issues.add('integrity-mismatch', pointer, message);
  };

  if (canonicalText(state.value.scope.subjectKinds) !== canonicalText([M1_SUBJECT_KIND]) || state.value.scope.scopeId !== M1_ADAPTER_SCOPE_ID) bad('/state/scope', 'not an adapter evidence state');
  if (canonicalText(overlay.value.scope) !== canonicalText({ overlayId: M1_ADAPTER_SCOPE_ID, slotClasses: slotClassDeclarations(), writers: [M1_ADAPTER_WRITER] })) bad('/overlay/scope', 'not an adapter overlay scope');
  if (overlay.value.generation !== 0) bad('/overlay/generation', 'an adapter output holds a seed overlay');

  // Subjects: recomputed encodings, unique.
  const subjects = new Set<string>();
  const owners = new Set<string>();
  o.subjects.forEach((e, i) => {
    if (encodeM1Subject(e.owner) !== e.subject) bad(`/subjects/${String(i)}`, 'the subject is not the encoding of its owner');
    if (subjects.has(e.subject) || owners.has(e.owner)) bad(`/subjects/${String(i)}`, 'subject or owner listed twice');
    subjects.add(e.subject);
    owners.add(e.owner);
  });

  // Records: table ids are exactly the state records; ids recomputed from observation, role and key.
  const stateRecords = new Map(state.value.records.map((r) => [r.recordId, r] as const));
  const table = new Map<string, M1RecordEntry>();
  o.records.forEach((e, i) => {
    const r = stateRecords.get(e.recordId);
    if (r === undefined) bad(`/records/${String(i)}`, `record ${e.recordId} is not in the evidence state`);
    else {
      if (recordIdOf(e.observationId, e.role, r.key) !== e.recordId) bad(`/records/${String(i)}`, `record ${e.recordId} is not the encoding of its observation, role and key`);
      const prefix = e.role === 'listing-part' ? 'l:' : e.role === 'slot-content' ? 'c:' : 'e:';
      if (!r.key.attribute.startsWith(prefix)) bad(`/records/${String(i)}`, `record ${e.recordId} has role ${e.role} but attribute ${r.key.attribute}`);
      if (r.provenance.evidence.kind !== 'raw' || r.provenance.evidence.sha256 !== o.input.bundleRaw.sha256 || r.provenance.evidence.size !== o.input.bundleRaw.size) bad(`/records/${String(i)}`, `record ${e.recordId} does not cite the adapted bundle`);
      if (!subjects.has(r.key.subject)) bad(`/records/${String(i)}`, `record ${e.recordId} is about an unlisted subject`);
    }
    if (table.has(e.recordId)) bad(`/records/${String(i)}`, `record ${e.recordId} listed twice`);
    table.set(e.recordId, e);
  });
  if (table.size !== stateRecords.size) bad('/records', 'the record table does not cover every record of the evidence state');

  // Slots: recomputed encodings and attributes; bindings exactly the slots.
  const expectedBindings: SlotBinding[] = [];
  const positions = new Set<string>();
  o.slots.forEach((e, i) => {
    const at = `/slots/${String(i)}`;
    const encoded = encodeM1SlotKey(e.slotKey);
    if ((cardinalityOf(e.slotClass) === 'singleton') !== (e.slotKey.by === 'singleton')) bad(at, `slot class ${e.slotClass} does not take a ${e.slotKey.by} key`);
    if ((encoded.by === 'singleton' ? null : encoded.name) !== e.slotName) bad(at, 'the slot name is not the encoding of its slot key');
    if (e.existenceAttribute !== existenceAttribute(e.slotClass, encoded) || e.contentAttribute !== contentAttribute(e.slotClass, encoded)) bad(at, 'attributes are not derived from the slot');
    if (!subjects.has(e.subject)) bad(at, 'the slot owner is not a listed subject');
    if ((e.origin === 'm1-slot') !== (e.m1Status !== null)) bad(at, 'an M1 slot has an M1 status, and only an M1 slot has one');
    const position = slotOrder(e);
    if (positions.has(position)) bad(at, 'slot listed twice');
    positions.add(position);
    for (const id of e.records) {
      const r = stateRecords.get(id);
      if (r === undefined || r.key.subject !== e.subject || (r.key.attribute !== e.existenceAttribute && r.key.attribute !== e.contentAttribute)) bad(at, `record ${id} is not about this slot`);
    }
    expectedBindings.push({ slot: slotRefOf(e), key: { subjectKind: M1_SUBJECT_KIND, subject: e.subject, attribute: e.existenceAttribute } });
  });
  const bindingText = (list: readonly SlotBinding[]): string => canonicalText([...list.map((x) => canonicalText(x))].sort(byText));
  if (bindingText(expectedBindings) !== bindingText(overlay.value.bindings)) bad('/overlay/bindings', 'the overlay bindings are not exactly the bound slots of the table');

  // Listings: declarations exactly the multi-class entries; parts and basis are listing-part records.
  const expectedListings: ListingDeclaration[] = [];
  o.listings.forEach((e, i) => {
    const at = `/listings/${String(i)}`;
    if (!subjects.has(e.subject)) bad(at, 'the listing owner is not a listed subject');
    if (e.cardinality !== cardinalityOf(e.slotClass)) bad(at, 'wrong cardinality');
    if ((e.cardinality === 'singleton') !== (e.declared === 'not-declared')) bad(at, 'only a singleton class takes no declaration');
    if (e.declared === 'complete' && (e.observedCompleteness !== 'complete' || e.applicability.state !== 'current')) bad(at, 'declared complete without a current observed completeness');
    const partIds = new Set<string>();
    for (const p of e.parts) {
      const t = table.get(p.recordId);
      if (t?.role !== 'listing-part' || t.observationId !== p.observationId) bad(at, `part ${p.observationId} does not name its listing-part record`);
      const r = stateRecords.get(p.recordId);
      if (r !== undefined && (r.key.subject !== e.subject || r.key.attribute !== partAttribute(e.slotClass, p.observationId))) bad(at, `part ${p.observationId} names a record of another listing`);
      partIds.add(p.recordId);
    }
    if (e.basis.some((id) => !partIds.has(id))) bad(at, 'the basis cites a record outside the listing parts');
    for (const m of e.members) if ((cardinalityOf(e.slotClass) === 'singleton') !== (m.by === 'singleton')) bad(at, 'a member key of the wrong form');
    if (e.declared !== 'not-declared') expectedListings.push({ owner: { subjectKind: M1_SUBJECT_KIND, subject: e.subject }, slotClass: e.slotClass, completeness: e.declared, basis: e.basis });
  });
  const listingText = (list: readonly ListingDeclaration[]): string => canonicalText([...list.map((x) => canonicalText(x))].sort(byText));
  if (listingText(expectedListings) !== listingText(overlay.value.listings)) bad('/overlay/listings', 'the overlay listing declarations are not exactly the declared listings of the table');

  // Completeness of the tables: every slot cites exactly the records of its two keys, and every
  // listing-part record is the part of exactly one listing; no record stands outside the tables.
  const slotOfKey = new Map<string, number>();
  o.slots.forEach((e, i) => {
    slotOfKey.set(`${e.subject}\u0000${e.existenceAttribute}`, i);
    slotOfKey.set(`${e.subject}\u0000${e.contentAttribute}`, i);
  });
  const ofSlot: string[][] = o.slots.map(() => []);
  const partCitations = new Map<string, number>();
  for (const e of o.listings) for (const p of e.parts) partCitations.set(p.recordId, (partCitations.get(p.recordId) ?? 0) + 1);
  o.records.forEach((e, i) => {
    const r = stateRecords.get(e.recordId);
    if (r === undefined) return;
    if (e.role === 'listing-part') {
      if (partCitations.get(e.recordId) !== 1) bad(`/records/${String(i)}`, `listing-part record ${e.recordId} is not the part of exactly one listing`);
      return;
    }
    const slot = slotOfKey.get(`${r.key.subject}\u0000${r.key.attribute}`);
    if (slot === undefined) bad(`/records/${String(i)}`, `record ${e.recordId} is about no slot of the table`);
    else ofSlot[slot]?.push(e.recordId);
  });
  o.slots.forEach((e, i) => {
    if (canonicalText([...(ofSlot[i] ?? [])].sort(byText)) !== canonicalText(e.records)) bad(`/slots/${String(i)}`, 'the slot does not cite exactly the records of its keys, in order');
  });

  const ordered = (list: readonly string[]): boolean => list.every((x, i) => i === 0 || (list[i - 1] ?? '') < x);
  if (!ordered(o.subjects.map((e) => e.subject)) || !ordered(o.slots.map(slotOrder)) || !ordered(o.listings.map(listingOrder)) || !ordered(o.records.map((e) => e.recordId))) bad('', 'tables are not in canonical order');
  if (!issues.empty) return fail(issues.list);

  const { artifactDigest, ...rest } = o;
  const body: M1OverlayAdapterBody = { ...rest, state: state.value, overlay: overlay.value };
  if (digestOf(body) !== artifactDigest) return fail([{ code: 'integrity-mismatch', pointer: '/artifactDigest', message: 'the stored digest does not match the content (recomputed)' }]);
  return seal(body, state.value, overlay.value);
}

// ---------------------------------------------------------------------------
// Views

/** One M1 slot as the adapter output holds it: the table entry, the overlay view (existence) and the content view. */
export interface M1SlotInspection {
  /** The slot table entry; null when the slot is not bound (its overlay view may still be derived from a complete listing). */
  readonly entry: M1SlotEntry | null;
  readonly existence: SlotView;
  /** The view of the content key; null when the slot is not bound. */
  readonly content: StateView | null;
}

/** Inspects one M1 slot (owner id, class and original slot key) in a validated output. */
export function inspectM1Slot(output: M1OverlayAdapterOutput, owner: string, slotClass: SlotClass, slotKey: SlotKey): AdapterResult<M1SlotInspection> {
  if (!isValidatedM1AdapterOutput(output)) return fail(UNVALIDATED);
  return structured(() => {
    if ((cardinalityOf(slotClass) === 'singleton') !== (slotKey.by === 'singleton')) return reject('unsupported', '/slotKey', `slot class ${slotClass} does not take a ${slotKey.by} key`);
    const subject = encodeM1Subject(owner);
    const encoded = encodeM1SlotKey(slotKey);
    const slotName = encoded.by === 'singleton' ? null : encoded.name;
    const entry = output.slots.find((e) => e.subject === subject && e.slotClass === slotClass && e.slotName === slotName) ?? null;
    const existence = viewSlot(output.overlay, output.state, slotRefOf({ subject, slotClass, slotName }));
    if (!existence.ok) return reject('derivation-mismatch', '/slot', `no overlay view: ${existence.issues[0]?.message ?? ''}`);
    let content: StateView | null = null;
    if (entry !== null) {
      const c = viewKey(output.state, { subjectKind: M1_SUBJECT_KIND, subject, attribute: entry.contentAttribute });
      if (!c.ok) return reject('derivation-mismatch', '/slot', 'no content view');
      content = c.value;
    }
    return { ok: true, value: deepFreeze({ entry, existence: existence.value, content }) };
  });
}

/** The listing entry of an owner and class: observed and declared completeness, parts and the enumerated members. */
export function m1ListingOf(output: M1OverlayAdapterOutput, owner: string, slotClass: SlotClass): AdapterResult<M1ListingEntry | null> {
  if (!isValidatedM1AdapterOutput(output)) return fail(UNVALIDATED);
  return structured(() => {
    const subject = encodeM1Subject(owner);
    return { ok: true, value: output.listings.find((e) => e.subject === subject && e.slotClass === slotClass) ?? null };
  });
}

