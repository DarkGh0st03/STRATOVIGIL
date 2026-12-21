// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Defensive M1 + IAM group → overlay adapter, contract v0.2 (M4a):
 * translates the informational group evidence of one normalized
 * group-evidence artefact, next to the M1 policy-slot evidence of one
 * snapshot, into one validated evidence state and one seed overlay, with
 * correspondence tables (`domain/group-overlay-adapter.ts`). Pure; no input
 * is changed.
 *
 * Properties, each covered by test/evidence/group-adapter*.test.ts:
 * - M1 part unchanged: the M1 snapshot is adapted by `adaptM1Snapshot`; its
 *   v0.1 output is embedded as it is, and the combined state and overlay
 *   hold its records, bindings and declarations exactly, so every M1 slot
 *   view is the same as in the v0.1 output (checked);
 * - evidence-bound: the group evidence is accepted only if it is exactly
 *   `normalizeGroupEvidence` of the supplied group-bundle bytes (digest-bound
 *   by `bundleRaw`), validated by `validateGroupBundle`, under the supplied
 *   group configuration (whose digest the normalizer derives) and the
 *   document dispositions the evidence records. Supplied group documents are
 *   checked against their disposition. Listing facts are read from the
 *   validated bundle;
 * - scope-bound: the group evidence must be judged at the analysis time of
 *   the M1 snapshot, in its partition, over accounts of its scope;
 * - separated: group-evidence owners have their own subject kind, so no
 *   group record shares a key with an M1 record, and the group classes are
 *   new classes. Identities keep entity type, account, native id and
 *   incarnation: a user and a group of one name, or two incarnations of one
 *   group, are distinct subjects;
 * - informational: memberships are recorded as observed (existence,
 *   provenance, applicability); no inherited or effective permission and no
 *   authorization effect is derived from them;
 * - faithful: one record per observation, role and key; non-current
 *   inventories give only `unavailable` records; inventories are declared
 *   complete only when the group evidence calls them complete (and so
 *   current) and, for a membership inventory, every entry is attributed to
 *   an identity with a recorded unique id, with their usable complete parts
 *   as basis. The completeness
 *   the group evidence observed is recorded next to the declaration and is
 *   not changed by it: a listing can be acquired completely and still not
 *   establish which identified slots are absent;
 * - directional: a membership is recorded as each direction observed it. A
 *   membership one direction lists and a complete listing of the other
 *   direction omits stays observed where it was observed, is named by
 *   `groupMembershipContradictionsOf`, and resolves nothing. The two
 *   directions are compared here again, from the tables; an inventory whose
 *   recorded completeness differs from the result rejects the output;
 * - cross-checked: the view of every group slot must agree with the group
 *   evidence as it applies now; any disagreement rejects the output;
 * - selection recorded: the files whose bytes were checked, of both sources,
 *   are recorded, sorted, inside the artefact digest;
 * - bounded, deterministic, collision-checked; validated boundary.
 */
import {
  BUNDLE_LIMITS,
  EVIDENCE_STATE_SEED_SCHEMA,
  GROUP_ADAPTER_LIMITS,
  GROUP_ADAPTER_SCOPE_ID,
  GROUP_ADAPTER_WRITER,
  GROUP_OVERLAY_ADAPTER_CONTRACT_VERSION,
  GROUP_OVERLAY_ADAPTER_SCHEMA,
  GROUP_SUBJECT_KIND,
  GroupEvidence as GroupEvidenceSchema,
  GroupEvidenceConfig,
  GroupOverlayAdapterOutput,
  GroupSlotClass,
  IngestConfig,
  M1_SUBJECT_KIND,
  STATE_OVERLAY_SEED_SCHEMA,
  type DocumentDisposition,
  type DocumentEvidence,
  type DocumentSelection,
  type EvidenceState,
  type GroupAdapterIssue,
  type GroupAdapterIssueCode,
  type GroupEvidence,
  type GroupListingEntry,
  type GroupOverlayAdapterBody,
  type GroupRecordEntry,
  type GroupRecordRole,
  type GroupSlotEntry,
  type GroupSlotKey,
  type GroupSubjectEntry,
  type InventoryPart,
  type ListingDeclaration,
  type M1OverlayAdapterOutput,
  type ObservedRecord,
  type ObservedValue,
  type ReferenceResolution,
  type SlotBinding,
  type SlotClassDeclaration,
  type StateKey,
  type StateOverlay,
} from '../domain/index.js';
import { canonicalBytes, canonicalDigest, canonicalize, decodeJson, sha256Hex, type JsonLimits } from '../foundation/index.js';
import { GROUP_EVIDENCE_VERSION, normalizeGroupEvidence } from './group-normalize.js';
import { validateGroupBundle, type ValidatedGroupObservation } from './group-validate.js';
import { adaptM1Snapshot, checkDocument, encodeM1Subject, isValidatedM1AdapterOutput, validateM1AdapterOutput, type M1AdapterInput } from './m1-adapter.js';
import { createStateOverlay, validateStateOverlay, viewSlot } from './overlay.js';
import { createEvidenceState, validateEvidenceState, viewKey } from './state.js';

/** Version of the group adapter rules implemented here (encodings, record derivation, cross-checks). */
export const GROUP_ADAPTER_VERSION = '0.4.0';

export type GroupAdapterResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issues: readonly GroupAdapterIssue[] };

const L = GROUP_ADAPTER_LIMITS;

/** Bounds of a decoded v0.2 output (checked before any schema validation). */
export const GROUP_ADAPTER_READ_LIMITS: JsonLimits = Object.freeze({
  maxBytes: L.maxSerializedBytes,
  maxDepth: L.maxDepth,
  maxStringLength: 8192,
  maxMembers: 32,
  maxElements: L.maxSelectedDocuments,
  maxNodes: 4_000_000,
  maxNumberLength: 64,
});

/** The group part of the input. The evidence and the configuration are untrusted values; nothing is changed. */
export interface GroupEvidenceInput {
  /** The normalized group evidence (`stratovigil.group-evidence/v0.2`). */
  readonly evidence: unknown;
  /** The exact group-bundle bytes the evidence names by `bundleRaw`. */
  readonly bundleBytes: Uint8Array;
  /** The group-evidence configuration the evidence was normalized under. */
  readonly config: unknown;
  /** Optional group document bytes by file name, each checked against its recorded disposition. */
  readonly documents?: ReadonlyMap<string, Uint8Array>;
}

/** Input of `adaptGroupEvidence`: the M1 input of `adaptM1Snapshot` and the group input. */
export interface GroupAdapterInput {
  readonly m1: M1AdapterInput;
  readonly group: GroupEvidenceInput;
}

/**
 * Input of `adaptGroupEvidenceOver`: an M1 output validated by the M1 adapter
 * module, the files of its document selection, the scope of its ingest
 * configuration, and the group input. The caller establishes that the
 * selection is the one the M1 output was produced with (`adaptGroupEvidence`
 * does, by adapting the M1 snapshot itself; the group lineage does, by the
 * M1 lineage verification).
 */
export interface GroupAdapterOverInput {
  readonly m1: M1OverlayAdapterOutput;
  readonly m1DocumentFiles: readonly string[];
  readonly m1Scope: { readonly partition: string; readonly accountIds: readonly string[] };
  readonly group: GroupEvidenceInput;
}

// ---------------------------------------------------------------------------
// Helpers

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

class Rejected extends Error {
  readonly issues: readonly GroupAdapterIssue[];
  constructor(issues: readonly GroupAdapterIssue[]) {
    super('rejected');
    this.issues = issues;
  }
}

function bounded(text: string, max: number = L.maxTextLength): string {
  if (text.length <= max) return text;
  const cut = text.slice(0, max);
  const last = cut.charCodeAt(cut.length - 1);
  return last >= 0xd800 && last <= 0xdbff ? cut.slice(0, -1) : cut;
}

class Issues {
  readonly list: GroupAdapterIssue[] = [];
  private overflow = false;
  add(code: GroupAdapterIssueCode, pointer: string, message: string): void {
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

const reject = (code: GroupAdapterIssueCode, pointer: string, message: string): never => {
  throw new Rejected([{ code, pointer: bounded(pointer, 512), message: bounded(message) }]);
};

const pointerOf = (path: readonly PropertyKey[]): string => path.map((p) => `/${String(p).replace(/~/g, '~0').replace(/\//g, '~1')}`).join('');

interface SchemaError {
  readonly issues: readonly { readonly code: string; readonly path: readonly PropertyKey[]; readonly message: string }[];
}

function schemaIssues(error: SchemaError, prefix: string): GroupAdapterIssue[] {
  const issues = new Issues();
  for (const i of error.issues) issues.add(i.code === 'too_big' ? 'bounds' : 'malformed', prefix + pointerOf(i.path), i.message);
  return issues.list;
}

const fail = <T>(issues: readonly GroupAdapterIssue[]): GroupAdapterResult<T> => ({ ok: false, issues: Object.freeze(issues.map((i) => Object.freeze({ ...i }))) });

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

function structured<T>(operation: () => GroupAdapterResult<T>): GroupAdapterResult<T> {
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

/** v0.2 outputs validated by this module, by object identity. */
const VALIDATED = new WeakSet<object>();

/** Whether `value` is a v0.2 output validated by this module (identity check). */
export function isValidatedGroupAdapterOutput(value: unknown): value is GroupOverlayAdapterOutput {
  return typeof value === 'object' && value !== null && VALIDATED.has(value);
}

const UNVALIDATED: readonly GroupAdapterIssue[] = Object.freeze([
  Object.freeze({ code: 'unvalidated-output' as const, pointer: '', message: 'the output was not validated by this module (adaptGroupEvidence, readGroupAdapterOutput or validateGroupAdapterOutput); validate it first' }),
]);

function wrapped(code: 'state-rejected' | 'overlay-rejected' | 'm1-rejected', issues: readonly { readonly code: string; readonly pointer: string; readonly message: string }[]): never {
  const list = new Issues();
  for (const i of issues) list.add(code, i.pointer, `${i.code}: ${i.message}`);
  throw new Rejected(list.list);
}

// ---------------------------------------------------------------------------
// Encodings

const D_MEMBER = 'stratovigil.group-adapter.membership-key/v1';
const D_USER_GROUP = 'stratovigil.group-adapter.user-group-key/v1';
const D_SLOT_KEY = 'stratovigil.group-adapter.slot-key/v1';
const D_PART = 'stratovigil.group-adapter.listing-part/v1';
const D_RECORD = 'stratovigil.group-adapter.record/v1';
const D_FACTS = 'stratovigil.group-adapter.listing-facts/v1';
const D_CONTENT = 'stratovigil.group-adapter.document-content/v1';

const POLICY_CLASSES = new Set<string>(['group-inline-policy', 'group-managed-attachment']);
/** The key form of each group class. */
const KEY_FORM: Readonly<Record<GroupSlotClass, GroupSlotKey['by']>> = {
  'group-membership': 'member',
  'user-group-membership': 'group',
  'group-inline-policy': 'name',
  'group-managed-attachment': 'policy-arn',
};

/** The encoded slot name of a group slot key: a tagged digest of the typed key, domain-separated by class family. */
export function encodeGroupSlotKey(slotKey: GroupSlotKey): string {
  switch (slotKey.by) {
    case 'member':
      return `m-${digestOf({ d: D_MEMBER, member: slotKey.member })}`;
    case 'group':
      return `g-${digestOf({ d: D_USER_GROUP, group: slotKey.group })}`;
    case 'name':
      return `n-${digestOf({ d: D_SLOT_KEY, slotKey })}`;
    case 'policy-arn':
      return `p-${digestOf({ d: D_SLOT_KEY, slotKey })}`;
  }
}

const existenceAttribute = (slotClass: string, slotName: string): string => `e:${slotClass}:${slotName}`;
const contentAttribute = (slotClass: string, slotName: string): string => `c:${slotClass}:${slotName}`;
const partAttribute = (slotClass: string, observationId: string): string => `l:${slotClass}:${digestOf({ d: D_PART, observationId })}`;
const recordIdOf = (observationId: string, role: GroupRecordRole, key: StateKey): string => `r-${digestOf({ d: D_RECORD, observationId, role, key })}`;

const present = (value: string | boolean): ObservedValue => ({ status: 'present', value });
const unavailable = (reason: string): ObservedValue => ({ status: 'unavailable', reason: bounded(reason.length === 0 ? 'unavailable' : reason) });

/** The key under which the group evidence keeps an owner or a referenced identity (as the normalizer's inventory ids do). */
const refKey = (r: ReferenceResolution): string => r.identity ?? `unresolved:${r.alias}#${r.pinnedUniqueId ?? 'unpinned'}`;

/**
 * Content value of one document observation: its disposition and, for an
 * accepted document, the digest of its canonical content. Only these decide
 * whether the group evidence finds two documents different, so equal
 * canonical content with different bytes stays one value.
 */
function contentValue(disposition: string, canonical: string | null): string {
  return `${disposition}:sha256:${digestOf({ d: D_CONTENT, disposition, canonical: disposition === 'accepted' ? canonical : null })}`;
}

const notCurrent = (a: { readonly state: string; readonly reason: string }): string => `not current (${a.state}): ${a.reason}`;

// ---------------------------------------------------------------------------
// Verification of the group input

interface GroupVerified {
  readonly evidence: GroupEvidence;
  readonly byObservation: ReadonlyMap<string, ValidatedGroupObservation>;
  readonly rawPointers: ReadonlyMap<string, { readonly sourceId: string; readonly observedAt: string; readonly rawPointer: string }>;
  readonly selection: DocumentSelection;
}

function checkSelectionFiles(files: readonly string[], at: string): void {
  if (files.length > L.maxSelectedDocuments) reject('bounds', at, `more than ${String(L.maxSelectedDocuments)} selected documents`);
  for (let i = 1; i < files.length; i += 1) if (!((files[i - 1] ?? '') < (files[i] ?? ''))) reject('selection-invalid', at, 'the selected files are not sorted and unique');
}

function verifyGroup(input: GroupEvidenceInput, m1: M1OverlayAdapterOutput, m1Scope: GroupAdapterOverInput['m1Scope']): GroupVerified {
  const parsedConfig = GroupEvidenceConfig.safeParse(input.config);
  if (!parsedConfig.success) throw new Rejected(schemaIssues(parsedConfig.error, '/group/config'));
  const parsedEvidence = GroupEvidenceSchema.safeParse(input.evidence);
  if (!parsedEvidence.success) throw new Rejected(schemaIssues(parsedEvidence.error, '/group/evidence'));
  const e = parsedEvidence.data;
  const config = parsedConfig.data;
  if (e.component.version !== GROUP_EVIDENCE_VERSION) reject('unsupported', '/group/evidence/component/version', `group evidence normalized by version ${e.component.version}; this adapter verifies against ${GROUP_EVIDENCE_VERSION}`);
  // Bounds before any decoding or renormalization.
  if (e.memberships.length + e.userGroups.length + e.policyInventories.length > L.maxListings) reject('bounds', '/group/evidence', `more than ${String(L.maxListings)} inventories`);
  let members = 0;
  for (const m of e.memberships) members += m.members.length;
  for (const u of e.userGroups) members += u.groups.length;
  for (const p of e.policyInventories) members += p.inline.length + p.managed.length;
  if (members > L.maxMembers) reject('bounds', '/group/evidence', `more than ${String(L.maxMembers)} inventory items`);
  for (const inv of [...e.memberships, ...e.userGroups, ...e.policyInventories]) {
    if (inv.parts.length > L.maxPartsPerListing) reject('bounds', '/group/evidence', `inventory ${inv.inventoryId} has more than ${String(L.maxPartsPerListing)} parts`);
  }
  // Scope: the group evidence is judged at the time, in the partition and over accounts of the M1 snapshot.
  if (config.analysisAsOf !== m1.input.analysisAsOf) reject('scope-mismatch', '/group/config/analysisAsOf', `the group evidence is judged at ${config.analysisAsOf}, the M1 snapshot at ${m1.input.analysisAsOf}`);
  if (config.scope.partition !== m1Scope.partition) reject('scope-mismatch', '/group/config/scope/partition', `the group evidence is in partition ${config.scope.partition}, the M1 snapshot in ${m1Scope.partition}`);
  const m1Accounts = new Set(m1Scope.accountIds);
  const outside = config.scope.accountIds.filter((a) => !m1Accounts.has(a));
  if (outside.length > 0) reject('scope-mismatch', '/group/config/scope/accountIds', `accounts outside the M1 scope: ${outside.join(', ')}`);

  const bytes = input.bundleBytes as unknown;
  if (!(bytes instanceof Uint8Array)) return reject('malformed', '/group/bundleBytes', 'the group-bundle bytes must be a Uint8Array');
  if (bytes.byteLength > BUNDLE_LIMITS.maxBytes) reject('bounds', '/group/bundleBytes', `the group bundle exceeds ${String(BUNDLE_LIMITS.maxBytes)} bytes`);
  if (bytes.byteLength !== e.bundleRaw.size || sha256Hex(bytes) !== e.bundleRaw.sha256) reject('evidence-mismatch', '/group/bundleBytes', 'the group-bundle bytes are not the raw evidence the group evidence names (bundleRaw)');

  // Dispositions as the evidence records them, one per file.
  const dispositions = new Map<string, DocumentDisposition>();
  e.observations.forEach((o, i) => {
    if (o.bundleRaw.sha256 !== e.bundleRaw.sha256 || o.bundleRaw.size !== e.bundleRaw.size) reject('evidence-mismatch', `/group/evidence/observations/${String(i)}/bundleRaw`, `observation ${o.observationId} names another bundle`);
    o.documents.forEach((d, j) => {
      const prev = dispositions.get(d.file);
      if (prev !== undefined && canonicalText(prev) !== canonicalText(d)) reject('evidence-mismatch', `/group/evidence/observations/${String(i)}/documents/${String(j)}`, `document ${d.file} has two different dispositions`);
      dispositions.set(d.file, d);
    });
  });
  const suppliedValue = input.documents as unknown;
  if (suppliedValue !== undefined && !(suppliedValue instanceof Map)) return reject('malformed', '/group/documents', 'the documents must be a Map from file name to bytes');
  const supplied = input.documents ?? new Map<string, Uint8Array>();
  if (supplied.size > L.maxSelectedDocuments) reject('bounds', '/group/documents', `more than ${String(L.maxSelectedDocuments)} documents`);
  const issues = new Issues();
  const files: string[] = [];
  for (const file of [...supplied.keys()].sort(byText)) {
    const fileBytes = supplied.get(file);
    const d = dispositions.get(file);
    if (d === undefined || !(fileBytes instanceof Uint8Array)) {
      issues.add('evidence-mismatch', '/group/documents', `document ${file} is not named by the group evidence or is not bytes`);
      continue;
    }
    const problem = checkDocument(file, fileBytes, d);
    if (problem === null) files.push(file);
    else issues.add('evidence-mismatch', '/group/documents', problem);
  }
  if (!issues.empty) throw new Rejected(issues.list);

  // Bundle validation and renormalization with the group components; the normalizer derives the configuration digest.
  const decoded = decodeJson(bytes, BUNDLE_LIMITS);
  if (!decoded.ok) return reject(decoded.error.category === 'out-of-bound' ? 'bounds' : 'decode', `/group/bundleBytes${decoded.error.pointer ?? ''}`, decoded.error.message);
  const validated = validateGroupBundle(decoded.value);
  if (!validated.ok) {
    const list = new Issues();
    for (const i of validated.issues) list.add('evidence-mismatch', `/group/bundleBytes${i.pointer}`, `group bundle does not validate: ${i.code}: ${i.message}`);
    throw new Rejected(list.list);
  }
  const again = normalizeGroupEvidence({ config, validated: validated.value, bundleRaw: e.bundleRaw, documents: dispositions });
  const differing = (Object.keys(again) as (keyof GroupEvidence)[]).filter((k) => canonicalText(again[k]) !== canonicalText(e[k]));
  if (differing.length > 0) {
    reject('evidence-mismatch', `/group/evidence/${differing[0] ?? ''}`, `the group evidence is not the normalization of the group bundle, configuration and recorded document dispositions (differs in: ${differing.join(', ')})`);
  }
  return {
    evidence: e,
    byObservation: new Map(validated.value.observations.map((v) => [v.input.observationId, v] as const)),
    rawPointers: new Map(e.observations.map((o) => [o.observationId, { sourceId: o.sourceId, observedAt: o.observedAt, rawPointer: o.rawPointer }] as const)),
    selection: { named: dispositions.size, verified: files.length, files },
  };
}

// ---------------------------------------------------------------------------
// Construction of the group part

interface Builder {
  readonly g: GroupVerified;
  readonly subjects: Map<string, GroupSubjectEntry>;
  readonly ownersBySubject: Map<string, string>;
  readonly records: ObservedRecord[];
  readonly recordTable: GroupRecordEntry[];
  readonly recordIds: Set<string>;
}

interface SlotWork {
  readonly entry: GroupSlotEntry;
  /** Expected view of the slot as the group evidence applies now (cross-check). */
  readonly expectedExistence: 'present' | 'known-absent' | 'conflicting' | 'unknown';
  readonly expectedContent: 'accepted' | 'conflicting' | 'not-usable' | 'unknown' | null;
}

function subjectOf(b: Builder, owner: ReferenceResolution, entityType: 'group' | 'user'): string {
  const key = refKey(owner);
  const existence = owner.identity === null ? 'unresolved' : (b.g.evidence.identities.find((i) => i.identityId === owner.identity)?.existence ?? 'unknown');
  const known = b.subjects.get(key);
  if (known !== undefined) {
    if (known.entityType !== entityType || known.existence !== existence) reject('derivation-mismatch', '/group/evidence', `owner ${key} appears with two entity types or existences`);
    return known.subject;
  }
  const subject = encodeM1Subject(key);
  const other = b.ownersBySubject.get(subject);
  if (other !== undefined && other !== key) reject('encoding-collision', '/group/evidence', `owners ${other} and ${key} encode to one subject`);
  if (b.subjects.size >= L.maxSubjects) reject('bounds', '/group/evidence', `more than ${String(L.maxSubjects)} owners`);
  b.ownersBySubject.set(subject, key);
  b.subjects.set(key, { subject, owner: key, entityType, existence });
  return subject;
}

function addRecord(b: Builder, observationId: string, role: GroupRecordRole, key: StateKey, observation: ObservedValue): string {
  const o = b.g.rawPointers.get(observationId);
  if (o === undefined) return reject('evidence-mismatch', '/group/evidence', `evidence ${observationId} is not an observation of the group evidence`);
  const recordId = recordIdOf(observationId, role, key);
  if (b.recordIds.has(recordId)) return recordId;
  if (b.records.length >= L.maxRecords) reject('bounds', '/group/evidence', `more than ${String(L.maxRecords)} group records`);
  b.recordIds.add(recordId);
  const raw = b.g.evidence.bundleRaw;
  b.records.push({ recordId, key, observation, provenance: { sourceId: o.sourceId, observedAt: o.observedAt, evidence: { kind: 'raw', sha256: raw.sha256, size: raw.size } } });
  b.recordTable.push({ recordId, observationId, rawPointer: o.rawPointer, role });
  return recordId;
}

interface Inventory {
  readonly inventoryId: string;
  readonly owner: ReferenceResolution;
  readonly applicability: { readonly state: 'current' | 'historical' | 'unknown'; readonly reason: string };
  readonly parts: readonly InventoryPart[];
  readonly completeness: GroupListingEntry['observedCompleteness'];
  readonly state: GroupListingEntry['state'];
}

/** One item of an inventory: its original key, the usable parts that list it, and (policies) its document evidence. */
interface Item {
  readonly slotKey: GroupSlotKey;
  readonly listedBy: ReadonlySet<string>;
  readonly document: DocumentEvidence | null;
  /** Inline policies: whether a listing names the item. */
  readonly listed: boolean;
}

/** The original listing facts of a part observation, as the source reported them. */
function listingFacts(b: Builder, observationId: string): unknown {
  const v = b.g.byObservation.get(observationId);
  const c = v?.content;
  if (c === null || c === undefined) return null;
  return c.kind === 'group-members' || c.kind === 'user-groups' || c.kind === 'group-policy-listing' ? c.value : null;
}

interface InventoryWork {
  readonly listing: GroupListingEntry;
  readonly slots: readonly SlotWork[];
}

function buildInventory(b: Builder, slotClass: GroupSlotClass, inv: Inventory, items: readonly Item[], at: string): InventoryWork {
  const entityType = slotClass === 'user-group-membership' ? 'user' : 'group';
  const subject = subjectOf(b, inv.owner, entityType);
  const current = inv.applicability.state === 'current';
  if (items.length > L.maxMembersPerListing) reject('bounds', at, `more than ${String(L.maxMembersPerListing)} items in one inventory`);
  const parts = inv.parts.map((p) => {
    const key: StateKey = { subjectKind: GROUP_SUBJECT_KIND, subject, attribute: partAttribute(slotClass, p.observationId) };
    const facts = listingFacts(b, p.observationId);
    let observation: ObservedValue;
    if (!current) observation = unavailable(`inventory ${notCurrent(inv.applicability)}`);
    else if (!p.usable || facts === null) observation = unavailable(`listing part not usable: ${p.reasons.join('; ')}`);
    else observation = present(`listing:sha256:${digestOf({ d: D_FACTS, facts })}`);
    const recordId = addRecord(b, p.observationId, 'listing-part', key, observation);
    return { observationId: p.observationId, recordId, usable: p.usable, completeness: p.completeness, presentRecord: observation.status === 'present' };
  });
  const complete = inv.state === 'complete-empty' || inv.state === 'complete-non-empty';
  if (complete && !current) reject('derivation-mismatch', at, `inventory ${inv.inventoryId} is complete but not current`);
  const declared = complete && everyEntryAttributed(slotClass, items.map((i) => i.slotKey)) ? 'complete' : 'incomplete';
  const basis = parts.filter((p) => p.presentRecord && (declared === 'incomplete' || p.completeness === 'complete')).map((p) => p.recordId).sort(byText);
  if (complete && !parts.some((p) => p.presentRecord && p.completeness === 'complete')) reject('derivation-mismatch', at, `a complete inventory without a usable complete part: ${inv.inventoryId}`);

  const slots: SlotWork[] = [];
  const names = new Set<string>();
  for (const item of items) {
    const slotName = encodeGroupSlotKey(item.slotKey);
    const original = canonicalText(item.slotKey);
    if (names.has(slotName)) reject('derivation-mismatch', at, `item ${original} appears twice in inventory ${inv.inventoryId}`);
    names.add(slotName);
    const eKey: StateKey = { subjectKind: GROUP_SUBJECT_KIND, subject, attribute: existenceAttribute(slotClass, slotName) };
    const policy = POLICY_CLASSES.has(slotClass);
    const cAttribute = policy ? contentAttribute(slotClass, slotName) : null;
    const ids: string[] = [];
    for (const observationId of [...item.listedBy].sort(byText)) {
      ids.push(addRecord(b, observationId, 'listing-existence', eKey, current ? present(true) : unavailable(`inventory ${notCurrent(inv.applicability)}`)));
    }
    let directPresent = false;
    let directAbsent = false;
    const values = new Set<string>();
    if (item.document !== null && cAttribute !== null) {
      const cKey: StateKey = { subjectKind: GROUP_SUBJECT_KIND, subject, attribute: cAttribute };
      for (const d of item.document.observations) {
        const usable = current && d.freshness === 'fresh';
        const why = !current ? `inventory ${notCurrent(inv.applicability)}` : `not fresh (${d.freshness})`;
        // Direct existence evidence: only an inline policy is observed directly (GetGroupPolicy); a managed
        // policy version says nothing about the attachment.
        if (slotClass === 'group-inline-policy') {
          const existence: ObservedValue = !usable ? unavailable(why) : d.status === 'ok' ? present(true) : d.status === 'evidenced-absent' ? { status: 'absent' } : unavailable(d.detail.length > 0 ? d.detail : d.status);
          ids.push(addRecord(b, d.observationId, 'slot-existence', eKey, existence));
          if (usable && d.status === 'ok') directPresent = true;
          if (usable && d.status === 'evidenced-absent') directAbsent = true;
        }
        if (usable && d.status === 'evidenced-absent') continue; // an absent policy has no content
        const value = usable && d.status === 'ok' ? contentValue(d.disposition, d.canonical?.sha256 ?? null) : null;
        if (value !== null) values.add(value);
        ids.push(addRecord(b, d.observationId, 'slot-content', cKey, value !== null ? present(value) : unavailable(!usable ? why : d.detail.length > 0 ? d.detail : d.status)));
      }
    }
    if (ids.length > L.maxRecordsPerSlot) reject('bounds', at, `more than ${String(L.maxRecordsPerSlot)} records for one slot`);
    const listedNow = current && item.listedBy.size > 0;
    const exists = listedNow || directPresent;
    const expectedExistence: SlotWork['expectedExistence'] = !current ? 'unknown' : exists && directAbsent ? 'conflicting' : exists ? 'present' : directAbsent ? 'known-absent' : 'unknown';
    let expectedContent: SlotWork['expectedContent'] = null;
    if (policy) {
      const only = [...values][0];
      expectedContent = !current || only === undefined ? 'unknown' : values.size > 1 ? 'conflicting' : only.startsWith('accepted:') ? 'accepted' : 'not-usable';
      // The content values must say what the group evidence says of the document: accepted is one accepted
      // content, mixed dispositions or different canonical contents are a conflict (a present/not-found
      // conflict is one of existence, not of content).
      const state = item.document?.state ?? 'not-observed';
      const presenceConflict = (item.document?.observations ?? []).some((d) => d.freshness === 'fresh' && d.status === 'ok') && (item.document?.observations ?? []).some((d) => d.freshness === 'fresh' && d.status === 'evidenced-absent');
      if (current && ((state === 'accepted' && expectedContent !== 'accepted') || (state === 'mixed' && expectedContent !== 'conflicting') || (state === 'conflicting' && !presenceConflict && expectedContent !== 'conflicting'))) {
        reject('derivation-mismatch', at, `item ${original}: document ${state}, content values ${[...values].join(', ')}`);
      }
    }
    slots.push({
      entry: {
        subject,
        slotClass,
        slotKey: structuredClone(item.slotKey),
        slotName,
        existenceAttribute: eKey.attribute,
        contentAttribute: cAttribute,
        inventoryId: inv.inventoryId,
        applicability: { ...inv.applicability },
        records: [...new Set(ids)].sort(byText),
      },
      expectedExistence,
      expectedContent,
    });
  }
  return {
    listing: {
      subject,
      slotClass,
      inventoryId: inv.inventoryId,
      observedCompleteness: inv.completeness,
      state: inv.state,
      applicability: { ...inv.applicability },
      declared,
      basis,
      parts: parts.map((p) => ({ observationId: p.observationId, recordId: p.recordId, usable: p.usable, completeness: p.completeness })),
      members: items.map((i) => structuredClone(i.slotKey)).sort((x, y) => byText(encodeGroupSlotKey(x), encodeGroupSlotKey(y))),
    },
    slots,
  };
}

/** Usable parts of an inventory whose original listing names the policy item. */
function policyListedBy(b: Builder, inv: Inventory, matches: (item: { by: string; name?: string; policyArn?: string }) => boolean): Set<string> {
  const out = new Set<string>();
  for (const p of inv.parts) {
    if (!p.usable) continue;
    const c = b.g.byObservation.get(p.observationId)?.content;
    if (c?.kind === 'group-policy-listing' && c.value.items.some((i) => matches(i))) out.add(p.observationId);
  }
  return out;
}

/** Merges items of one inventory that the group evidence attributes to one identity: one slot, the union of the listing parts. */
function mergedItems(entries: readonly { slotKey: GroupSlotKey; evidence: readonly string[] }[], usableParts: ReadonlySet<string>): Item[] {
  const byKey = new Map<string, { slotKey: GroupSlotKey; listedBy: Set<string> }>();
  for (const e of entries) {
    const k = canonicalText(e.slotKey);
    const known = byKey.get(k) ?? { slotKey: e.slotKey, listedBy: new Set<string>() };
    for (const id of e.evidence) if (usableParts.has(id)) known.listedBy.add(id);
    byKey.set(k, known);
  }
  return [...byKey.values()].map((x) => ({ slotKey: x.slotKey, listedBy: x.listedBy, document: null, listed: true }));
}

function buildGroupPart(b: Builder): { listings: GroupListingEntry[]; slots: SlotWork[] } {
  const e = b.g.evidence;
  const listings: GroupListingEntry[] = [];
  const slots: SlotWork[] = [];
  const add = (w: InventoryWork): void => {
    listings.push(w.listing);
    slots.push(...w.slots);
  };
  const usableOf = (inv: Inventory): Set<string> => new Set(inv.parts.filter((p) => p.usable).map((p) => p.observationId));
  e.memberships.forEach((m, i) => {
    const items = mergedItems(m.members.map((x) => ({ slotKey: { by: 'member', member: refKey(x.user) }, evidence: x.evidence })), usableOf(m));
    add(buildInventory(b, 'group-membership', m, items, `/group/evidence/memberships/${String(i)}`));
  });
  e.userGroups.forEach((u, i) => {
    const items = mergedItems(u.groups.map((x) => ({ slotKey: { by: 'group', group: refKey(x.group) }, evidence: x.evidence })), usableOf(u));
    add(buildInventory(b, 'user-group-membership', u, items, `/group/evidence/userGroups/${String(i)}`));
  });
  e.policyInventories.forEach((p, i) => {
    const at = `/group/evidence/policyInventories/${String(i)}`;
    if (p.policyClass === 'group-inline') {
      const items: Item[] = p.inline.map((x) => ({ slotKey: { by: 'name', name: x.policyName }, listedBy: policyListedBy(b, p, (it) => it.by === 'name' && it.name === x.policyName), document: x.document, listed: x.listed }));
      add(buildInventory(b, 'group-inline-policy', p, items, at));
    } else {
      const items: Item[] = p.managed.map((x) => ({ slotKey: { by: 'policy-arn', policyArn: x.policyArn }, listedBy: policyListedBy(b, p, (it) => it.by === 'policy-arn' && it.policyArn === x.policyArn), document: x.document, listed: true }));
      add(buildInventory(b, 'group-managed-attachment', p, items, at));
    }
  });
  // The two directions are compared again, from the tables: the group evidence must record the same completeness.
  const { completeness } = compareDirections([...b.subjects.values()], listings, slots.map((s) => s.entry), b.recordTable);
  for (const listing of listings) {
    const expected = completeness.get(listing);
    if (expected !== undefined && expected !== listing.observedCompleteness) reject('derivation-mismatch', '/group/evidence', `inventory ${listing.inventoryId} is recorded as ${listing.observedCompleteness}; its parts and the other membership direction give ${expected}`);
  }
  return { listings, slots };
}

/**
 * A membership that one direction observed and a complete listing of the
 * other direction omits, both current. Neither side is chosen: the observed
 * record stays a directional observation, not a resolved membership.
 */
export interface GroupMembershipContradiction {
  /** Owner keys (identity ids) of the group and the user. */
  readonly group: string;
  readonly user: string;
  /** The direction whose listing names the membership; the listing of the other direction, complete by its own parts, omits it. */
  readonly observedBy: 'group-membership' | 'user-group-membership';
  readonly observingInventory: string;
  readonly omittingInventory: string;
}

/** What a membership key says of the entity it names: kind, partition and ARN, and the unique id when one is known. */
export interface NamedEntity {
  readonly name: string;
  readonly uniqueId: string | null;
  /** The key is a complete identity id: the reference was attributed to one incarnation, current or not. */
  readonly attributed: boolean;
}

const UNRESOLVED = 'unresolved:';

/** Reads a complete identity id or an `unresolved:` key. Unique ids hold no `#`, paths may. Used inside this module directory only. */
export function entityOf(key: string): NamedEntity {
  const at = key.lastIndexOf('#');
  const id = at < 0 ? null : key.slice(at + 1);
  const base = at < 0 ? key : key.slice(0, at);
  if (base.startsWith(UNRESOLVED)) return { name: base.slice(UNRESOLVED.length), uniqueId: id === 'unpinned' || id === 'unknown' ? null : id, attributed: false };
  const m = /^aws:([^:]+):([^:]+):-:(group|user):(.+)$/.exec(base);
  const [, partition = '', account = '', type = '', nativeId = ''] = m ?? [];
  return { name: m === null ? base : `${partition}:${type}:arn:${partition}:iam::${account}:${nativeId}`, uniqueId: id === 'unknown' ? null : id, attributed: m !== null };
}

/** One membership inventory as its tables record it, before the two directions are compared. */
interface TabledListing {
  readonly listing: GroupListingEntry;
  readonly owner: string;
  /** Its completeness by its own parts alone. */
  readonly own: GroupListingEntry['observedCompleteness'];
  readonly keys: ReadonlySet<string>;
  readonly unattributed: ReadonlyMap<string, readonly NamedEntity[]>;
}

interface DirectionComparison {
  readonly contradictions: readonly GroupMembershipContradiction[];
  /** The completeness every membership inventory must record: contradicted by its own parts or by a pair, else its own. */
  readonly completeness: ReadonlyMap<GroupListingEntry, GroupListingEntry['observedCompleteness']>;
}

const MEMBERSHIP_CLASSES: ReadonlySet<string> = new Set<GroupSlotClass>(['group-membership', 'user-group-membership']);
const inventoryPosition = (e: { readonly subject: string; readonly slotClass: string; readonly inventoryId: string }): string => canonicalText([e.subject, e.slotClass, e.inventoryId]);

/** Which observation lists which slot, by the existence records of the listings. */
const listingObservations = (records: readonly GroupRecordEntry[]): Map<string, string> => new Map(records.filter((r) => r.role === 'listing-existence').map((r) => [r.recordId, r.observationId] as const));

/**
 * Completeness of one membership inventory from its parts and from the parts
 * that list each entry (usable ones only, by construction and by `check`).
 * Not read from the recorded completeness, which does not tell whether a
 * contradicted inventory was complete by itself.
 */
function ownCompleteness(listing: GroupListingEntry, slots: readonly GroupSlotEntry[], observationOf: ReadonlyMap<string, string>): GroupListingEntry['observedCompleteness'] {
  const complete = new Set(listing.parts.filter((p) => p.usable && p.completeness === 'complete').map((p) => p.observationId));
  if (complete.size === 0) return listing.parts.some((p) => p.usable && p.completeness === 'incomplete') ? 'incomplete' : 'unknown';
  const named = new Map<string, { readonly by: Set<string>; readonly uniqueIds: Set<string> }>();
  for (const s of slots) {
    const key = membershipKey(s.slotKey);
    const listedBy = s.records.map((id) => observationOf.get(id)).filter((o) => o !== undefined);
    if (key === null || listedBy.length === 0) continue;
    const entity = entityOf(key);
    const known = named.get(entity.name) ?? { by: new Set<string>(), uniqueIds: new Set<string>() };
    for (const o of listedBy) if (complete.has(o)) known.by.add(o);
    if (entity.uniqueId !== null) known.uniqueIds.add(entity.uniqueId);
    named.set(entity.name, known);
  }
  return [...named.values()].some((n) => n.by.size < complete.size || n.uniqueIds.size > 1) ? 'contradicted' : 'complete';
}

const membershipKey = (k: GroupSlotKey): string | null => (k.by === 'member' ? k.member : k.by === 'group' ? k.group : null);

/**
 * Whether the entries of an inventory can be mapped to identified slots. A
 * membership entry that is attributed to no identity could be any of them,
 * so a listing that holds one establishes no absence: also when its unique
 * id excludes one identity, because it still names nobody known. The same
 * holds for an entry attributed to an identity whose unique id was never
 * recorded: it can be any identity of that name. The keys of a policy
 * inventory are names and ARNs, which the listing itself holds.
 */
function everyEntryAttributed(slotClass: GroupSlotClass, keys: readonly GroupSlotKey[]): boolean {
  if (!MEMBERSHIP_CLASSES.has(slotClass)) return true;
  return keys.every((k) => {
    const entity = entityOf(membershipKey(k) ?? '');
    return entity.attributed && entity.uniqueId !== null;
  });
}

/**
 * Compares the two membership directions from the tables alone. A pair is
 * contradicted when both listings are current, one names it, and the other,
 * complete by its own parts, omits it and holds no unattributed reference
 * that may stand for it. Every pair is found before any inventory counts as
 * contradicted. This applies the rule of the group
 * evidence again, over other data, and must agree with it.
 */
function compareDirections(subjects: readonly GroupSubjectEntry[], listings: readonly GroupListingEntry[], slots: readonly GroupSlotEntry[], records: readonly GroupRecordEntry[]): DirectionComparison {
  const ownerOf = new Map(subjects.map((s) => [s.subject, s.owner] as const));
  const observationOf = listingObservations(records);
  const slotsOf = new Map<string, GroupSlotEntry[]>();
  for (const s of slots) {
    if (!MEMBERSHIP_CLASSES.has(s.slotClass)) continue;
    const position = inventoryPosition(s);
    const known = slotsOf.get(position);
    if (known === undefined) slotsOf.set(position, [s]);
    else known.push(s);
  }
  const completeness = new Map<GroupListingEntry, GroupListingEntry['observedCompleteness']>();
  const current = { 'group-membership': new Map<string, TabledListing>(), 'user-group-membership': new Map<string, TabledListing>() };
  for (const listing of listings) {
    const { slotClass } = listing;
    if (slotClass !== 'group-membership' && slotClass !== 'user-group-membership') continue;
    const own = ownCompleteness(listing, slotsOf.get(inventoryPosition(listing)) ?? [], observationOf);
    completeness.set(listing, own);
    const owner = ownerOf.get(listing.subject);
    if (owner === undefined || listing.applicability.state !== 'current') continue;
    const keys = new Set(listing.members.map(membershipKey).filter((k) => k !== null));
    const unattributed = new Map<string, NamedEntity[]>();
    for (const entity of [...keys].map(entityOf)) if (!entity.attributed) unattributed.set(entity.name, [...(unattributed.get(entity.name) ?? []), entity]);
    current[slotClass].set(owner, { listing, owner, own, keys, unattributed });
  }

  const contradictions: GroupMembershipContradiction[] = [];
  const contradicted: GroupListingEntry[] = [];
  for (const [observedBy, opposite] of [['group-membership', 'user-group-membership'], ['user-group-membership', 'group-membership']] as const) {
    for (const { listing, owner, keys } of current[observedBy].values()) {
      const self = entityOf(owner);
      for (const key of keys) {
        const other = current[opposite].get(key);
        if (other?.own !== 'complete' || other.keys.has(owner)) continue;
        // Neither a contradiction nor a documented absence: that listing is not declared complete.
        if ((other.unattributed.get(self.name) ?? []).some((u) => u.uniqueId === null || self.uniqueId === null || u.uniqueId === self.uniqueId)) continue;
        const [group, user] = observedBy === 'group-membership' ? [owner, key] : [key, owner];
        contradictions.push({ group, user, observedBy, observingInventory: listing.inventoryId, omittingInventory: other.listing.inventoryId });
        contradicted.push(listing, other.listing);
      }
    }
  }
  for (const listing of contradicted) completeness.set(listing, 'contradicted');
  const order = (c: GroupMembershipContradiction): string => `${c.group}\u0000${c.user}`;
  return { contradictions: contradictions.sort((x, y) => byText(order(x), order(y))), completeness };
}

// ---------------------------------------------------------------------------
// Combined state and overlay

const groupClassDeclarations = (): SlotClassDeclaration[] => [...GroupSlotClass.options].sort(byText).map((slotClass) => ({ slotClass, subjectKind: GROUP_SUBJECT_KIND, cardinality: 'multi' as const }));

const combinedClassDeclarations = (m1: M1OverlayAdapterOutput): SlotClassDeclaration[] =>
  [...m1.overlay.scope.slotClasses, ...groupClassDeclarations()].map((c) => ({ ...c })).sort((x, y) => byText(x.slotClass, y.slotClass));

const groupSlotRef = (e: Pick<GroupSlotEntry, 'subject' | 'slotClass' | 'slotName'>) => ({ subjectKind: GROUP_SUBJECT_KIND, subject: e.subject, slotClass: e.slotClass, slotKey: { by: 'name' as const, name: e.slotName } });
const groupBinding = (e: GroupSlotEntry): SlotBinding => ({ slot: groupSlotRef(e), key: { subjectKind: GROUP_SUBJECT_KIND, subject: e.subject, attribute: e.existenceAttribute } });
const groupDeclaration = (e: GroupListingEntry): ListingDeclaration => ({ owner: { subjectKind: GROUP_SUBJECT_KIND, subject: e.subject }, slotClass: e.slotClass, completeness: e.declared, basis: e.basis });
const sourcesOf = (m1: M1OverlayAdapterOutput, records: readonly ObservedRecord[]): string[] => [...new Set([...m1.state.scope.sources, ...records.map((r) => r.provenance.sourceId)])].sort(byText);
const slotOrder = (e: GroupSlotEntry): string => `${e.subject}\u0000${e.slotClass}\u0000${e.slotName}`;
const listingOrder = (e: GroupListingEntry): string => `${e.subject}\u0000${e.slotClass}`;

/** Cross-check: the M1 views are those of the v0.1 output, and every group view agrees with the group evidence as it applies now. */
function crossCheck(m1: M1OverlayAdapterOutput, state: EvidenceState, overlay: StateOverlay, works: readonly SlotWork[], listings: readonly GroupListingEntry[]): void {
  const issues = new Issues();
  for (const s of m1.slots) {
    const ref = { subjectKind: M1_SUBJECT_KIND, subject: s.subject, slotClass: s.slotClass, slotKey: s.slotName === null ? ({ by: 'singleton' } as const) : ({ by: 'name', name: s.slotName } as const) };
    const before = viewSlot(m1.overlay, m1.state, ref);
    const after = viewSlot(overlay, state, ref);
    if (!before.ok || !after.ok || canonicalText(before.value) !== canonicalText(after.value)) issues.add('derivation-mismatch', '/m1/slots', `the view of M1 slot ${s.existenceAttribute} changed in the combined overlay`);
  }
  for (const w of works) {
    const view = viewSlot(overlay, state, groupSlotRef(w.entry));
    if (!view.ok) {
      issues.add('derivation-mismatch', '/group/slots', `no overlay view for a bound group slot: ${view.issues[0]?.message ?? ''}`);
      continue;
    }
    const got = view.value.observed.status;
    if (got !== w.expectedExistence) issues.add('derivation-mismatch', '/group/slots', `group slot ${w.entry.existenceAttribute} (${w.entry.inventoryId}): overlay view ${got}, group evidence as it applies now ${w.expectedExistence}`);
    if (w.entry.contentAttribute === null || w.expectedContent === null) continue;
    const content = viewKey(state, { subjectKind: GROUP_SUBJECT_KIND, subject: w.entry.subject, attribute: w.entry.contentAttribute });
    if (!content.ok) {
      issues.add('derivation-mismatch', '/group/slots', `no content view for group slot ${w.entry.existenceAttribute}`);
      continue;
    }
    const value = content.value.value?.status === 'present' ? content.value.value.value : null;
    const accepted = content.value.status === 'observed' && typeof value === 'string' && value.startsWith('accepted:');
    const ok =
      w.expectedContent === 'unknown'
        ? content.value.status === 'unknown'
        : w.expectedContent === 'conflicting'
          ? content.value.status === 'conflicting'
          : w.expectedContent === 'accepted'
            ? accepted
            : content.value.status === 'observed' && !accepted;
    if (!ok) issues.add('derivation-mismatch', '/group/slots', `group slot ${w.entry.contentAttribute}: content view ${content.value.status}, group evidence document ${w.expectedContent}`);
  }
  // An unbound item of a complete inventory is known absent; of any other inventory, unknown.
  for (const l of listings) {
    const probe = { subjectKind: GROUP_SUBJECT_KIND, subject: l.subject, slotClass: l.slotClass, slotKey: { by: 'name' as const, name: `${KEY_FORM[l.slotClass].slice(0, 1)}-unbound-probe` } };
    const view = viewSlot(overlay, state, probe);
    const expected = l.declared === 'complete' ? 'known-absent' : 'unknown';
    if (!view.ok || view.value.observed.status !== expected) issues.add('derivation-mismatch', '/group/listings', `inventory ${l.inventoryId}: an unlisted item is not ${expected}`);
  }
  if (!issues.empty) throw new Rejected(issues.list);
}

function assemble(m1: M1OverlayAdapterOutput, m1Files: readonly string[], g: GroupVerified): GroupAdapterResult<GroupOverlayAdapterOutput> {
  if (!isValidatedM1AdapterOutput(m1)) return reject('unvalidated-output', '/m1', 'the M1 output was not validated by the M1 adapter module');
  checkSelectionFiles(m1Files, '/m1DocumentFiles');
  if (m1Files.length !== m1.input.documents.verified) reject('selection-invalid', '/m1DocumentFiles', `the M1 output records ${String(m1.input.documents.verified)} checked documents, the selection names ${String(m1Files.length)}`);
  const b: Builder = { g, subjects: new Map(), ownersBySubject: new Map(), records: [], recordTable: [], recordIds: new Set() };
  const part = buildGroupPart(b);
  if (part.slots.length > L.maxSlots) reject('bounds', '/group/evidence', `more than ${String(L.maxSlots)} group slots`);

  // Slot positions: one per (owner, class, key); collisions rejected.
  const positions = new Map<string, string>();
  for (const w of part.slots) {
    const position = slotOrder(w.entry);
    const original = canonicalText(w.entry.slotKey);
    const prev = positions.get(position);
    if (prev !== undefined) reject(prev === original ? 'derivation-mismatch' : 'encoding-collision', '/group/evidence', prev === original ? `group slot ${original} appears twice` : `group slot keys ${prev} and ${original} encode to one slot`);
    positions.set(position, original);
  }
  const listingPositions = new Set<string>();
  for (const l of part.listings) {
    if (listingPositions.has(listingOrder(l))) reject('derivation-mismatch', '/group/evidence', `two inventories of class ${l.slotClass} for one owner`);
    listingPositions.add(listingOrder(l));
  }
  const m1Ids = new Set(m1.state.records.map((r) => r.recordId));
  for (const r of b.records) if (m1Ids.has(r.recordId)) reject('encoding-collision', '/group/evidence', `record id ${r.recordId} is both an M1 and a group record`);

  const state = createEvidenceState({
    schema: EVIDENCE_STATE_SEED_SCHEMA,
    scope: { scopeId: GROUP_ADAPTER_SCOPE_ID, subjectKinds: [GROUP_SUBJECT_KIND, M1_SUBJECT_KIND].sort(byText), sources: sourcesOf(m1, b.records), reviewers: [] },
    records: [...m1.state.records, ...b.records].sort((x, y) => byText(x.recordId, y.recordId)),
    annotations: [],
  });
  if (!state.ok) return wrapped('state-rejected', state.issues);
  const overlay = createStateOverlay(state.value, {
    schema: STATE_OVERLAY_SEED_SCHEMA,
    base: { stateDigest: state.value.stateDigest, observedDigest: state.value.observedDigest },
    scope: { overlayId: GROUP_ADAPTER_SCOPE_ID, slotClasses: combinedClassDeclarations(m1), writers: [GROUP_ADAPTER_WRITER] },
    bindings: [...m1.overlay.bindings, ...part.slots.map((w) => groupBinding(w.entry))],
    listings: [...m1.overlay.listings, ...part.listings.map(groupDeclaration)],
  });
  if (!overlay.ok) return wrapped('overlay-rejected', overlay.issues);
  crossCheck(m1, state.value, overlay.value, part.slots, part.listings);

  const e = g.evidence;
  const body: GroupOverlayAdapterBody = {
    schema: GROUP_OVERLAY_ADAPTER_SCHEMA,
    contractVersion: GROUP_OVERLAY_ADAPTER_CONTRACT_VERSION,
    input: {
      m1: { artifactDigest: m1.artifactDigest, documents: { named: m1.input.documents.named, verified: m1.input.documents.verified, files: [...m1Files] } },
      group: {
        evidenceDigest: digestOf(e),
        bundleRaw: { kind: 'raw', sha256: e.bundleRaw.sha256, size: e.bundleRaw.size },
        configDigest: e.configDigest,
        analysisAsOf: e.analysisAsOf,
        componentVersion: e.component.version,
        scope: { partition: e.scope.partition, accountIds: [...e.scope.accountIds] },
        documents: { named: g.selection.named, verified: g.selection.verified, files: [...g.selection.files] },
      },
    },
    m1,
    state: state.value,
    overlay: overlay.value,
    group: {
      subjects: [...b.subjects.values()].sort((x, y) => byText(x.subject, y.subject)),
      slots: part.slots.map((w) => w.entry).sort((x, y) => byText(slotOrder(x), slotOrder(y))),
      listings: [...part.listings].sort((x, y) => byText(listingOrder(x), listingOrder(y))),
      records: [...b.recordTable].sort((x, y) => byText(x.recordId, y.recordId)),
    },
  };
  return seal(body, m1, state.value, overlay.value);
}

function seal(body: GroupOverlayAdapterBody, m1: M1OverlayAdapterOutput, state: EvidenceState, overlay: StateOverlay): GroupAdapterResult<GroupOverlayAdapterOutput> {
  // The validated M1 output, state and overlay are kept by identity, so the views of their modules accept them.
  const output: GroupOverlayAdapterOutput = deepFreeze({ ...body, m1, state, overlay, artifactDigest: digestOf({ ...body, m1, state, overlay }) });
  const bytes = canonicalBytes(output);
  if (!bytes.ok) return reject('malformed', '', bytes.error);
  if (bytes.value.length > L.maxSerializedBytes) return reject('bounds', '', `the output exceeds ${String(L.maxSerializedBytes)} canonical bytes`);
  VALIDATED.add(output);
  return { ok: true, value: output };
}

/**
 * Translates the M1 snapshot (by `adaptM1Snapshot`) and the informational
 * group evidence into one v0.2 output. The group evidence must be the
 * normalization of the supplied group-bundle bytes under the supplied group
 * configuration, judged at the time and in the scope of the M1 snapshot; the
 * supplied documents of both sources are checked and recorded as the
 * selection. Anything else is rejected with structured issues.
 */
export function adaptGroupEvidence(input: GroupAdapterInput): GroupAdapterResult<GroupOverlayAdapterOutput> {
  return structured(() => {
    const m1 = adaptM1Snapshot(input.m1);
    if (!m1.ok) return wrapped('m1-rejected', m1.issues);
    const config = IngestConfig.safeParse(input.m1.config);
    if (!config.success) return reject('malformed', '/m1/config', 'the M1 configuration does not match its schema');
    const files = [...(input.m1.documents?.keys() ?? [])].sort(byText);
    const g = verifyGroup(input.group, m1.value, config.data.scope);
    return assemble(m1.value, files, g);
  });
}

/** As `adaptGroupEvidence`, over an M1 output validated by the M1 adapter module and its selection (see `GroupAdapterOverInput`). */
export function adaptGroupEvidenceOver(input: GroupAdapterOverInput): GroupAdapterResult<GroupOverlayAdapterOutput> {
  return structured(() => {
    if (!isValidatedM1AdapterOutput(input.m1)) return fail(UNVALIDATED);
    const g = verifyGroup(input.group, input.m1, input.m1Scope);
    return assemble(input.m1, input.m1DocumentFiles, g);
  });
}

// ---------------------------------------------------------------------------
// Serialization and checked read

/** RFC 8785 canonical bytes of a v0.2 output validated by this module. */
export function serializeGroupAdapterOutput(output: GroupOverlayAdapterOutput): GroupAdapterResult<Uint8Array> {
  if (!isValidatedGroupAdapterOutput(output)) return fail(UNVALIDATED);
  const bytes = canonicalBytes(output);
  return bytes.ok ? { ok: true, value: bytes.value } : fail([{ code: 'malformed', pointer: '', message: bytes.error }]);
}

/** Reads a serialized v0.2 output under the read bounds and checks it as `validateGroupAdapterOutput` does. */
export function readGroupAdapterOutput(bytes: Uint8Array): GroupAdapterResult<GroupOverlayAdapterOutput> {
  const decoded = decodeJson(bytes, GROUP_ADAPTER_READ_LIMITS);
  if (!decoded.ok) return fail([{ code: decoded.error.category === 'out-of-bound' ? 'bounds' : 'decode', pointer: decoded.error.pointer ?? '', message: decoded.error.message }]);
  return structured(() => check(decoded.value));
}

/**
 * Checks an in-memory v0.2 output: the embedded v0.1 output by the M1
 * adapter module; the combined state and overlay by their modules; that they
 * hold the M1 records, bindings and declarations exactly; the recorded
 * selections; every group encoding, recomputed; that the group tables match
 * the group records, bindings and declarations exactly; and the digest.
 * Internal consistency only: the evidence itself is checked by
 * `adaptGroupEvidence` and the lineage verifier.
 */
export function validateGroupAdapterOutput(value: unknown): GroupAdapterResult<GroupOverlayAdapterOutput> {
  if (isValidatedGroupAdapterOutput(value)) return { ok: true, value };
  return structured(() => check(value));
}

function checkSelection(s: DocumentSelection, at: string): void {
  checkSelectionFiles(s.files, `${at}/files`);
  if (s.files.length !== s.verified) reject('selection-invalid', at, `the selection records ${String(s.verified)} checked documents and names ${String(s.files.length)}`);
  if (s.verified > s.named) reject('selection-invalid', at, 'more checked documents than named ones');
}

/** An output of another contract version is told apart from a malformed one: its own build reads it. */
function checkContractVersion(value: unknown): void {
  if (typeof value !== 'object' || value === null) return;
  const { schema, contractVersion } = value as { readonly schema?: unknown; readonly contractVersion?: unknown };
  if (schema !== GROUP_OVERLAY_ADAPTER_SCHEMA || typeof contractVersion !== 'string' || contractVersion === GROUP_OVERLAY_ADAPTER_CONTRACT_VERSION) return;
  reject('unsupported', '/contractVersion', `contract version ${contractVersion.slice(0, 32)} is not supported; this build reads ${GROUP_OVERLAY_ADAPTER_CONTRACT_VERSION}`);
}

function check(value: unknown): GroupAdapterResult<GroupOverlayAdapterOutput> {
  checkContractVersion(value);
  const parsed = GroupOverlayAdapterOutput.safeParse(value);
  if (!parsed.success) return fail(schemaIssues(parsed.error, ''));
  const o = parsed.data;
  const m1Checked = validateM1AdapterOutput(o.m1);
  if (!m1Checked.ok) return wrapped('m1-rejected', m1Checked.issues);
  const m1 = m1Checked.value;
  if (o.input.m1.artifactDigest !== m1.artifactDigest) reject('integrity-mismatch', '/input/m1/artifactDigest', 'the input summary does not name the embedded M1 output');
  if (o.input.m1.documents.named !== m1.input.documents.named || o.input.m1.documents.verified !== m1.input.documents.verified) reject('selection-invalid', '/input/m1/documents', 'the M1 selection does not match the counts the M1 output records');
  checkSelection(o.input.m1.documents, '/input/m1/documents');
  checkSelection(o.input.group.documents, '/input/group/documents');
  const state = validateEvidenceState(o.state);
  if (!state.ok) return wrapped('state-rejected', state.issues);
  const overlay = validateStateOverlay(o.overlay, state.value);
  if (!overlay.ok) return wrapped('overlay-rejected', overlay.issues);
  const issues = new Issues();
  const bad = (pointer: string, message: string): void => {
    issues.add('integrity-mismatch', pointer, message);
  };

  // Combined scope, and the M1 part exactly as the v0.1 output holds it.
  const groupRecords = state.value.records.filter((r) => r.key.subjectKind === GROUP_SUBJECT_KIND);
  const expectedScope = { scopeId: GROUP_ADAPTER_SCOPE_ID, subjectKinds: [GROUP_SUBJECT_KIND, M1_SUBJECT_KIND].sort(byText), sources: sourcesOf(m1, groupRecords), reviewers: [] };
  if (canonicalText(state.value.scope) !== canonicalText(expectedScope)) bad('/state/scope', 'not the scope of a combined state');
  if (canonicalText(overlay.value.scope) !== canonicalText({ overlayId: GROUP_ADAPTER_SCOPE_ID, slotClasses: combinedClassDeclarations(m1), writers: [GROUP_ADAPTER_WRITER] })) bad('/overlay/scope', 'not the scope of a combined overlay');
  if (overlay.value.generation !== 0) bad('/overlay/generation', 'a v0.2 output holds a seed overlay');
  const m1Records = new Map(m1.state.records.map((r) => [r.recordId, canonicalText(r)] as const));
  const combinedM1 = state.value.records.filter((r) => r.key.subjectKind === M1_SUBJECT_KIND);
  if (combinedM1.length !== m1Records.size || combinedM1.some((r) => m1Records.get(r.recordId) !== canonicalText(r))) bad('/state/records', 'the combined state does not hold the M1 records exactly');
  if (state.value.records.length !== combinedM1.length + groupRecords.length) bad('/state/records', 'a record of another subject kind');

  // Group subjects: recomputed encodings, unique.
  const g = o.group;
  const subjects = new Map<string, string>();
  g.subjects.forEach((e, i) => {
    if (encodeM1Subject(e.owner) !== e.subject) bad(`/group/subjects/${String(i)}`, 'the subject is not the encoding of its owner');
    if (subjects.has(e.subject)) bad(`/group/subjects/${String(i)}`, 'subject listed twice');
    subjects.set(e.subject, e.entityType);
  });

  // Group records: table ids exactly the group records of the state; ids recomputed; the group bundle cited.
  const stateRecords = new Map(groupRecords.map((r) => [r.recordId, r] as const));
  const table = new Map<string, GroupRecordEntry>();
  g.records.forEach((e, i) => {
    const at = `/group/records/${String(i)}`;
    const r = stateRecords.get(e.recordId);
    if (r === undefined) bad(at, `record ${e.recordId} is not a group record of the state`);
    else {
      if (recordIdOf(e.observationId, e.role, r.key) !== e.recordId) bad(at, `record ${e.recordId} is not the encoding of its observation, role and key`);
      const prefix = e.role === 'listing-part' ? 'l:' : e.role === 'slot-content' ? 'c:' : 'e:';
      if (!r.key.attribute.startsWith(prefix)) bad(at, `record ${e.recordId} has role ${e.role} but attribute ${r.key.attribute}`);
      if (r.provenance.evidence.kind !== 'raw' || r.provenance.evidence.sha256 !== o.input.group.bundleRaw.sha256 || r.provenance.evidence.size !== o.input.group.bundleRaw.size) bad(at, `record ${e.recordId} does not cite the group bundle`);
      if (!subjects.has(r.key.subject)) bad(at, `record ${e.recordId} is about an unlisted subject`);
    }
    if (table.has(e.recordId)) bad(at, `record ${e.recordId} listed twice`);
    table.set(e.recordId, e);
  });
  if (table.size !== stateRecords.size) bad('/group/records', 'the record table does not cover every group record of the state');

  // Group slots: recomputed names and attributes; bindings exactly the M1 bindings and the group slots.
  const positions = new Set<string>();
  g.slots.forEach((e, i) => {
    const at = `/group/slots/${String(i)}`;
    if (KEY_FORM[e.slotClass] !== e.slotKey.by) bad(at, `slot class ${e.slotClass} does not take a ${e.slotKey.by} key`);
    if (encodeGroupSlotKey(e.slotKey) !== e.slotName) bad(at, 'the slot name is not the encoding of its slot key');
    const policy = POLICY_CLASSES.has(e.slotClass);
    if (e.existenceAttribute !== existenceAttribute(e.slotClass, e.slotName) || e.contentAttribute !== (policy ? contentAttribute(e.slotClass, e.slotName) : null)) bad(at, 'attributes are not derived from the slot');
    const ownerType = subjects.get(e.subject);
    if (ownerType === undefined || ownerType !== (e.slotClass === 'user-group-membership' ? 'user' : 'group')) bad(at, 'the slot owner is not a listed subject of the right entity type');
    if (positions.has(slotOrder(e))) bad(at, 'slot listed twice');
    positions.add(slotOrder(e));
    for (const id of e.records) {
      const r = stateRecords.get(id);
      if (r === undefined || r.key.subject !== e.subject || (r.key.attribute !== e.existenceAttribute && r.key.attribute !== e.contentAttribute)) bad(at, `record ${id} is not about this slot`);
    }
  });
  const text = (list: readonly unknown[]): string => canonicalText([...list.map((x) => canonicalText(x))].sort(byText));
  if (text([...m1.overlay.bindings, ...g.slots.map(groupBinding)]) !== text(overlay.value.bindings)) bad('/overlay/bindings', 'the overlay bindings are not exactly the M1 bindings and the group slots');

  // Group listings: declarations, parts, basis and members. The members of a
  // listing are exactly the keys of the slots of its inventory, and every slot
  // belongs to one listed inventory with the same applicability.
  const slotsOfInventory = new Map<string, { keys: string[]; applicability: Set<string>; listings: Set<string | null> }>();
  const observationOf = listingObservations(g.records);
  for (const s of g.slots) {
    const k = inventoryPosition(s);
    const known = slotsOfInventory.get(k) ?? { keys: [], applicability: new Set<string>(), listings: new Set<string | null>() };
    known.keys.push(encodeGroupSlotKey(s.slotKey));
    known.applicability.add(canonicalText(s.applicability));
    const listedBy = s.records.map((id) => observationOf.get(id)).filter((x) => x !== undefined);
    for (const x of listedBy) known.listings.add(x);
    if (listedBy.length === 0 && MEMBERSHIP_CLASSES.has(s.slotClass)) known.listings.add(null);
    slotsOfInventory.set(k, known);
  }
  const listedInventories = new Set<string>();
  const { completeness } = compareDirections(g.subjects, g.listings, g.slots, g.records);
  g.listings.forEach((e, i) => {
    const at = `/group/listings/${String(i)}`;
    const inventory = inventoryPosition(e);
    if (listedInventories.has(inventory)) bad(at, 'an inventory is listed twice');
    listedInventories.add(inventory);
    const own = slotsOfInventory.get(inventory) ?? { keys: [], applicability: new Set<string>(), listings: new Set<string | null>() };
    if (canonicalText(e.members.map(encodeGroupSlotKey)) !== canonicalText([...own.keys].sort(byText))) bad(at, 'the listing members are not exactly the keys of its slots, in order');
    if ([...own.applicability].some((x) => x !== canonicalText(e.applicability))) bad(at, 'a slot of the inventory has another applicability');
    if (subjects.get(e.subject) !== (e.slotClass === 'user-group-membership' ? 'user' : 'group')) bad(at, 'the listing owner is not a listed subject of the right entity type');
    const complete = e.state === 'complete-empty' || e.state === 'complete-non-empty';
    const usableParts = new Set(e.parts.filter((p) => p.usable).map((p) => p.observationId));
    if ([...own.listings].some((x) => x === null || !usableParts.has(x))) bad(at, 'a slot of the inventory is not listed by usable parts of it');
    const expected = completeness.get(e);
    if (expected !== undefined && expected !== e.observedCompleteness) bad(at, `the recorded completeness is ${e.observedCompleteness}; the parts and the other membership direction give ${expected}`);
    if ((e.declared === 'complete') !== (complete && everyEntryAttributed(e.slotClass, e.members))) bad(at, 'declared complete exactly when the inventory state is complete and every membership entry is attributed to an identity with a recorded unique id');
    if (complete && (e.applicability.state !== 'current' || e.observedCompleteness !== 'complete')) bad(at, 'a complete inventory that is not current and observed complete');
    const partIds = new Set<string>();
    for (const p of e.parts) {
      const t = table.get(p.recordId);
      if (t?.role !== 'listing-part' || t.observationId !== p.observationId) bad(at, `part ${p.observationId} does not name its listing-part record`);
      const r = stateRecords.get(p.recordId);
      if (r !== undefined && (r.key.subject !== e.subject || r.key.attribute !== partAttribute(e.slotClass, p.observationId))) bad(at, `part ${p.observationId} names a record of another listing`);
      // The completeness of the inventory is derived from these two fields: they must say what the record of the part says.
      if (p.usable !== (p.completeness !== 'not-usable')) bad(at, `part ${p.observationId} is usable exactly when it has a completeness`);
      if (e.applicability.state === 'current' && r !== undefined && p.usable !== (r.observation.status === 'present')) bad(at, `part ${p.observationId} is recorded otherwise in the state`);
      partIds.add(p.recordId);
    }
    if (e.basis.some((id) => !partIds.has(id))) bad(at, 'the basis cites a record outside the inventory parts');
    for (const m of e.members) if (KEY_FORM[e.slotClass] !== m.by) bad(at, 'a member key of the wrong form');
  });
  for (const k of slotsOfInventory.keys()) if (!listedInventories.has(k)) bad('/group/slots', 'a slot belongs to no listed inventory');
  if (text([...m1.overlay.listings, ...g.listings.map(groupDeclaration)]) !== text(overlay.value.listings)) bad('/overlay/listings', 'the overlay declarations are not exactly the M1 declarations and the group inventories');

  // Completeness of the tables.
  const slotOfKey = new Map<string, number>();
  g.slots.forEach((e, i) => {
    slotOfKey.set(`${e.subject}\u0000${e.existenceAttribute}`, i);
    if (e.contentAttribute !== null) slotOfKey.set(`${e.subject}\u0000${e.contentAttribute}`, i);
  });
  const ofSlot: string[][] = g.slots.map(() => []);
  const partCitations = new Map<string, number>();
  for (const e of g.listings) for (const p of e.parts) partCitations.set(p.recordId, (partCitations.get(p.recordId) ?? 0) + 1);
  g.records.forEach((e, i) => {
    const r = stateRecords.get(e.recordId);
    if (r === undefined) return;
    if (e.role === 'listing-part') {
      if (partCitations.get(e.recordId) !== 1) bad(`/group/records/${String(i)}`, `listing-part record ${e.recordId} is not the part of exactly one inventory`);
      return;
    }
    const slot = slotOfKey.get(`${r.key.subject}\u0000${r.key.attribute}`);
    if (slot === undefined) bad(`/group/records/${String(i)}`, `record ${e.recordId} is about no slot of the table`);
    else ofSlot[slot]?.push(e.recordId);
  });
  g.slots.forEach((e, i) => {
    if (canonicalText([...(ofSlot[i] ?? [])].sort(byText)) !== canonicalText(e.records)) bad(`/group/slots/${String(i)}`, 'the slot does not cite exactly the records of its keys, in order');
  });

  const ordered = (list: readonly string[]): boolean => list.every((x, i) => i === 0 || (list[i - 1] ?? '') < x);
  if (!ordered(g.subjects.map((e) => e.subject)) || !ordered(g.slots.map(slotOrder)) || !ordered(g.listings.map(listingOrder)) || !ordered(g.records.map((e) => e.recordId))) bad('/group', 'tables are not in canonical order');
  if (!issues.empty) return fail(issues.list);

  const { artifactDigest, ...rest } = o;
  const body: GroupOverlayAdapterBody = { ...rest, m1, state: state.value, overlay: overlay.value };
  if (digestOf(body) !== artifactDigest) return fail([{ code: 'integrity-mismatch', pointer: '/artifactDigest', message: 'the stored digest does not match the content (recomputed)' }]);
  return seal(body, m1, state.value, overlay.value);
}

// ---------------------------------------------------------------------------
// Views

/** The group-evidence slots of one owner and class in a validated output (owner: identity id or `unresolved:` key). */
export function groupSlotsOf(output: GroupOverlayAdapterOutput, owner: string, slotClass: GroupSlotClass): GroupAdapterResult<{ readonly listing: GroupListingEntry | null; readonly slots: readonly GroupSlotEntry[] }> {
  if (!isValidatedGroupAdapterOutput(output)) return fail(UNVALIDATED);
  return structured(() => {
    const subject = encodeM1Subject(owner);
    return {
      ok: true,
      value: deepFreeze({ listing: output.group.listings.find((e) => e.subject === subject && e.slotClass === slotClass) ?? null, slots: output.group.slots.filter((e) => e.subject === subject && e.slotClass === slotClass) }),
    };
  });
}

/**
 * The memberships of a validated output that one direction observed and the
 * listing of the other direction, complete by its own parts, omits; both
 * current. A `present` view of such a slot is what one direction reported,
 * not a resolved membership; both listings are declared incomplete. The
 * conflicts of the group evidence itself stay in the evidence the output
 * binds by digest.
 */
export function groupMembershipContradictionsOf(output: GroupOverlayAdapterOutput): GroupAdapterResult<readonly GroupMembershipContradiction[]> {
  if (!isValidatedGroupAdapterOutput(output)) return fail(UNVALIDATED);
  return { ok: true, value: deepFreeze([...compareDirections(output.group.subjects, output.group.listings, output.group.slots, output.group.records).contradictions]) };
}
