// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Normalisation of IAM group evidence (group evidence extension v0.1).
 *
 * Input: a validated group evidence bundle, its configuration, the raw bundle
 * reference and the disposition of every named document. Output: one
 * deterministic `GroupEvidence` artefact. No clock, no network, no policy
 * evaluation.
 *
 * Rules (see docs/phase-08/iam-group/IAM_GROUP_EVIDENCE_MODEL.md):
 *  - acquisition status and freshness follow the M1 rules (FR08); an
 *    `AccessDenied` during collection is a coverage gap, never an IAM deny;
 *  - groups, users and managed policies are identified by ARN and IAM unique
 *    id with the M1 identity registry: different or unknown unique ids are
 *    never merged, recreation is ordered only by evidenced absence, and
 *    existence at the analysis time needs fresh evidence;
 *  - references made by a listing (its owner, its items) are attributed to an
 *    incarnation by pinned unique id or by observation time, never by name
 *    alone and never across accounts;
 *  - only fresh, successful, in-scope observations are usable; stale,
 *    time-unknown and post-analysis observations are kept as history;
 *  - a listing is complete only with every page fetched, no truncation and
 *    (for managed attachments) no path filter; only a complete, current
 *    listing documents that nothing else is there;
 *  - disagreeing complete listings, items outside a complete listing, direct
 *    evidence of an unlisted policy, membership evidence from the user side
 *    against a complete group listing (and the converse), differing default
 *    versions and differing documents of one policy version are unresolved
 *    conflicts: nothing is chosen;
 *  - the two membership directions are compared in two phases: every
 *    contradicted pair is found from the completeness each inventory has by
 *    its own parts, and only then are the inventories updated. The result
 *    does not depend on the order of the inventories or on observation ids.
 */
import type {
  AcquisitionStatus,
  Applicability,
  DocumentDisposition,
  DocumentEvidence,
  DocumentObservation,
  DefaultVersion,
  Freshness,
  GroupBlocker,
  GroupBlockerCode,
  GroupConflict,
  GroupEntityType,
  GroupEvidence,
  GroupEvidenceClass,
  GroupEvidenceConfig,
  GroupIdentity,
  GroupObservationRecord,
  GroupSubject,
  InlinePolicyEntry,
  InventoryPart,
  InventoryState,
  ManagedAttachmentEntry,
  MemberEntry,
  MembershipInventory,
  PolicyInventory,
  PolicyVersionRecord,
  RawRef,
  ReferenceResolution,
  TimeOrUnknown,
  UserGroupsInventory,
} from '../domain/index.js';
import { GROUP_EVIDENCE_SCHEMA } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import type { ValidatedGroupBundle, ValidatedGroupObservation } from './group-validate.js';
import { parseIamArn } from './group-validate.js';
import { IdentityRegistry } from './identities.js';
import { quality } from './rules.js';

export const GROUP_EVIDENCE_VERSION = '0.3.0';
export const GROUP_COMPONENT = { name: 'stratovigil-group-evidence', version: GROUP_EVIDENCE_VERSION } as const;

export interface GroupNormalizeInput {
  readonly config: GroupEvidenceConfig;
  readonly validated: ValidatedGroupBundle;
  readonly bundleRaw: RawRef;
  /** Disposition of every document file named by the bundle. */
  readonly documents: ReadonlyMap<string, DocumentDisposition>;
}

const compare = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const uniqSorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort(compare);

/** Digest of the configuration together with the component version (changes when either changes). */
export function groupConfigDigest(config: GroupEvidenceConfig): string {
  const d = canonicalDigest({ config, component: GROUP_COMPONENT });
  if (!d.ok) throw new Error(`internal: configuration not canonicalisable: ${d.error}`);
  return d.value;
}

function evidenceClassOf(subject: GroupSubject): GroupEvidenceClass {
  switch (subject.kind) {
    case 'group-policy-listing':
      return subject.policyClass === 'group-inline' ? 'group-inline-listing' : 'group-managed-listing';
    default:
      return subject.kind;
  }
}

function subjectKeyOf(subject: GroupSubject): string {
  switch (subject.kind) {
    case 'group':
    case 'user':
    case 'managed-policy':
      return `${subject.kind}:${subject.arn}`;
    case 'group-members':
      return `group-members:${subject.group.arn}#${subject.group.groupId}`;
    case 'user-groups':
      return `user-groups:${subject.user.arn}#${subject.user.userId}`;
    case 'group-policy-listing':
      return `${subject.policyClass}-listing:${subject.group.arn}#${subject.group.groupId}`;
    case 'group-inline-policy':
      return `group-inline-policy:${subject.group.arn}#${subject.group.groupId}:${subject.policyName}`;
    case 'managed-policy-version':
      return `managed-policy-version:${subject.policyArn}:${subject.versionId}`;
  }
}

/** The ARN that places the observation in an account (the subject or the listing owner). */
function scopeArnOf(subject: GroupSubject): string {
  switch (subject.kind) {
    case 'group':
    case 'user':
    case 'managed-policy':
      return subject.arn;
    case 'group-members':
    case 'group-policy-listing':
    case 'group-inline-policy':
      return subject.group.arn;
    case 'user-groups':
      return subject.user.arn;
    case 'managed-policy-version':
      return subject.policyArn;
  }
}

/** FR08 acquisition status, as in M1: every group evidence subject is identified, so not-found is an evidenced absence. */
function acquisition(o: ValidatedGroupObservation): { status: AcquisitionStatus; reason: string | null } {
  const { service, operation } = o.input.request;
  if (o.source.sourceKind === 'emulator' && o.source.knownGaps.some((g) => g.service === service && g.operation === operation)) {
    const code = o.input.transport.code === null ? '' : ` (transport reported ${o.input.transport.code})`;
    return { status: 'error', reason: `emulator-gap: ${service}:${operation} is not faithfully emulated${code}` };
  }
  switch (o.input.transport.outcome) {
    case 'success':
      return { status: 'ok', reason: null };
    case 'access-denied':
      return { status: 'access-denied', reason: 'collection access denied; not an IAM authorisation result' };
    case 'not-found':
      return { status: 'evidenced-absent', reason: 'not-found response for an identified subject' };
    case 'throttled':
      return { status: 'error', reason: 'throttled' };
    case 'error':
      return { status: 'error', reason: 'collection error' };
    case 'not-attempted':
      return { status: 'not-attempted', reason: 'not attempted' };
  }
}

/** Freshness against the analysis time, as in M1: an unknown time is never fresh. */
function freshnessOf(config: GroupEvidenceConfig, evidenceClass: GroupEvidenceClass, observedAt: TimeOrUnknown): Freshness {
  if (observedAt === 'unknown') return 'time-unknown';
  const asOf = Date.parse(config.analysisAsOf);
  const at = Date.parse(observedAt);
  if (at > asOf + config.consistencyWindowSeconds * 1000) return 'after-analysis-time';
  const maxAge = config.freshness.perClass.find((c) => c.evidenceClass === evidenceClass)?.maxAgeSeconds ?? config.freshness.defaultMaxAgeSeconds;
  return Math.max(0, (asOf - at) / 1000) > maxAge ? 'stale' : 'fresh';
}

interface Obs {
  readonly v: ValidatedGroupObservation;
  readonly rec: GroupObservationRecord;
  readonly inScope: boolean;
  /** Successful, fresh and in scope: the only evidence of the current state. */
  readonly usable: boolean;
}

const aliasOf = (partition: string, type: 'group' | 'user' | 'managed-policy', arn: string): string => `${partition}:${type}:${arn}`;

interface Pagination {
  readonly pagesFetched: number;
  readonly truncated: boolean | 'unknown';
}

function partOf(o: Obs, pagination: Pagination | null, itemCount: number, pathPrefix: string | null): InventoryPart {
  const base = { observationId: o.rec.observationId, itemCount };
  if (o.rec.status !== 'ok' || pagination === null) {
    return { ...base, itemCount: 0, usable: false, completeness: 'not-usable', reasons: [`acquisition ${o.rec.status}${o.rec.reason === null ? '' : `: ${o.rec.reason}`}`] };
  }
  if (o.rec.freshness !== 'fresh') return { ...base, usable: false, completeness: 'not-usable', reasons: [`evidence ${o.rec.freshness}`] };
  const reasons: string[] = [];
  if (pagination.pagesFetched === 0) reasons.push('no page fetched');
  if (pagination.truncated === true) reasons.push('truncated (IsTruncated)');
  if (pathPrefix !== null && pathPrefix !== '/') reasons.push(`filtered by PathPrefix ${pathPrefix}`);
  if (reasons.length > 0) return { ...base, usable: true, completeness: 'incomplete', reasons };
  if (pagination.truncated === 'unknown') return { ...base, usable: true, completeness: 'unknown', reasons: ['truncation not recorded'] };
  return { ...base, usable: true, completeness: 'complete', reasons: [] };
}

interface ListingPart<T> {
  readonly obs: Obs;
  readonly part: InventoryPart;
  readonly owner: ReferenceResolution;
  /** Comparison key (ARN or policy key) and item. */
  readonly items: readonly { readonly key: string; readonly item: T }[];
}

type Completeness = 'complete' | 'incomplete' | 'unknown' | 'contradicted';

interface Draft<T> {
  readonly inventoryId: string;
  owner: ReferenceResolution;
  readonly parts: ListingPart<T>[];
  completeness: Completeness;
}

/** M1-R2 listing rule: complete parts must agree and no usable part may list an item outside them. */
function listingCompleteness<T>(d: Draft<T>, conflicts: Conflicts, predicate: GroupConflict['predicate']): void {
  const usable = d.parts.filter((p) => p.part.usable);
  const complete = usable.filter((p) => p.part.completeness === 'complete');
  const keysOf = (p: ListingPart<T>): string => JSON.stringify(uniqSorted(p.items.map((i) => i.key)));
  if (complete.length > 0) {
    const sets = new Map<string, string[]>();
    for (const p of complete) addTo(sets, keysOf(p), p.obs.rec.observationId);
    const listed = new Set(complete.flatMap((p) => p.items.map((i) => i.key)));
    const extra = usable.filter((p) => p.items.some((i) => !listed.has(i.key)));
    if (sets.size > 1 || extra.length > 0) {
      const values = [...sets.entries()].map(([value, evidence]) => ({ value: `complete listing ${value}`, evidence: uniqSorted(evidence) }));
      for (const p of extra) values.push({ value: `listing with items outside the complete listing ${keysOf(p)}`, evidence: [p.obs.rec.observationId] });
      addConflict(conflicts, predicate, d.inventoryId, values);
      d.completeness = 'contradicted';
      return;
    }
    d.completeness = 'complete';
    return;
  }
  d.completeness = usable.some((p) => p.part.completeness === 'incomplete') ? 'incomplete' : 'unknown';
}

/** The conflicts found so far, by id: a bundle may add thousands of values to one. */
type Conflicts = Map<string, { readonly predicate: GroupConflict['predicate']; readonly subject: string; readonly values: Map<string, Set<string>> }>;

function addConflict(conflicts: Conflicts, predicate: GroupConflict['predicate'], subject: string, values: { value: string; evidence: string[] }[]): void {
  const conflictId = `${predicate}:${subject}`;
  const conflict = conflicts.get(conflictId) ?? { predicate, subject, values: new Map<string, Set<string>>() };
  for (const v of values) {
    const evidence = conflict.values.get(v.value);
    if (evidence === undefined) conflict.values.set(v.value, new Set(v.evidence));
    else for (const e of v.evidence) evidence.add(e);
  }
  if (conflict.values.size >= 2) conflicts.set(conflictId, conflict);
}

const recordedConflicts = (conflicts: Conflicts): GroupConflict[] =>
  [...conflicts]
    .map(([conflictId, { predicate, subject, values }]) => ({
      conflictId,
      predicate,
      subject,
      values: [...values].map(([value, evidence]) => ({ value, evidence: uniqSorted(evidence) })).sort((a, b) => compare(a.value, b.value)),
      resolution: 'unresolved' as const,
    }))
    .sort((a, b) => compare(a.conflictId, b.conflictId));

/** Adds to the list of a key, made when it is not there. */
function addTo<K, T>(map: Map<K, T[]>, key: K, item: T): void {
  const list = map.get(key);
  if (list === undefined) map.set(key, [item]);
  else list.push(item);
}

/**
 * One current membership inventory, as the comparison of the two directions
 * reads it. Nothing here changes while pairs are looked for.
 */
interface DirectionListing {
  /** The owner: a resolved, current identity. */
  readonly owner: { readonly identity: string; readonly alias: string; readonly uniqueId: string | null };
  readonly inventoryId: string;
  /** Completeness by its own parts alone, before any comparison between directions. */
  readonly own: Completeness;
  /** Usable observations that list each resolved identity. */
  readonly named: ReadonlyMap<string, ReadonlySet<string>>;
  /** Unattributed references by alias: the unique id each one pins, or null. */
  readonly unattributed: ReadonlyMap<string, readonly (string | null)[]>;
  /** Usable complete parts: the evidence of an omission. */
  readonly completeParts: readonly string[];
}

interface OmittedMembership {
  readonly observing: DirectionListing;
  readonly omitting: DirectionListing;
  /** Every usable observation that lists the membership. */
  readonly evidence: readonly string[];
}

/** Whether an unattributed reference of the listing may denote the entity: same alias, and no unique id that tells them apart. */
function mayName(listing: DirectionListing, entity: DirectionListing['owner']): boolean {
  return (listing.unattributed.get(entity.alias) ?? []).some((pinned) => pinned === null || entity.uniqueId === null || pinned === entity.uniqueId);
}

/**
 * Every membership that a listing of `observing` names and the listing of the
 * named identity, complete by its own parts, omits. Both maps hold current
 * inventories by owner identity. The work follows the listed memberships.
 */
function omittedMemberships(observing: ReadonlyMap<string, DirectionListing>, opposite: ReadonlyMap<string, DirectionListing>): OmittedMembership[] {
  const out: OmittedMembership[] = [];
  for (const listing of observing.values()) {
    for (const [identity, evidence] of listing.named) {
      const other = opposite.get(identity);
      if (other?.own !== 'complete' || other.named.has(listing.owner.identity) || mayName(other, listing.owner)) continue;
      out.push({ observing: listing, omitting: other, evidence: [...evidence] });
    }
  }
  return out;
}

function applicabilityOf(owner: ReferenceResolution, hasUsable: boolean): Applicability {
  switch (owner.existence) {
    case 'unresolved':
      return { state: 'unknown', reason: 'the owner reference is not attributable to one incarnation' };
    case 'superseded':
      return { state: 'historical', reason: 'the owner incarnation was superseded by a recreation' };
    case 'evidenced-absent':
      return { state: 'historical', reason: 'the owner is evidenced absent at the analysis time' };
    case 'unknown':
      return { state: 'unknown', reason: 'the owner existence at the analysis time is unknown' };
    case 'current':
      return hasUsable ? { state: 'current', reason: 'current owner and fresh evidence' } : { state: 'unknown', reason: 'no fresh, successful evidence' };
  }
}

function stateOf<T>(d: Draft<T>, emptyAllowed: boolean): { state: InventoryState; reason: string } {
  const owner = d.owner;
  if (owner.existence === 'unresolved') return { state: 'unknown', reason: `owner not attributable: ${owner.reason}` };
  if (owner.existence === 'evidenced-absent') return { state: 'owner-absent', reason: 'the owner is evidenced absent; observed items are history' };
  if (owner.existence === 'superseded') return { state: 'historical', reason: 'the owner incarnation was superseded; observed items are history' };
  if (d.completeness === 'contradicted') return { state: 'conflicting', reason: 'the evidence contradicts itself (see conflicts)' };
  if (owner.existence === 'unknown') return { state: 'unknown', reason: 'the owner existence at the analysis time is unknown' };
  const usable = d.parts.filter((p) => p.part.usable);
  if (d.completeness === 'complete') {
    const n = new Set(usable.flatMap((p) => p.items.map((i) => i.key))).size;
    if (n === 0 && emptyAllowed) return { state: 'complete-empty', reason: 'a complete, current listing documents that there are no items' };
    return { state: 'complete-non-empty', reason: 'a complete, current listing' };
  }
  if (d.completeness === 'incomplete') return { state: 'partial', reason: `listed items are a lower bound: ${uniqSorted(usable.flatMap((p) => p.part.reasons)).join('; ')}` };
  if (usable.length > 0) return { state: 'unknown', reason: 'listing truncation not recorded' };
  if (d.parts.length === 0) return { state: 'unknown', reason: 'no observation' };
  if (d.parts.some((p) => p.obs.rec.status === 'ok')) return { state: 'not-fresh', reason: `only ${uniqSorted(d.parts.filter((p) => p.obs.rec.status === 'ok').map((p) => p.obs.rec.freshness)).join(', ')} evidence` };
  return { state: 'acquisition-failed', reason: `acquisition ${uniqSorted(d.parts.map((p) => p.obs.rec.status)).join(', ')}` };
}

function documentObservation(o: Obs, d: DocumentDisposition | null): DocumentObservation {
  const base = { observationId: o.rec.observationId, status: o.rec.status, freshness: o.rec.freshness, file: null, raw: null, canonical: null };
  if (o.rec.status === 'evidenced-absent') return { ...base, disposition: 'not-found', detail: 'not-found response' };
  if (o.rec.status !== 'ok') return { ...base, disposition: 'not-obtained', detail: `acquisition ${o.rec.status}${o.rec.reason === null ? '' : `: ${o.rec.reason}`}` };
  if (d === null) return { ...base, disposition: 'no-document', detail: 'the response was recorded without its document' };
  switch (d.state) {
    case 'accepted':
      return { ...base, disposition: 'accepted', file: d.file, raw: d.raw, canonical: d.canonical, detail: 'well-formed JSON within bounds; grammar not validated' };
    case 'rejected':
      return { ...base, disposition: 'rejected', file: d.file, raw: d.raw, detail: `${d.category}: ${d.code}` };
    case 'not-retained':
      return { ...base, disposition: 'not-retained', file: d.file, detail: d.reason };
  }
}

/**
 * Evidence about one document from every in-scope observation of it
 * (IAM-G-R2). Observations supporting the canonical content and observations
 * carrying each exact raw representation are listed separately; a raw
 * reference is never attributed to an observation that carried other bytes.
 * Every observation keeps its own disposition. The document is `accepted`
 * only when every fresh, successful observation is accepted with one
 * canonical content.
 */
function documentFromDispositions(observed: readonly Obs[], disposition: (o: Obs) => DocumentDisposition | null, conflicts: Conflicts, predicate: GroupConflict['predicate'], subject: string): DocumentEvidence {
  const sorted = [...observed].sort((a, b) => compare(a.rec.observationId, b.rec.observationId));
  const observations = sorted.map((o) => documentObservation(o, disposition(o)));
  const fresh = observations.filter((x) => x.freshness === 'fresh');
  const freshOk = fresh.filter((x) => x.status === 'ok');
  const freshAbsent = fresh.filter((x) => x.status === 'evidenced-absent');
  const ids = (xs: readonly DocumentObservation[]): string[] => uniqSorted(xs.map((x) => x.observationId));
  const variants = new Map<string, { raw: NonNullable<DocumentObservation['raw']>; files: Set<string>; evidence: string[] }>();
  for (const x of freshOk) {
    if (x.raw === null) continue;
    const v = variants.get(x.raw.sha256) ?? { raw: x.raw, files: new Set<string>(), evidence: [] };
    if (x.file !== null) v.files.add(x.file);
    v.evidence.push(x.observationId);
    variants.set(x.raw.sha256, v);
  }
  const raw = [...variants.values()].map((v) => ({ raw: v.raw, files: uniqSorted(v.files), evidence: uniqSorted(v.evidence) })).sort((a, b) => compare(a.raw.sha256, b.raw.sha256));
  const base = { canonical: null, canonicalEvidence: [], raw, observations };
  if (freshOk.length > 0 && freshAbsent.length > 0) {
    addConflict(conflicts, predicate, subject, [
      { value: 'present', evidence: ids(freshOk) },
      { value: 'not-found', evidence: ids(freshAbsent) },
    ]);
    return { ...base, state: 'conflicting', reason: 'present and not-found in fresh evidence', evidence: ids([...freshOk, ...freshAbsent]) };
  }
  if (freshOk.length > 0) {
    const evidence = ids(freshOk);
    const digests = new Map<string, string[]>();
    for (const x of freshOk) if (x.canonical !== null) addTo(digests, x.canonical.sha256, x.observationId);
    if (digests.size > 1) {
      addConflict(conflicts, predicate, subject, [...digests.entries()].map(([value, ev]) => ({ value: `canonical ${value}`, evidence: ev })));
      return { ...base, state: 'conflicting', reason: 'fresh evidence carries different canonical documents', evidence };
    }
    const kinds = new Map<string, string[]>();
    for (const x of freshOk) addTo(kinds, x.disposition, x.observationId);
    if (kinds.size > 1) {
      const detail = [...kinds.entries()].sort((a, b) => compare(a[0], b[0])).map(([k, ev]) => `${k} (${uniqSorted(ev).join(', ')})`).join('; ');
      return { ...base, state: 'mixed', reason: `fresh observations disagree on the document disposition: ${detail}`, evidence };
    }
    const only = freshOk[0];
    if (only?.disposition === 'accepted' && only.canonical !== null) {
      return { ...base, state: 'accepted', canonical: only.canonical, canonicalEvidence: evidence, reason: `one canonical content in ${String(freshOk.length)} fresh observation(s), ${String(raw.length)} raw representation(s); grammar not validated`, evidence };
    }
    if (only?.disposition === 'rejected') return { ...base, state: 'rejected', reason: uniqSorted(freshOk.map((x) => x.detail)).join('; '), evidence };
    if (only?.disposition === 'not-retained') return { ...base, state: 'not-retained', reason: uniqSorted(freshOk.map((x) => x.detail)).join('; '), evidence };
    return { ...base, state: 'not-observed', reason: 'the response was recorded without its document', evidence };
  }
  if (freshAbsent.length > 0) return { ...base, state: 'evidenced-absent', reason: 'fresh not-found response', evidence: ids(freshAbsent) };
  const others = observations.filter((x) => x.freshness !== 'fresh' || (x.status !== 'ok' && x.status !== 'evidenced-absent'));
  const ok = others.filter((x) => x.status === 'ok' || x.status === 'evidenced-absent');
  if (ok.length > 0) return { ...base, state: 'not-fresh', reason: `only ${uniqSorted(ok.map((x) => x.freshness)).join(', ')} evidence`, evidence: ids(ok) };
  if (others.length > 0) return { ...base, state: 'acquisition-failed', reason: `acquisition ${uniqSorted(others.map((x) => x.status)).join(', ')}`, evidence: ids(others) };
  return { ...base, state: 'not-observed', reason: 'no observation of the document', evidence: [] };
}

export function normalizeGroupEvidence(input: GroupNormalizeInput): GroupEvidence {
  const { config, validated, bundleRaw, documents } = input;
  const scopeAccounts = new Set(config.scope.accountIds);

  // 1. Observation records, sorted by id (the result does not depend on the bundle order).
  const all: Obs[] = [...validated.observations]
    .sort((a, b) => compare(a.input.observationId, b.input.observationId))
    .map((v) => {
      const { status, reason } = acquisition(v);
      const evidenceClass = evidenceClassOf(v.input.subject);
      const freshness = freshnessOf(config, evidenceClass, v.input.observedAt);
      const reasons: string[] = [];
      if (v.input.request.partition !== config.scope.partition) reasons.push(`partition ${v.input.request.partition} is not the scope partition`);
      const account = parseIamArn(scopeArnOf(v.input.subject))?.account ?? '';
      if (account !== 'aws' && !scopeAccounts.has(account)) reasons.push(`account ${account} is not in scope`);
      const file = v.content !== null && (v.content.kind === 'group-inline-policy' || v.content.kind === 'managed-policy-version') ? v.content.value.documentFile : null;
      const disposition = file === null ? undefined : documents.get(file);
      const rec: GroupObservationRecord = {
        observationId: v.input.observationId,
        sourceId: v.input.sourceId,
        sourceKind: v.source.sourceKind,
        sourceVersion: v.source.toolVersion,
        quality: quality(v.source),
        request: v.input.request,
        evidenceClass,
        subjectKey: subjectKeyOf(v.input.subject),
        transport: v.input.transport,
        status,
        reason,
        observedAt: v.input.observedAt,
        collectedAt: v.input.collectedAt,
        freshness,
        origin: 'synthetic',
        bundleRaw,
        rawPointer: `/observations/${String(v.index)}`,
        documents: disposition === undefined ? [] : [disposition],
        scope: { state: reasons.length === 0 ? 'in-scope' : 'out-of-scope', reasons },
      };
      const inScope = reasons.length === 0;
      return { v, rec, inScope, usable: inScope && status === 'ok' && freshness === 'fresh' };
    });
  const obs = all.filter((o) => o.inScope);
  const partition = config.scope.partition;

  // 2. Identities (M1 registry: incarnations by unique id, ordered only by evidenced absence).
  const registry = new IdentityRegistry<GroupEntityType>();
  const observedIdentity = new Map<string, string>();
  const register = (o: Obs, type: GroupEntityType, arn: string, uniqueId: string): void => {
    const p = parseIamArn(arn);
    if (p === null) return;
    const id = registry.observe(
      { partition, accountId: p.account === 'aws' ? null : p.account, region: null, entityType: type, nativeId: `${p.type}${p.path}${p.name}`, arn, uniqueId, alias: aliasOf(partition, type, arn) },
      o.rec.observationId,
      o.rec.observedAt,
      o.rec.freshness,
    );
    observedIdentity.set(o.rec.observationId, id);
  };
  const absent = (o: Obs, type: GroupEntityType, arn: string): void => { registry.observeAbsence(aliasOf(partition, type, arn), o.rec.observationId, o.rec.observedAt, o.rec.freshness); };
  for (const o of obs) {
    const s = o.v.input.subject;
    const c = o.v.content;
    const isAbsent = o.rec.status === 'evidenced-absent';
    if (s.kind === 'group' && c?.kind === 'group') register(o, 'group', s.arn, c.value.groupId);
    else if (s.kind === 'user' && c?.kind === 'user') register(o, 'user', s.arn, c.value.userId);
    else if (s.kind === 'managed-policy' && c?.kind === 'managed-policy') register(o, 'managed-policy', s.arn, c.value.policyId);
    else if (isAbsent && (s.kind === 'group' || s.kind === 'user' || s.kind === 'managed-policy')) absent(o, s.kind, s.arn);
    // GetGroup, ListGroupPolicies and ListAttachedGroupPolicies identify the group by name: NoSuchEntity means it does not exist.
    else if (isAbsent && (s.kind === 'group-members' || s.kind === 'group-policy-listing')) absent(o, 'group', s.group.arn);
    else if (isAbsent && s.kind === 'user-groups') absent(o, 'user', s.user.arn);
    // GetGroupPolicy and GetPolicyVersion NoSuchEntity may mean the policy, the version or the owner: no identity absence is inferred.
  }

  const resolve = (type: GroupEntityType, arn: string, pinned: string | null, o: Obs): ReferenceResolution => {
    const alias = aliasOf(partition, type, arn);
    const pin = pinned === null || pinned === 'unknown' ? null : pinned;
    const r = registry.resolveAt(alias, o.rec.observedAt, o.rec.freshness, pin);
    const reason =
      r.identity === null
        ? `no ${type} incarnation is attributable (${r.resolution}${pin === null ? '' : `, pinned ${pin} not observed or ambiguous`})`
        : pin === null
          ? 'attributed by observation time'
          : 'attributed by pinned unique id';
    return { alias, arn, pinnedUniqueId: pin, resolution: r.resolution, identity: r.identity, existence: r.existence, reason };
  };
  const notAttributable = (type: GroupEntityType, arn: string, pinned: string, why: string): ReferenceResolution => ({
    alias: aliasOf(partition, type, arn),
    arn,
    pinnedUniqueId: pinned === 'unknown' ? null : pinned,
    resolution: 'not-attributable',
    identity: null,
    existence: 'unresolved',
    reason: why,
  });
  const ownerKey = (r: ReferenceResolution): string => r.identity ?? `unresolved:${r.alias}#${r.pinnedUniqueId ?? 'unpinned'}`;
  const identities = registry.identities();
  const identityById = new Map(identities.map((i) => [i.identityId, i]));
  const groupRefOf = (id: string): ReferenceResolution => {
    const i = identityById.get(id);
    return { alias: aliasOf(partition, 'group', i?.arn ?? ''), arn: i?.arn ?? '', pinnedUniqueId: null, resolution: 'resolved', identity: id, existence: i?.existence ?? 'unknown', reason: 'the group identity itself' };
  };
  const conflicts: Conflicts = new Map();

  // 3. Membership inventories (GetGroup users) and user group inventories (ListGroupsForUser).
  type Member = { readonly arn: string; readonly listedId: string };
  const memberships = new Map<string, Draft<Member>>();
  const userGroups = new Map<string, Draft<Member>>();
  const draftFor = <T>(map: Map<string, Draft<T>>, prefix: string, owner: ReferenceResolution): Draft<T> => {
    const id = `${prefix}:${ownerKey(owner)}`;
    let d = map.get(id);
    if (d === undefined) {
      d = { inventoryId: id, owner, parts: [], completeness: 'unknown' };
      map.set(id, d);
    } else if (d.owner.pinnedUniqueId === null && owner.pinnedUniqueId !== null) {
      // Several listings of one owner: an attribution by unique id is kept over one by time, whatever the order.
      d.owner = owner;
    }
    return d;
  };
  for (const o of obs) {
    const s = o.v.input.subject;
    const c = o.v.content;
    if (s.kind === 'group-members') {
      const owner = resolve('group', s.group.arn, s.group.groupId, o);
      const items = c?.kind === 'group-members' ? c.value.items.map((i) => ({ key: i.arn, item: { arn: i.arn, listedId: i.userId } })) : [];
      const part = partOf(o, c?.kind === 'group-members' ? c.value.pagination : null, items.length, null);
      draftFor(memberships, 'membership', owner).parts.push({ obs: o, part, owner, items: part.usable ? items : [] });
    } else if (s.kind === 'user-groups') {
      const owner = resolve('user', s.user.arn, s.user.userId, o);
      const items = c?.kind === 'user-groups' ? c.value.items.map((i) => ({ key: i.arn, item: { arn: i.arn, listedId: i.groupId } })) : [];
      const part = partOf(o, c?.kind === 'user-groups' ? c.value.pagination : null, items.length, null);
      draftFor(userGroups, 'user-groups', owner).parts.push({ obs: o, part, owner, items: part.usable ? items : [] });
    }
  }
  for (const i of identities) if (i.entityType === 'group') draftFor(memberships, 'membership', groupRefOf(i.identityId));
  const accountOf = (arn: string): string => parseIamArn(arn)?.account ?? '';
  interface Entry {
    ref: ReferenceResolution;
    readonly listedId: string;
    readonly evidence: string[];
    readonly outside: boolean;
  }
  const memberEntries = (d: Draft<Member>, type: 'user' | 'group'): Map<string, Entry> => {
    const out = new Map<string, Entry>();
    for (const p of [...d.parts].filter((x) => x.part.usable).sort((a, b) => compare(a.obs.rec.observationId, b.obs.rec.observationId))) {
      for (const { item } of p.items) {
        const key = `${item.arn}#${item.listedId}`;
        const outside = accountOf(item.arn) !== accountOf(d.owner.arn);
        const ref = outside ? notAttributable(type, item.arn, item.listedId, `listed ${type} is outside the account of ${d.owner.arn}`) : resolve(type, item.arn, item.listedId, p.obs);
        const prev = out.get(key);
        if (prev === undefined) out.set(key, { ref, listedId: item.listedId, evidence: [p.obs.rec.observationId], outside });
        else {
          prev.evidence.push(p.obs.rec.observationId);
          if (prev.ref.identity !== ref.identity) prev.ref = { ...prev.ref, resolution: 'unresolved', identity: null, existence: 'unresolved', reason: 'listings at different times attribute the item to different incarnations' };
        }
      }
    }
    return out;
  };

  /** The unique id known for what a reference denotes; null when none is known. */
  const knownUniqueId = (ref: ReferenceResolution): string | null => {
    const id = ref.identity === null ? ref.pinnedUniqueId : (identityById.get(ref.identity)?.uniqueId ?? null);
    return id === 'unknown' ? null : id;
  };

  /**
   * Entries and own completeness of the membership inventories of one
   * direction. Parts are compared by ARN, and by unique id as well when they
   * name one ARN with different unique ids: two incarnations are two members.
   */
  const settle = (map: ReadonlyMap<string, Draft<Member>>, type: 'user' | 'group', cache: Map<string, Map<string, Entry>>): Map<string, DirectionListing> => {
    const current = new Map<string, DirectionListing>();
    for (const d of map.values()) {
      const entries = memberEntries(d, type);
      cache.set(d.inventoryId, entries);
      const uniqueIds = new Map<string, Set<string>>();
      for (const { ref } of entries.values()) {
        const id = knownUniqueId(ref);
        if (id !== null) uniqueIds.set(ref.arn, (uniqueIds.get(ref.arn) ?? new Set<string>()).add(id));
      }
      const keyOf = ({ arn, listedId }: Member): string => {
        if ((uniqueIds.get(arn)?.size ?? 0) < 2) return arn;
        const ref = entries.get(`${arn}#${listedId}`)?.ref;
        return `${arn}#${(ref === undefined ? null : knownUniqueId(ref)) ?? 'unknown'}`;
      };
      const compared: Draft<Member> = { ...d, parts: d.parts.map((p) => ({ ...p, items: p.items.map(({ item }) => ({ key: keyOf(item), item })) })) };
      listingCompleteness(compared, conflicts, 'membership-listing');
      d.completeness = compared.completeness;

      const usable = d.parts.filter((p) => p.part.usable);
      if (d.owner.identity === null || applicabilityOf(d.owner, usable.length > 0).state !== 'current') continue;
      const named = new Map<string, Set<string>>();
      const unattributed = new Map<string, (string | null)[]>();
      for (const { ref, evidence } of entries.values()) {
        if (ref.identity === null) {
          addTo(unattributed, ref.alias, ref.pinnedUniqueId);
          continue;
        }
        const ids = named.get(ref.identity) ?? new Set<string>();
        for (const id of evidence) ids.add(id);
        named.set(ref.identity, ids);
      }
      current.set(d.owner.identity, {
        owner: { identity: d.owner.identity, alias: d.owner.alias, uniqueId: knownUniqueId(d.owner) },
        inventoryId: d.inventoryId,
        own: d.completeness,
        named,
        unattributed,
        completeParts: usable.filter((p) => p.part.completeness === 'complete').map((p) => p.obs.rec.observationId),
      });
    }
    return current;
  };
  const memberCache = new Map<string, Map<string, Entry>>();
  const groupCache = new Map<string, Map<string, Entry>>();
  const groupListings = settle(memberships, 'user', memberCache);
  const userListings = settle(userGroups, 'group', groupCache);

  // Cross-direction: first every contradicted pair, from the listings as they are by themselves; then the updates.
  const byUsers = omittedMemberships(userListings, groupListings);
  const byGroups = omittedMemberships(groupListings, userListings);
  for (const { observing, omitting, evidence } of byUsers) {
    addConflict(conflicts, 'group-membership', `${omitting.owner.identity}|${observing.owner.identity}`, [
      { value: 'member (user-side listing)', evidence: [...evidence] },
      { value: 'not listed by a complete group listing', evidence: [...omitting.completeParts] },
    ]);
  }
  for (const { observing, omitting, evidence } of byGroups) {
    addConflict(conflicts, 'group-membership', `${observing.owner.identity}|${omitting.owner.identity}`, [
      { value: 'member (group listing)', evidence: [...evidence] },
      { value: 'not listed by a complete user-side listing', evidence: [...omitting.completeParts] },
    ]);
  }
  for (const { observing, omitting } of [...byUsers, ...byGroups]) {
    for (const { inventoryId } of [observing, omitting]) {
      const d = memberships.get(inventoryId) ?? userGroups.get(inventoryId);
      if (d !== undefined) d.completeness = 'contradicted';
    }
  }

  // 4. Policy inventories (ListGroupPolicies, ListAttachedGroupPolicies) and direct evidence.
  type PolicyItem = { readonly name: string | null; readonly policyArn: string | null };
  const policies = new Map<string, Draft<PolicyItem>>();
  const pathPrefixes = new Map<string, (string | null)[]>();
  /** Direct observations of inline policies, by owner and then by name. */
  const inlineDirect = new Map<string, Map<string, Obs[]>>();
  const managedMeta = new Map<string, Obs[]>();
  /** Fresh, in-scope NoSuchEntity responses of GetPolicy, by policy ARN (pre-M4 R-2). */
  const managedAbsent = new Map<string, Obs[]>();
  const versions: { o: Obs; ref: ReferenceResolution; versionId: string }[] = [];
  for (const o of obs) {
    const s = o.v.input.subject;
    const c = o.v.content;
    if (s.kind === 'group-policy-listing') {
      const owner = resolve('group', s.group.arn, s.group.groupId, o);
      const listing = c?.kind === 'group-policy-listing' ? c.value : null;
      const items = (listing?.items ?? []).map((i) => (i.by === 'name' ? { key: `name:${i.name}`, item: { name: i.name, policyArn: null } } : { key: `arn:${i.policyArn}`, item: { name: null, policyArn: i.policyArn } }));
      const part = partOf(o, listing?.pagination ?? null, items.length, listing?.pathPrefix ?? null);
      const d = draftFor(policies, `policy:${s.policyClass}`, owner);
      d.parts.push({ obs: o, part, owner, items: part.usable ? items : [] });
      if (part.usable) addTo(pathPrefixes, d.inventoryId, listing?.pathPrefix ?? null);
    } else if (s.kind === 'group-inline-policy') {
      const owner = resolve('group', s.group.arn, s.group.groupId, o);
      const own = inlineDirect.get(ownerKey(owner)) ?? new Map<string, Obs[]>();
      addTo(own, s.policyName, o);
      inlineDirect.set(ownerKey(owner), own);
    } else if (s.kind === 'managed-policy' && o.rec.status === 'evidenced-absent' && o.rec.freshness === 'fresh') {
      addTo(managedAbsent, s.arn, o);
    } else if (s.kind === 'managed-policy' && c?.kind === 'managed-policy') {
      const id = observedIdentity.get(o.rec.observationId);
      if (id !== undefined) addTo(managedMeta, id, o);
    } else if (s.kind === 'managed-policy-version') {
      versions.push({ o, ref: resolve('managed-policy', s.policyArn, null, o), versionId: s.versionId });
    }
  }
  for (const i of identities) {
    if (i.entityType !== 'group') continue;
    draftFor(policies, 'policy:group-inline', groupRefOf(i.identityId));
    draftFor(policies, 'policy:group-managed-attachment', groupRefOf(i.identityId));
  }
  for (const d of policies.values()) listingCompleteness(d, conflicts, 'policy-listing');
  // Direct evidence of an inline policy that a complete listing omits contradicts the listing (as M1-R2.1).
  for (const d of policies.values()) {
    if (!d.inventoryId.startsWith('policy:group-inline:') || d.completeness !== 'complete') continue;
    const listed = new Set(d.parts.flatMap((p) => p.items.map((i) => i.item.name)));
    const complete = d.parts.filter((p) => p.part.completeness === 'complete').map((p) => p.obs.rec.observationId);
    for (const [name, os] of inlineDirect.get(ownerKey(d.owner)) ?? []) {
      if (listed.has(name)) continue;
      const direct = os.filter((o) => o.usable);
      if (direct.length === 0) continue;
      addConflict(conflicts, 'policy-listing', d.inventoryId, [
        { value: `complete listing without ${name}`, evidence: complete },
        { value: `inline policy ${name} observed directly`, evidence: direct.map((o) => o.rec.observationId) },
      ]);
      d.completeness = 'contradicted';
    }
  }

  const dispositionOf = (o: Obs): DocumentDisposition | null => o.rec.documents[0] ?? null;
  const versionsOf = new Map<string | null, typeof versions>();
  for (const v of versions) addTo(versionsOf, v.ref.identity, v);
  interface PolicyDefault { readonly dv: DefaultVersion; readonly awsManaged: boolean | 'unknown' }
  /** One policy may be attached to thousands of groups: what is known of it is worked out once. */
  const defaults = new Map<string | null, PolicyDefault>();
  const defaultVersionOf = (policy: ReferenceResolution): PolicyDefault => {
    const known = defaults.get(policy.identity) ?? defaultVersionFrom(policy);
    defaults.set(policy.identity, known);
    return known;
  };
  const defaultVersionFrom = (policy: ReferenceResolution): PolicyDefault => {
    if (policy.identity === null) return { dv: { state: 'unknown', versionId: null, reason: 'managed policy not attributable', evidence: [] }, awsManaged: 'unknown' };
    const meta = managedMeta.get(policy.identity) ?? [];
    const fresh = meta.filter((o) => o.rec.freshness === 'fresh');
    const awsManagedValues = uniqSorted(fresh.map((o) => (o.v.content?.kind === 'managed-policy' ? String(o.v.content.value.awsManaged) : 'unknown')));
    const awsManaged = awsManagedValues.length === 1 && awsManagedValues[0] !== 'unknown' ? awsManagedValues[0] === 'true' : 'unknown';
    // IAM-G-R1: collect every fresh positive and negative claim about the default version of this
    // incarnation first, then reconcile; the outcome does not depend on the order of observations.
    const positive = new Map<string, Set<string>>();
    const negative = new Map<string, Set<string>>();
    const claim = (m: Map<string, Set<string>>, versionId: string, observationId: string): void => {
      m.set(versionId, (m.get(versionId) ?? new Set<string>()).add(observationId));
    };
    for (const o of fresh) {
      const v = o.v.content?.kind === 'managed-policy' ? o.v.content.value.defaultVersionId : 'unknown';
      if (v !== 'unknown') claim(positive, v, o.rec.observationId);
    }
    for (const v of versionsOf.get(policy.identity) ?? []) {
      if (!v.o.usable || v.o.v.content?.kind !== 'managed-policy-version') continue;
      const isDefault = v.o.v.content.value.isDefaultVersion;
      if (isDefault === true) claim(positive, v.versionId, v.o.rec.observationId);
      else if (isDefault === false) claim(negative, v.versionId, v.o.rec.observationId);
    }
    const evidence = uniqSorted([...positive.values(), ...negative.values()].flatMap((x) => [...x]));
    const denied = [...positive.keys()].filter((v) => negative.has(v));
    if (positive.size > 1 || denied.length > 0) {
      const values = [
        ...[...positive.entries()].map(([v, ev]) => ({ value: `default ${v}`, evidence: uniqSorted(ev) })),
        ...[...negative.entries()].filter(([v]) => positive.has(v)).map(([v, ev]) => ({ value: `${v} is not the default version`, evidence: uniqSorted(ev) })),
      ];
      addConflict(conflicts, 'default-version', policy.identity, values);
      const reasons = [positive.size > 1 ? `fresh evidence names different default versions (${uniqSorted(positive.keys()).join(', ')})` : null, denied.length > 0 ? `fresh evidence both asserts and denies ${uniqSorted(denied).join(', ')} as the default version` : null].filter((r): r is string => r !== null);
      return { dv: { state: 'conflicting', versionId: null, reason: reasons.join('; '), evidence }, awsManaged };
    }
    const only = [...positive.keys()][0];
    if (only !== undefined) return { dv: { state: 'known', versionId: only, reason: 'fresh evidence of the default version, not contradicted', evidence }, awsManaged };
    const allEvidence = uniqSorted([...meta.map((o) => o.rec.observationId), ...evidence]);
    return { dv: { state: 'unknown', versionId: null, reason: meta.length === 0 && negative.size === 0 ? 'no GetPolicy observation' : 'no fresh evidence names the default version', evidence: allEvidence }, awsManaged };
  };

  const versionDocuments = new Map<string, DocumentEvidence>();
  const versionDocument = (identity: string | null, policyArn: string, versionId: string): DocumentEvidence => {
    const subject = `${identity ?? policyArn}|${versionId}`;
    const known = versionDocuments.get(subject) ?? documentFromDispositions((versionsOf.get(identity) ?? []).filter((v) => v.versionId === versionId).map((v) => v.o), dispositionOf, conflicts, 'version-document', subject);
    versionDocuments.set(subject, known);
    return known;
  };
  const policyInventories: PolicyInventory[] = [];
  for (const d of [...policies.values()].sort((a, b) => compare(a.inventoryId, b.inventoryId))) {
    const policyClass = d.inventoryId.startsWith('policy:group-inline:') ? 'group-inline' : 'group-managed-attachment';
    const usable = d.parts.filter((p) => p.part.usable);
    const inline: InlinePolicyEntry[] = [];
    const managed: ManagedAttachmentEntry[] = [];
    if (policyClass === 'group-inline') {
      const names = new Map<string, { readonly listed: boolean; readonly evidence: string[] }>();
      for (const p of usable) {
        for (const { item } of p.items) {
          if (item.name === null) continue;
          const listed = names.get(item.name);
          if (listed === undefined) names.set(item.name, { listed: true, evidence: [p.obs.rec.observationId] });
          else listed.evidence.push(p.obs.rec.observationId);
        }
      }
      const own = inlineDirect.get(ownerKey(d.owner)) ?? new Map<string, Obs[]>();
      for (const [name, os] of own) {
        const okDirect = os.filter((o) => o.usable);
        if (okDirect.length > 0 && !names.has(name)) names.set(name, { listed: false, evidence: okDirect.map((o) => o.rec.observationId) });
      }
      for (const [name, e] of [...names.entries()].sort((a, b) => compare(a[0], b[0]))) {
        const direct = own.get(name) ?? [];
        const document = documentFromDispositions(direct, dispositionOf, conflicts, 'inline-document', `${d.inventoryId}|${name}`);
        if (document.state === 'conflicting') d.completeness = 'contradicted';
        // Pre-M4 R-2 (as M1 slot.presence): a current listing that names the policy and a fresh NoSuchEntity of
        // GetGroupPolicy for the same owner incarnation contradict each other; both observations are kept.
        if (e.listed && document.state === 'evidenced-absent') {
          addConflict(conflicts, 'policy-listing', d.inventoryId, [
            { value: `listing names inline policy ${name}`, evidence: uniqSorted(e.evidence) },
            { value: `inline policy ${name} not found`, evidence: document.evidence },
          ]);
          d.completeness = 'contradicted';
        }
        inline.push({ policyName: name, listed: e.listed, evidence: uniqSorted([...e.evidence, ...document.evidence]), document });
      }
    } else {
      const arns = new Map<string, { readonly evidence: string[]; readonly part: ListingPart<PolicyItem> }>();
      for (const p of usable) {
        for (const { item } of p.items) {
          if (item.policyArn === null) continue;
          const attached = arns.get(item.policyArn);
          if (attached === undefined) arns.set(item.policyArn, { evidence: [p.obs.rec.observationId], part: p });
          else attached.evidence.push(p.obs.rec.observationId);
        }
      }
      for (const [policyArn, e] of [...arns.entries()].sort((a, b) => compare(a[0], b[0]))) {
        const policy = resolve('managed-policy', policyArn, null, e.part.obs);
        const { dv, awsManaged } = defaultVersionOf(policy);
        let document: DocumentEvidence = { state: 'not-observed', canonical: null, canonicalEvidence: [], raw: [], observations: [], reason: `default version ${dv.state}`, evidence: [] };
        if (dv.state === 'known' && dv.versionId !== null) document = versionDocument(policy.identity, policyArn, dv.versionId);
        // Pre-M4 R-2: a current listing that attaches the policy and fresh evidence that it does not exist contradict
        // each other (a managed policy must be detached before it can be deleted); both observations are kept.
        const absent = managedAbsent.get(policyArn) ?? [];
        if ((policy.resolution === 'absent' || policy.existence === 'evidenced-absent') && absent.length > 0) {
          addConflict(conflicts, 'policy-listing', d.inventoryId, [
            { value: `listing attaches managed policy ${policyArn}`, evidence: uniqSorted(e.evidence) },
            { value: `managed policy ${policyArn} not found`, evidence: uniqSorted(absent.map((o) => o.rec.observationId)) },
          ]);
          d.completeness = 'contradicted';
        }
        managed.push({ policyArn, evidence: uniqSorted(e.evidence), policy, awsManaged, defaultVersion: dv, document });
      }
    }
    const prefixes = pathPrefixes.get(d.inventoryId) ?? [];
    const { state, reason } = stateOf(d, true);
    policyInventories.push({
      inventoryId: d.inventoryId,
      owner: d.owner,
      applicability: applicabilityOf(d.owner, usable.length > 0),
      parts: d.parts.map((p) => p.part).sort((a, b) => compare(a.observationId, b.observationId)),
      completeness: d.completeness,
      state,
      stateReason: reason,
      evidence: uniqSorted(d.parts.map((p) => p.obs.rec.observationId)),
      policyClass,
      pathPrefix: prefixes.length === 1 && policyClass === 'group-managed-attachment' ? (prefixes[0] ?? null) : null,
      inline,
      managed,
    });
  }

  const memberships_: MembershipInventory[] = [...memberships.values()]
    .sort((a, b) => compare(a.inventoryId, b.inventoryId))
    .map((d) => {
      const { state, reason } = stateOf(d, true);
      const members: MemberEntry[] = [...(memberCache.get(d.inventoryId) ?? new Map<string, Entry>()).values()]
        .map((e) => ({
          user: e.ref,
          listedUserId: e.listedId,
          attribution: e.outside ? ('outside-group-account' as const) : e.ref.identity === null ? ('unresolved' as const) : e.ref.existence === 'current' ? ('current' as const) : ('not-current' as const),
          evidence: uniqSorted(e.evidence),
        }))
        .sort((a, b) => compare(`${a.user.arn}#${a.listedUserId}`, `${b.user.arn}#${b.listedUserId}`));
      return {
        inventoryId: d.inventoryId,
        owner: d.owner,
        applicability: applicabilityOf(d.owner, d.parts.some((p) => p.part.usable)),
        parts: d.parts.map((p) => p.part).sort((a, b) => compare(a.observationId, b.observationId)),
        completeness: d.completeness,
        state,
        stateReason: reason,
        evidence: uniqSorted(d.parts.map((p) => p.obs.rec.observationId)),
        members,
      };
    });
  const userGroups_: UserGroupsInventory[] = [...userGroups.values()]
    .sort((a, b) => compare(a.inventoryId, b.inventoryId))
    .map((d) => {
      const { state, reason } = stateOf(d, true);
      return {
        inventoryId: d.inventoryId,
        owner: d.owner,
        applicability: applicabilityOf(d.owner, d.parts.some((p) => p.part.usable)),
        parts: d.parts.map((p) => p.part).sort((a, b) => compare(a.observationId, b.observationId)),
        completeness: d.completeness,
        state,
        stateReason: reason,
        evidence: uniqSorted(d.parts.map((p) => p.obs.rec.observationId)),
        groups: [...(groupCache.get(d.inventoryId) ?? new Map<string, Entry>()).values()]
          .map((e) => ({ group: e.ref, listedGroupId: e.listedId, evidence: uniqSorted(e.evidence) }))
          .sort((a, b) => compare(`${a.group.arn}#${a.listedGroupId}`, `${b.group.arn}#${b.listedGroupId}`)),
      };
    });

  const policyVersions: PolicyVersionRecord[] = versions
    .map((v) => ({
      policy: v.ref,
      versionId: v.versionId,
      isDefaultVersion: v.o.v.content?.kind === 'managed-policy-version' ? v.o.v.content.value.isDefaultVersion : ('unknown' as const),
      observationId: v.o.rec.observationId,
      freshness: v.o.rec.freshness,
      document: dispositionOf(v.o),
    }))
    .sort((a, b) => compare(`${a.policy.arn}|${a.versionId}|${a.observationId}`, `${b.policy.arn}|${b.versionId}|${b.observationId}`));

  const blockers = buildBlockers(obs, memberships_, policyInventories);
  const groupIdentities: GroupIdentity[] = identities.map((i) => ({ ...i, region: null, uniqueId: i.uniqueId }));
  return {
    schema: GROUP_EVIDENCE_SCHEMA,
    analysisAsOf: config.analysisAsOf,
    scope: config.scope,
    configDigest: groupConfigDigest(config),
    bundleRaw,
    component: GROUP_COMPONENT,
    observations: all.map((o) => o.rec),
    identities: groupIdentities,
    aliases: registry.resolutions(),
    memberships: memberships_,
    userGroups: userGroups_,
    policyInventories,
    policyVersions,
    conflicts: recordedConflicts(conflicts),
    blockers,
  };
}

const INVENTORY_BLOCKER: Partial<Record<InventoryState, { membership: GroupBlockerCode; policy: GroupBlockerCode }>> = {
  unknown: { membership: 'membership-unknown', policy: 'policy-inventory-unknown' },
  'acquisition-failed': { membership: 'membership-unknown', policy: 'policy-inventory-unknown' },
  'not-fresh': { membership: 'evidence-not-fresh', policy: 'evidence-not-fresh' },
  partial: { membership: 'membership-partial', policy: 'policy-inventory-partial' },
  conflicting: { membership: 'membership-conflict', policy: 'policy-inventory-conflict' },
};

function buildBlockers(obs: readonly Obs[], memberships: readonly MembershipInventory[], policies: readonly PolicyInventory[]): GroupBlocker[] {
  const out: GroupBlocker[] = [];
  const add = (code: GroupBlockerCode, subject: string, message: string, evidence: readonly string[]): void => {
    out.push({ code, subject, message, evidence: uniqSorted(evidence) });
  };
  for (const o of obs) {
    if (o.rec.status === 'access-denied') add('collection-access-denied', o.rec.subjectKey, o.rec.reason ?? 'access denied', [o.rec.observationId]);
    else if (o.rec.status === 'error') add(o.rec.reason?.startsWith('emulator-gap') === true ? 'emulator-gap' : 'collection-error', o.rec.subjectKey, o.rec.reason ?? 'error', [o.rec.observationId]);
  }
  const ownerBlockers = (inv: MembershipInventory | PolicyInventory, kind: 'membership' | 'policy'): boolean => {
    if (inv.owner.existence === 'superseded' || inv.owner.existence === 'evidenced-absent') return false;
    if (inv.owner.existence === 'unresolved') add('group-identity-unresolved', inv.inventoryId, inv.owner.reason, inv.evidence);
    else if (inv.owner.existence === 'unknown') add('group-existence-unknown', inv.inventoryId, 'the group existence at the analysis time is unknown', inv.evidence);
    const b = INVENTORY_BLOCKER[inv.state];
    if (b !== undefined) add(b[kind], inv.inventoryId, inv.stateReason, inv.evidence);
    return true;
  };
  for (const m of memberships) {
    if (!ownerBlockers(m, 'membership')) continue;
    for (const e of m.members) {
      const subject = `${m.inventoryId}|${e.user.arn}`;
      if (e.attribution === 'unresolved') add('member-identity-unresolved', subject, e.user.reason, e.evidence);
      else if (e.attribution === 'not-current') add('member-identity-not-current', subject, `the listed user incarnation is ${e.user.existence} at the analysis time`, e.evidence);
      else if (e.attribution === 'outside-group-account') add('member-outside-group-account', subject, e.user.reason, e.evidence);
    }
  }
  for (const p of policies) {
    if (!ownerBlockers(p, 'policy')) continue;
    if (p.parts.some((x) => x.usable && x.reasons.some((r) => r.startsWith('filtered by PathPrefix')))) add('policy-listing-filtered', p.inventoryId, 'a PathPrefix filter hides attachments outside the prefix', p.evidence);
    for (const i of p.inline) {
      const subject = `${p.inventoryId}|${i.policyName}`;
      if (i.document.state === 'rejected') add('rejected-document', subject, i.document.reason, i.document.evidence);
      else if (i.document.state === 'mixed') add('document-dispositions-mixed', subject, i.document.reason, i.document.evidence);
      else if (i.document.state !== 'accepted') add('inline-document-unavailable', subject, `inline policy document ${i.document.state}: ${i.document.reason}`, i.evidence);
    }
    for (const m of p.managed) {
      const subject = `${p.inventoryId}|${m.policyArn}`;
      if (m.policy.existence !== 'current') add('managed-policy-unresolved', subject, `managed policy ${m.policy.existence}: ${m.policy.reason}`, m.evidence);
      if (m.defaultVersion.state !== 'known') add('default-version-unknown', subject, m.defaultVersion.reason, [...m.evidence, ...m.defaultVersion.evidence]);
      else if (m.document.state === 'rejected') add('rejected-document', subject, m.document.reason, m.document.evidence);
      else if (m.document.state === 'mixed') add('document-dispositions-mixed', subject, m.document.reason, [...m.evidence, ...m.document.evidence]);
      else if (m.document.state !== 'accepted') add('policy-version-document-unavailable', subject, `default version document ${m.document.state}: ${m.document.reason}`, [...m.evidence, ...m.document.evidence]);
    }
  }
  return out.sort((a, b) => compare(`${a.code}|${a.subject}|${a.message}`, `${b.code}|${b.subject}|${b.message}`));
}
