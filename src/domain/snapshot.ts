// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Normalised snapshot artefacts (architecture 5.2; FR04–FR09; MC6).
 *
 * The snapshot keeps observation, assertion, identity, policy-slot, listing,
 * coverage and conflict records side by side. Each record carries evidence
 * references (observation ids) and every unknown carries a reason. Nothing in
 * this model expresses an authorisation decision.
 */
import { z } from 'zod';
import { SlotClass, SlotKey, SourceKind, TransportOutcome } from './fixture.js';
import {
  AccountId,
  JsonScalar,
  LocalId,
  NameValue,
  Partition,
  Region,
  Sha256Hex,
  TimeOrUnknown,
  Timestamp,
} from './primitives.js';
import { CanonicalRef, RawRef } from './refs.js';

export const SNAPSHOT_SCHEMA = 'stratovigil.snapshot/v0.3';
export const SNAPSHOT_MANIFEST_SCHEMA = 'stratovigil.snapshot-manifest/v0.2';

/** FR08 acquisition statuses. */
export const AcquisitionStatus = z.enum(['ok', 'access-denied', 'error', 'not-attempted', 'evidenced-absent']);

export const Quality = z.enum(['synthetic-api', 'emulated', 'handwritten']);

export const EvidenceClass = z.enum([
  'account',
  'organization',
  'organizational-unit',
  'account-membership',
  'principal',
  'managed-policy',
  'org-policy',
  'session',
  'resource',
  'identity-inline',
  'identity-managed-attachment',
  'permissions-boundary',
  'trust-policy',
  'resource-policy',
  'scp-attachment',
  'rcp-attachment',
  'slot-listing',
]);

export const Freshness = z.enum(['fresh', 'stale', 'time-unknown', 'after-analysis-time']);

/**
 * Declared analysis scope (M1-R3). `partition`, `accountIds` and `regions`
 * restrict which evidence is analysed; evidence outside them is retained with
 * `scope.state = "out-of-scope"` and influences nothing. `evidenceClasses`
 * lists the classes whose missing coverage is reported as a scope gap; it does
 * not filter evidence.
 */
export const AnalysisScope = z.strictObject({
  partition: Partition,
  accountIds: z.array(AccountId).min(1).max(1000),
  regions: z.array(Region).max(64),
  evidenceClasses: z.array(EvidenceClass).max(32),
});

/** Whether an identity is supported as existing at the analysis time (M1-R1). */
export const IdentityExistence = z.enum(['current', 'superseded', 'evidenced-absent', 'unknown']);

export const IdentityId = z.string().min(1).max(4096);

/** Disposition of a raw document file named by an observation. */
export const DocumentDisposition = z.discriminatedUnion('state', [
  /** Decoded, within bounds, canonicalised. Grammar is NOT validated (P5, M2b). */
  z.strictObject({
    state: z.literal('accepted'),
    file: z.string(),
    raw: RawRef,
    canonical: CanonicalRef,
    grammar: z.literal('not-validated'),
  }),
  /** Bytes retained, content rejected; never published as normalised data. */
  z.strictObject({
    state: z.literal('rejected'),
    file: z.string(),
    raw: RawRef,
    category: z.enum(['invalid', 'duplicate-key', 'unsupported', 'out-of-bound']),
    code: z.string(),
    message: z.string(),
    pointer: z.union([z.string(), z.null()]),
  }),
  /** Not retained: over the retention bound, unreadable or refused path. Bytes are NOT in the store. */
  z.strictObject({
    state: z.literal('not-retained'),
    file: z.string(),
    reason: z.enum(['over-retention-bound', 'path-refused', 'unreadable', 'missing-file']),
    observedSize: z.union([z.number().int().min(0), z.null()]),
    message: z.string(),
  }),
]);

/** SourceObservation (architecture 5.2). */
export const SourceObservation = z.strictObject({
  observationId: LocalId,
  sourceId: LocalId,
  sourceKind: SourceKind,
  sourceVersion: z.string(),
  quality: Quality,
  request: z.strictObject({
    service: z.string(),
    operation: z.string(),
    partition: Partition,
    accountId: z.union([AccountId, z.null()]),
    region: z.union([Region, z.null()]),
  }),
  evidenceClass: EvidenceClass,
  subjectKey: z.string(),
  transport: z.strictObject({ outcome: TransportOutcome, code: z.union([z.string(), z.null()]) }),
  status: AcquisitionStatus,
  reason: z.union([z.string(), z.null()]),
  observedAt: TimeOrUnknown,
  collectedAt: TimeOrUnknown,
  freshness: Freshness,
  origin: z.literal('synthetic'),
  /** Raw evidence: the bundle bytes and the JSON Pointer of this observation inside them. */
  bundleRaw: RawRef,
  rawPointer: z.string(),
  documents: z.array(DocumentDisposition),
  /** Out-of-scope evidence is retained but not analysed (M1-R3). */
  scope: z.strictObject({ state: z.enum(['in-scope', 'out-of-scope']), reasons: z.array(z.string()) }),
});

/** Value states kept distinct (FR09): never collapse unknown into absent or empty. */
export const AssertedValue = z.discriminatedUnion('state', [
  z.strictObject({ state: z.literal('present'), value: JsonScalar }),
  z.strictObject({ state: z.literal('present-unknown-value') }),
  z.strictObject({ state: z.literal('known-absent'), justification: z.string() }),
  z.strictObject({ state: z.literal('unknown-presence'), reason: z.string() }),
]);

/** EvidenceAssertion (architecture 5.2). */
export const EvidenceAssertion = z.strictObject({
  assertionId: z.string(),
  subject: IdentityId,
  predicate: z.string(),
  value: AssertedValue,
  origin: z.enum(['observed', 'derived']),
  derivation: z.strictObject({ rule: z.string(), version: z.string() }),
  evidence: z.array(LocalId).min(1),
  applicability: z.strictObject({ partition: Partition, accountId: z.union([AccountId, z.null()]), region: z.union([Region, z.null()]) }),
  observedAt: TimeOrUnknown,
  freshness: Freshness,
});

/** Effective value after freshness and conflict handling. */
export const EffectiveValue = z.strictObject({
  subject: IdentityId,
  predicate: z.string(),
  value: AssertedValue,
  basis: z.enum(['single', 'agreeing', 'precedence', 'conflict-unresolved', 'not-fresh']),
  assertions: z.array(z.string()).min(1),
});

export const EntityType = z.enum([
  'account',
  'organization',
  'org-root',
  'organizational-unit',
  'user',
  'role',
  'managed-policy',
  'org-policy',
  'session',
  'resource',
]);

/** Scoped identity (FR05). `uniqueId` is the IAM unique id when observed. */
export const ScopedIdentity = z.strictObject({
  identityId: IdentityId,
  provider: z.literal('aws'),
  partition: Partition,
  accountId: z.union([AccountId, z.null()]),
  region: z.union([Region, z.null()]),
  entityType: EntityType,
  nativeId: z.string(),
  arn: z.union([z.string(), z.null()]),
  uniqueId: z.union([z.string(), z.literal('unknown'), z.literal('not-applicable')]),
  lifecycle: z.enum(['observed', 'superseded-by-recreation', 'conflicting']),
  /**
   * Existence at the analysis time. Only fresh, in-time evidence makes an
   * identity `current`; stale, time-unknown and post-analysis evidence keeps
   * historical identification but never establishes current existence.
   */
  existence: IdentityExistence,
  existenceReason: z.string(),
  evidence: z.array(LocalId).min(1),
});

/** How a reference by ARN or native id resolves to identities. Never guessed. */
export const AliasResolution = z.strictObject({
  /** Scoped key `<partition>:<kind>:<native id or ARN>` (M1-R3). */
  alias: z.string(),
  /** Identification: which identity the alias denotes, historically. */
  resolution: z.enum(['resolved', 'ambiguous', 'conflict', 'recreated', 'absent']),
  identities: z.array(IdentityId),
  /** The identified (latest ordered) incarnation, whether or not it exists now. */
  identified: z.union([IdentityId, z.null()]),
  /** Existence at the analysis time of what the alias names. */
  existence: z.enum(['current', 'evidenced-absent', 'unknown']),
  /** `identified` only when `existence` is `current`; otherwise null. */
  current: z.union([IdentityId, z.null()]),
  evidence: z.array(LocalId),
  note: z.string(),
});

export const SlotDocument = z.discriminatedUnion('state', [
  z.strictObject({ state: z.literal('document'), document: DocumentDisposition }),
  z.strictObject({
    state: z.literal('attached-policy'),
    target: z.union([
      z.strictObject({ by: z.literal('policy-arn'), policyArn: z.string() }),
      z.strictObject({ by: z.literal('org-policy-id'), policyId: z.string() }),
    ]),
  }),
  z.strictObject({ state: z.literal('none'), reason: z.string() }),
]);

/**
 * Current applicability (M1-R1.1): whether an observed slot or listing state
 * applies to the analysis time. It is kept apart from the observed status,
 * which is never degraded. `current` only for a resolved owner whose
 * existence is `current` and fresh evidence; `historical` for a superseded or
 * evidenced-absent owner; `unknown` otherwise (owner unresolved or of unknown
 * existence, or evidence not fresh). Consumer contract: a slot status or a
 * listing completeness establishes current policy applicability or current
 * class completeness only when `applicability.state` is `current` (see
 * `currentSlotStatus` and `currentListingCompleteness` in the evidence
 * module). The schema rejects a `current` applicability that the owner and
 * freshness do not support.
 */
export const CurrentApplicability = z.strictObject({
  state: z.enum(['current', 'historical', 'unknown']),
  reason: z.union([z.string(), z.null()]),
});

type ApplicabilityFields = {
  readonly applicability: { readonly state: string };
  readonly ownerExistence: string;
  readonly freshness: string;
};

function checkApplicability(value: ApplicabilityFields, ctx: z.RefinementCtx): void {
  if (value.applicability.state === 'current' && (value.ownerExistence !== 'current' || value.freshness !== 'fresh')) {
    ctx.addIssue({ code: 'custom', message: 'current applicability requires a current owner and fresh evidence', path: ['applicability'] });
  }
  if (value.applicability.state === 'historical' && value.ownerExistence !== 'superseded' && value.ownerExistence !== 'evidenced-absent') {
    ctx.addIssue({ code: 'custom', message: 'historical applicability requires a superseded or evidenced-absent owner', path: ['applicability'] });
  }
}

/** PolicySlot (MC6). `status` is the observed state; `applicability` says whether it applies now. */
export const PolicySlot = z.strictObject({
  slotId: z.string(),
  owner: IdentityId,
  ownerResolution: z.enum(['resolved', 'unresolved']),
  ownerExistence: z.union([IdentityExistence, z.literal('unresolved')]),
  slotClass: SlotClass,
  slotKey: SlotKey,
  status: z.enum(['present', 'present-content-unknown', 'known-absent', 'unknown']),
  reason: z.union([z.string(), z.null()]),
  content: SlotDocument,
  absenceJustification: z.union([z.strictObject({ kind: z.enum(['not-found-response', 'complete-listing']), evidence: z.array(LocalId).min(1) }), z.null()]),
  observedAt: TimeOrUnknown,
  freshness: Freshness,
  applicability: CurrentApplicability,
  evidence: z.array(LocalId).min(1),
}).superRefine(checkApplicability);

/** Listing completeness for one owner and slot class (MC6). `completeness` is observed; `applicability` says whether it applies now. */
export const ListingCoverage = z.strictObject({
  listingId: z.string(),
  owner: IdentityId,
  ownerExistence: z.union([IdentityExistence, z.literal('unresolved')]),
  slotClass: SlotClass,
  status: AcquisitionStatus,
  completeness: z.enum(['complete', 'incomplete', 'unknown']),
  reasons: z.array(z.string()),
  pagination: z.union([z.strictObject({ pagesFetched: z.number().int(), truncated: z.union([z.boolean(), z.literal('unknown')]) }), z.null()]),
  filters: z.array(NameValue),
  partialResults: z.union([z.boolean(), z.literal('unknown'), z.null()]),
  /** Union of the items of every usable listing part; positive evidence is never dropped (M1-R2). */
  items: z.array(SlotKey),
  /** Every listing observation of this owner and class, with how it was used. */
  parts: z.array(
    z.strictObject({
      observationId: LocalId,
      usable: z.boolean(),
      completeness: z.enum(['complete', 'incomplete', 'unknown', 'not-usable']),
      reasons: z.array(z.string()),
      itemCount: z.number().int().min(0),
    }),
  ),
  freshness: Freshness,
  applicability: CurrentApplicability,
  evidence: z.array(LocalId).min(1),
}).superRefine(checkApplicability);

/** CoverageEntry (architecture 5.2): one evidence class in one scope cell. */
export const CoverageEntry = z.strictObject({
  evidenceClass: EvidenceClass,
  partition: Partition,
  accountId: z.union([AccountId, z.null()]),
  region: z.union([Region, z.null()]),
  selector: z.string(),
  status: AcquisitionStatus,
  reason: z.union([z.string(), z.null()]),
  completeness: z.enum(['complete', 'incomplete', 'unknown', 'not-applicable']),
  freshness: z.union([Freshness, z.literal('not-applicable')]),
  observedAt: TimeOrUnknown,
  evidence: z.array(LocalId),
});

export const Conflict = z.strictObject({
  subject: IdentityId,
  predicate: z.string(),
  material: z.literal(true),
  values: z.array(z.strictObject({ value: AssertedValue, assertions: z.array(z.string()).min(1), sources: z.array(LocalId).min(1) })).min(2),
  resolution: z.discriminatedUnion('state', [
    z.strictObject({ state: z.literal('unresolved'), reason: z.string() }),
    z.strictObject({ state: z.literal('precedence'), winningSource: LocalId }),
  ]),
});

export const Blocker = z.strictObject({ code: z.string(), message: z.string(), evidence: z.array(z.string()) });

export const Snapshot = z.strictObject({
  schema: z.literal(SNAPSHOT_SCHEMA),
  analysisAsOf: Timestamp,
  semanticConfigDigest: Sha256Hex,
  scope: AnalysisScope,
  bundleId: LocalId,
  bundleRaw: RawRef,
  normalizer: z.strictObject({ name: z.literal('stratovigil-normalizer'), version: z.string() }),
  observations: z.array(SourceObservation),
  identities: z.array(ScopedIdentity),
  aliases: z.array(AliasResolution),
  assertions: z.array(EvidenceAssertion),
  effective: z.array(EffectiveValue),
  policySlots: z.array(PolicySlot),
  listings: z.array(ListingCoverage),
  coverage: z.array(CoverageEntry),
  conflicts: z.array(Conflict),
  blockers: z.array(Blocker),
});

/** SnapshotManifest (architecture 5.2): binds the snapshot to its inputs and configuration. */
export const SnapshotManifest = z.strictObject({
  schema: z.literal(SNAPSHOT_MANIFEST_SCHEMA),
  protocol: z.strictObject({ name: z.literal('stratovigil-m1-ingest'), version: z.string() }),
  inputOrigin: z.literal('synthetic'),
  analysisAsOf: Timestamp,
  rawInputs: z.array(z.strictObject({ role: z.string(), file: z.string(), ref: RawRef })),
  snapshot: CanonicalRef,
  coverageSummary: z.strictObject({
    entries: z.number().int(),
    byStatus: z.array(z.strictObject({ status: AcquisitionStatus, count: z.number().int() })),
  }),
  versions: z.array(NameValue),
  assumptions: z.array(z.strictObject({ assumptionId: LocalId, statement: z.string(), scope: z.string() })),
  semanticConfigDigest: Sha256Hex,
});

export type AcquisitionStatus = z.infer<typeof AcquisitionStatus>;
export type Quality = z.infer<typeof Quality>;
export type EvidenceClass = z.infer<typeof EvidenceClass>;
export type Freshness = z.infer<typeof Freshness>;
export type DocumentDisposition = z.infer<typeof DocumentDisposition>;
export type SourceObservation = z.infer<typeof SourceObservation>;
export type AssertedValue = z.infer<typeof AssertedValue>;
export type EvidenceAssertion = z.infer<typeof EvidenceAssertion>;
export type EffectiveValue = z.infer<typeof EffectiveValue>;
export type EntityType = z.infer<typeof EntityType>;
export type ScopedIdentity = z.infer<typeof ScopedIdentity>;
export type AliasResolution = z.infer<typeof AliasResolution>;
export type SlotDocument = z.infer<typeof SlotDocument>;
export type CurrentApplicability = z.infer<typeof CurrentApplicability>;
export type PolicySlot = z.infer<typeof PolicySlot>;
export type ListingCoverage = z.infer<typeof ListingCoverage>;
export type CoverageEntry = z.infer<typeof CoverageEntry>;
export type Conflict = z.infer<typeof Conflict>;
export type Blocker = z.infer<typeof Blocker>;
export type Snapshot = z.infer<typeof Snapshot>;
export type SnapshotManifest = z.infer<typeof SnapshotManifest>;
