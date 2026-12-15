// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * IAM group evidence extension (offline, synthetic inputs only).
 *
 * A separate, versioned information model next to the M1 snapshot. The M1
 * fixture bundle, snapshot and their versions are unchanged; group evidence
 * has its own input bundle, configuration, normalised artefact and access
 * review summary, each with its own schema identifier.
 *
 * IAM user groups are modelled as membership and administrative entities, not
 * as authenticating principals: a group cannot be named as a principal in a
 * policy, contains only users (no nesting), and carries identity-based
 * policies (inline and attached managed policies) that apply to its members.
 * Nothing in this model computes access, applies a policy or decides an
 * authorisation question.
 *
 * Three questions are kept apart:
 *  - which group, user or managed policy an ARN denotes (incarnations by IAM
 *    unique id, as in M1);
 *  - what the evidence documents about membership and policy attachment, and
 *    how completely (complete, partial, unknown, contradicted);
 *  - whether that documentation applies at the analysis time (current,
 *    historical, unknown).
 */
import { z } from 'zod';
import { FixtureFile, RequestIdentity, SourceDeclaration, SourceKind, TransportOutcome } from './fixture.js';
import { AccountId, Arn, IamUniqueId, LocalId, Partition, Region, Sha256Hex, TimeOrUnknown, Timestamp } from './primitives.js';
import { CanonicalRef, RawRef } from './refs.js';
import { AcquisitionStatus, AliasResolution, DocumentDisposition, Freshness, IdentityExistence, IdentityId, Quality } from './snapshot.js';

export const GROUP_EVIDENCE_BUNDLE_SCHEMA = 'stratovigil.group-evidence-bundle/v0.1';
export const GROUP_EVIDENCE_CONFIG_SCHEMA = 'stratovigil.group-evidence-config/v0.1';
export const GROUP_EVIDENCE_SCHEMA = 'stratovigil.group-evidence/v0.2';
export const ACCESS_REVIEW_SUMMARY_SCHEMA = 'stratovigil.access-review-summary/v0.2';

const Unknown = z.literal('unknown');

/** IAM path: begins and ends with `/`, printable ASCII (IAM identifiers reference). */
export const IamPath = z.string().max(512).regex(/^\/(?:[\x21-\x2e\x30-\x7e]+\/)*$/, 'invalid IAM path');
/** IAM user, group or policy name. */
export const IamName = z.string().regex(/^[\w+=,.@-]{1,128}$/, 'invalid IAM name');
export const PolicyVersionId = z.string().regex(/^v[1-9][0-9]{0,4}$/, 'invalid policy version id');

/** A reference to a group, optionally pinned to one incarnation by its unique id (AGPA...). */
export const GroupRef = z.strictObject({ arn: Arn, groupId: z.union([IamUniqueId, Unknown]) });
/** A reference to a user, optionally pinned to one incarnation by its unique id (AIDA...). */
export const UserRef = z.strictObject({ arn: Arn, userId: z.union([IamUniqueId, Unknown]) });

/** Policy inventory classes of a group: inline policies (by name) and attached managed policies (by ARN). */
export const GroupPolicyClass = z.enum(['group-inline', 'group-managed-attachment']);

export const GroupSubject = z.discriminatedUnion('kind', [
  /** GetGroup: the group itself (metadata part of the response). */
  z.strictObject({ kind: z.literal('group'), arn: Arn }),
  /** GetUser: a user that may be a member. */
  z.strictObject({ kind: z.literal('user'), arn: Arn }),
  /** GetGroup: the users of one group (listing part of the response). */
  z.strictObject({ kind: z.literal('group-members'), group: GroupRef }),
  /** ListGroupsForUser: the groups of one user. */
  z.strictObject({ kind: z.literal('user-groups'), user: UserRef }),
  /** ListGroupPolicies (inline) or ListAttachedGroupPolicies (managed). */
  z.strictObject({ kind: z.literal('group-policy-listing'), group: GroupRef, policyClass: GroupPolicyClass }),
  /** GetGroupPolicy: one inline policy document of a group. */
  z.strictObject({ kind: z.literal('group-inline-policy'), group: GroupRef, policyName: IamName }),
  /** GetPolicy: managed policy metadata, including the default version id. */
  z.strictObject({ kind: z.literal('managed-policy'), arn: Arn }),
  /** GetPolicyVersion: one version of a managed policy and its document. */
  z.strictObject({ kind: z.literal('managed-policy-version'), policyArn: Arn, versionId: PolicyVersionId }),
]);

export const GroupPagination = z.strictObject({
  pagesFetched: z.number().int().min(0).max(100_000),
  /** IsTruncated of the last fetched page; `unknown` when not recorded. */
  truncated: z.union([z.boolean(), Unknown]),
});

export const GroupPolicyItem = z.discriminatedUnion('by', [
  z.strictObject({ by: z.literal('name'), name: IamName }),
  z.strictObject({ by: z.literal('policy-arn'), policyArn: Arn }),
]);

export const GroupContentByKind = {
  group: z.strictObject({ groupId: z.union([IamUniqueId, Unknown]), name: IamName, path: IamPath }),
  user: z.strictObject({ userId: z.union([IamUniqueId, Unknown]), name: IamName, path: IamPath }),
  'group-members': z.strictObject({ pagination: GroupPagination, items: z.array(UserRef).max(10_000) }),
  'user-groups': z.strictObject({ pagination: GroupPagination, items: z.array(GroupRef).max(10_000) }),
  'group-policy-listing': z.strictObject({
    pagination: GroupPagination,
    /** PathPrefix filter of ListAttachedGroupPolicies; null for inline listings. Only `/` lists every attachment. */
    pathPrefix: z.union([IamPath, z.null()]),
    items: z.array(GroupPolicyItem).max(10_000),
  }),
  'group-inline-policy': z.strictObject({ documentFile: z.union([FixtureFile, z.null()]) }),
  'managed-policy': z.strictObject({
    policyId: z.union([IamUniqueId, Unknown]),
    awsManaged: z.union([z.boolean(), Unknown]),
    defaultVersionId: z.union([PolicyVersionId, Unknown]),
  }),
  'managed-policy-version': z.strictObject({
    isDefaultVersion: z.union([z.boolean(), Unknown]),
    documentFile: z.union([FixtureFile, z.null()]),
  }),
} as const;

export const GroupObservationInput = z.strictObject({
  observationId: LocalId,
  sourceId: LocalId,
  request: RequestIdentity,
  subject: GroupSubject,
  transport: z.strictObject({
    outcome: TransportOutcome,
    code: z.union([z.string().regex(/^[A-Za-z0-9.]{1,128}$/), z.null()]),
  }),
  observedAt: TimeOrUnknown,
  collectedAt: TimeOrUnknown,
  /** Kind-specific content exactly when the outcome is success, otherwise null (checked by the validator). */
  content: z.unknown(),
});

export const GroupEvidenceBundle = z.strictObject({
  schema: z.literal(GROUP_EVIDENCE_BUNDLE_SCHEMA),
  bundleId: LocalId,
  origin: z.literal('synthetic'),
  description: z.string().max(4096),
  sources: z.array(SourceDeclaration).min(1).max(64),
  observations: z.array(GroupObservationInput).max(100_000),
});

/** Evidence classes of the extension, for freshness policy and reporting. */
export const GroupEvidenceClass = z.enum([
  'group',
  'user',
  'group-members',
  'user-groups',
  'group-inline-listing',
  'group-managed-listing',
  'group-inline-policy',
  'managed-policy',
  'managed-policy-version',
]);

export const GroupEvidenceConfig = z.strictObject({
  schema: z.literal(GROUP_EVIDENCE_CONFIG_SCHEMA),
  /** The instant evidence is judged against; never the current time. */
  analysisAsOf: Timestamp,
  scope: z.strictObject({ partition: Partition, accountIds: z.array(AccountId).min(1).max(1000) }),
  freshness: z.strictObject({
    policyVersion: z.string().regex(/^[A-Za-z0-9._-]{1,64}$/),
    defaultMaxAgeSeconds: z.number().int().min(0).max(31_536_000),
    perClass: z.array(z.strictObject({ evidenceClass: GroupEvidenceClass, maxAgeSeconds: z.number().int().min(0).max(31_536_000) })).max(32),
  }),
  consistencyWindowSeconds: z.number().int().min(0).max(86_400),
  inputBoundsProfile: z.literal('m1-default'),
});

// ---------------------------------------------------------------------------
// Normalised artefact

export const GroupObservationRecord = z.strictObject({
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
  evidenceClass: GroupEvidenceClass,
  subjectKey: z.string(),
  transport: z.strictObject({ outcome: TransportOutcome, code: z.union([z.string(), z.null()]) }),
  status: AcquisitionStatus,
  reason: z.union([z.string(), z.null()]),
  observedAt: TimeOrUnknown,
  collectedAt: TimeOrUnknown,
  freshness: Freshness,
  origin: z.literal('synthetic'),
  bundleRaw: RawRef,
  rawPointer: z.string(),
  documents: z.array(DocumentDisposition),
  scope: z.strictObject({ state: z.enum(['in-scope', 'out-of-scope']), reasons: z.array(z.string()) }),
});

export const GroupEntityType = z.enum(['group', 'user', 'managed-policy']);

export const GroupIdentity = z.strictObject({
  identityId: IdentityId,
  provider: z.literal('aws'),
  partition: Partition,
  accountId: z.union([AccountId, z.null()]),
  region: z.null(),
  entityType: GroupEntityType,
  nativeId: z.string(),
  arn: z.union([z.string(), z.null()]),
  uniqueId: z.union([z.string(), z.literal('unknown')]),
  lifecycle: z.enum(['observed', 'superseded-by-recreation', 'conflicting']),
  existence: IdentityExistence,
  existenceReason: z.string(),
  evidence: z.array(LocalId).min(1),
});

/** How a reference made by an observation was attributed to an incarnation. */
export const ReferenceResolution = z.strictObject({
  alias: z.string(),
  arn: z.string(),
  pinnedUniqueId: z.union([z.string(), z.null()]),
  resolution: z.enum(['resolved', 'ambiguous', 'conflict', 'recreated', 'absent', 'unresolved', 'not-attributable']),
  identity: z.union([IdentityId, z.null()]),
  existence: z.union([IdentityExistence, z.literal('unresolved')]),
  reason: z.string(),
});

export const Applicability = z.strictObject({ state: z.enum(['current', 'historical', 'unknown']), reason: z.string() });

export const InventoryPart = z.strictObject({
  observationId: LocalId,
  usable: z.boolean(),
  completeness: z.enum(['complete', 'incomplete', 'unknown', 'not-usable']),
  reasons: z.array(z.string()),
  itemCount: z.number().int().min(0),
});

/**
 * State of an inventory (membership or policy attachment) at the analysis
 * time. `complete-empty` is documented absence of every item; `unknown`,
 * `not-fresh` and `acquisition-failed` say nothing about the items.
 */
export const InventoryState = z.enum([
  'complete-empty',
  'complete-non-empty',
  'partial',
  'unknown',
  'not-fresh',
  'acquisition-failed',
  'conflicting',
  'owner-absent',
  'historical',
]);

const InventoryCommon = {
  inventoryId: z.string(),
  owner: ReferenceResolution,
  applicability: Applicability,
  parts: z.array(InventoryPart),
  completeness: z.enum(['complete', 'incomplete', 'unknown', 'contradicted']),
  state: InventoryState,
  stateReason: z.string(),
  evidence: z.array(LocalId),
};

export const MemberEntry = z.strictObject({
  user: ReferenceResolution,
  listedUserId: z.union([z.string(), z.literal('unknown')]),
  attribution: z.enum(['current', 'not-current', 'unresolved', 'outside-group-account']),
  evidence: z.array(LocalId).min(1),
});

export const MembershipInventory = z.strictObject({ ...InventoryCommon, members: z.array(MemberEntry) });

export const UserGroupsInventory = z.strictObject({
  ...InventoryCommon,
  groups: z.array(z.strictObject({ group: ReferenceResolution, listedGroupId: z.union([z.string(), z.literal('unknown')]), evidence: z.array(LocalId).min(1) })),
});

/** One exact raw representation of a document and only the observations that carried those bytes (v0.2). */
export const DocumentRawVariant = z.strictObject({
  raw: RawRef,
  files: z.array(z.string()).min(1),
  evidence: z.array(LocalId).min(1),
});

/** One observation of a document with its own disposition, kept whether or not it is current (v0.2). */
export const DocumentObservation = z.strictObject({
  observationId: LocalId,
  status: AcquisitionStatus,
  freshness: Freshness,
  disposition: z.enum(['accepted', 'rejected', 'not-retained', 'no-document', 'not-found', 'not-obtained']),
  file: z.union([z.string(), z.null()]),
  raw: z.union([RawRef, z.null()]),
  canonical: z.union([CanonicalRef, z.null()]),
  detail: z.string(),
});

/**
 * Evidence about one document (v0.2). `canonical` and `canonicalEvidence`
 * say which observations support the canonical content; `raw` says which
 * observations carried which exact bytes. They are kept apart: equal
 * canonical content does not make different bytes the same raw document.
 * `accepted` needs every fresh, successful observation to be accepted with
 * one canonical content; differing dispositions are `mixed`.
 */
export const DocumentEvidence = z.strictObject({
  state: z.enum(['accepted', 'mixed', 'rejected', 'not-retained', 'not-observed', 'not-fresh', 'acquisition-failed', 'evidenced-absent', 'conflicting']),
  reason: z.string(),
  canonical: z.union([CanonicalRef, z.null()]),
  canonicalEvidence: z.array(LocalId),
  raw: z.array(DocumentRawVariant),
  observations: z.array(DocumentObservation),
  evidence: z.array(LocalId),
});

export const DefaultVersion = z.strictObject({
  state: z.enum(['known', 'unknown', 'conflicting']),
  versionId: z.union([PolicyVersionId, z.null()]),
  reason: z.string(),
  evidence: z.array(LocalId),
});

export const InlinePolicyEntry = z.strictObject({ policyName: IamName, listed: z.boolean(), evidence: z.array(LocalId).min(1), document: DocumentEvidence });

export const ManagedAttachmentEntry = z.strictObject({
  policyArn: z.string(),
  evidence: z.array(LocalId).min(1),
  policy: ReferenceResolution,
  awsManaged: z.union([z.boolean(), z.literal('unknown')]),
  defaultVersion: DefaultVersion,
  document: DocumentEvidence,
});

export const PolicyInventory = z.strictObject({
  ...InventoryCommon,
  policyClass: GroupPolicyClass,
  /** PathPrefix of the managed listing when exactly one part is usable; otherwise null. */
  pathPrefix: z.union([IamPath, z.null()]),
  inline: z.array(InlinePolicyEntry),
  managed: z.array(ManagedAttachmentEntry),
});

export const PolicyVersionRecord = z.strictObject({
  policy: ReferenceResolution,
  versionId: PolicyVersionId,
  isDefaultVersion: z.union([z.boolean(), z.literal('unknown')]),
  observationId: LocalId,
  freshness: Freshness,
  document: z.union([DocumentDisposition, z.null()]),
});

export const GroupConflict = z.strictObject({
  conflictId: z.string(),
  predicate: z.enum(['membership-listing', 'group-membership', 'policy-listing', 'inline-document', 'default-version', 'version-document']),
  subject: z.string(),
  values: z.array(z.strictObject({ value: z.string(), evidence: z.array(LocalId).min(1) })).min(2),
  resolution: z.literal('unresolved'),
});

export const GroupBlockerCode = z.enum([
  'collection-access-denied',
  'collection-error',
  'emulator-gap',
  'evidence-not-fresh',
  'group-identity-unresolved',
  'group-existence-unknown',
  'membership-unknown',
  'membership-partial',
  'membership-conflict',
  'member-identity-unresolved',
  'member-identity-not-current',
  'member-outside-group-account',
  'policy-inventory-unknown',
  'policy-inventory-partial',
  'policy-inventory-conflict',
  'policy-listing-filtered',
  'inline-document-unavailable',
  'managed-policy-unresolved',
  'default-version-unknown',
  'policy-version-document-unavailable',
  'rejected-document',
  'document-dispositions-mixed',
  'reference-unresolved',
]);

export const GroupBlocker = z.strictObject({
  code: GroupBlockerCode,
  subject: z.string(),
  message: z.string(),
  evidence: z.array(LocalId),
});

export const GroupEvidence = z.strictObject({
  schema: z.literal(GROUP_EVIDENCE_SCHEMA),
  analysisAsOf: Timestamp,
  scope: GroupEvidenceConfig.shape.scope,
  /** RFC 8785 SHA-256 of the configuration object together with the component version. */
  configDigest: Sha256Hex,
  bundleRaw: RawRef,
  component: z.strictObject({ name: z.literal('stratovigil-group-evidence'), version: z.string() }),
  observations: z.array(GroupObservationRecord),
  identities: z.array(GroupIdentity),
  aliases: z.array(AliasResolution),
  memberships: z.array(MembershipInventory),
  userGroups: z.array(UserGroupsInventory),
  policyInventories: z.array(PolicyInventory),
  policyVersions: z.array(PolicyVersionRecord),
  conflicts: z.array(GroupConflict),
  blockers: z.array(GroupBlocker),
});

// ---------------------------------------------------------------------------
// Access review summary (read-only projection of one GroupEvidence artefact)

const StateCounts = z.array(z.strictObject({ state: z.string(), count: z.number().int().min(0) }));

export const GroupReview = z.strictObject({
  group: z.string(),
  arn: z.union([z.string(), z.null()]),
  groupId: z.string(),
  existence: z.union([IdentityExistence, z.literal('unresolved')]),
  membership: z.strictObject({
    state: InventoryState,
    reason: z.string(),
    members: z.array(z.strictObject({ arn: z.string(), userId: z.string(), attribution: MemberEntry.shape.attribution })),
    evidenceComplete: z.boolean(),
  }),
  policies: z.strictObject({
    inline: z.strictObject({
      state: InventoryState,
      reason: z.string(),
      items: z.array(z.strictObject({ policyName: z.string(), document: DocumentEvidence.shape.state, canonical: z.union([Sha256Hex, z.null()]), raw: z.array(Sha256Hex) })),
    }),
    managed: z.strictObject({
      state: InventoryState,
      reason: z.string(),
      items: z.array(
        z.strictObject({
          policyArn: z.string(),
          policyId: z.string(),
          defaultVersionId: z.union([z.string(), z.null()]),
          document: DocumentEvidence.shape.state,
          canonical: z.union([Sha256Hex, z.null()]),
          raw: z.array(Sha256Hex),
        }),
      ),
    }),
    inventoryComplete: z.boolean(),
    documentsComplete: z.boolean(),
  }),
  blockers: z.array(z.strictObject({ code: GroupBlockerCode, message: z.string() })),
});

export const AccessReviewSummary = z.strictObject({
  schema: z.literal(ACCESS_REVIEW_SUMMARY_SCHEMA),
  analysisAsOf: Timestamp,
  scope: GroupEvidenceConfig.shape.scope,
  groupEvidence: CanonicalRef,
  component: GroupEvidence.shape.component,
  groups: z.array(GroupReview),
  /** Inventories whose group reference could not be attributed to one group incarnation. */
  unattributed: z.array(z.strictObject({ inventoryId: z.string(), arn: z.string(), reason: z.string() })),
  conflicts: z.number().int().min(0),
  /** Evidence coverage only: how much of the inventory is documented. */
  evidenceCoverage: z.strictObject({
    groupsObserved: z.number().int().min(0),
    groupsCurrent: z.number().int().min(0),
    membershipStates: StateCounts,
    inlineInventoryStates: StateCounts,
    managedInventoryStates: StateCounts,
    membershipEvidenceComplete: z.number().int().min(0),
    policyEvidenceComplete: z.number().int().min(0),
    reviewEvidenceComplete: z.number().int().min(0),
    outOfScopeObservations: z.number().int().min(0),
  }),
  /** Authorisation decision coverage is a different measure and is not assessed here. */
  decisionCoverage: z.strictObject({ status: z.literal('not-assessed'), reason: z.string() }),
  limitations: z.array(z.string()),
});

export type GroupRef = z.infer<typeof GroupRef>;
export type UserRef = z.infer<typeof UserRef>;
export type GroupSubject = z.infer<typeof GroupSubject>;
export type GroupPolicyClass = z.infer<typeof GroupPolicyClass>;
export type GroupObservationInput = z.infer<typeof GroupObservationInput>;
export type GroupEvidenceBundle = z.infer<typeof GroupEvidenceBundle>;
export type GroupEvidenceClass = z.infer<typeof GroupEvidenceClass>;
export type GroupEvidenceConfig = z.infer<typeof GroupEvidenceConfig>;
export type GroupObservationRecord = z.infer<typeof GroupObservationRecord>;
export type GroupIdentity = z.infer<typeof GroupIdentity>;
export type GroupEntityType = z.infer<typeof GroupEntityType>;
export type ReferenceResolution = z.infer<typeof ReferenceResolution>;
export type Applicability = z.infer<typeof Applicability>;
export type InventoryPart = z.infer<typeof InventoryPart>;
export type InventoryState = z.infer<typeof InventoryState>;
export type MemberEntry = z.infer<typeof MemberEntry>;
export type MembershipInventory = z.infer<typeof MembershipInventory>;
export type UserGroupsInventory = z.infer<typeof UserGroupsInventory>;
export type DocumentEvidence = z.infer<typeof DocumentEvidence>;
export type DocumentObservation = z.infer<typeof DocumentObservation>;
export type DocumentRawVariant = z.infer<typeof DocumentRawVariant>;
export type DefaultVersion = z.infer<typeof DefaultVersion>;
export type InlinePolicyEntry = z.infer<typeof InlinePolicyEntry>;
export type ManagedAttachmentEntry = z.infer<typeof ManagedAttachmentEntry>;
export type PolicyInventory = z.infer<typeof PolicyInventory>;
export type PolicyVersionRecord = z.infer<typeof PolicyVersionRecord>;
export type GroupConflict = z.infer<typeof GroupConflict>;
export type GroupBlocker = z.infer<typeof GroupBlocker>;
export type GroupBlockerCode = z.infer<typeof GroupBlockerCode>;
export type GroupEvidence = z.infer<typeof GroupEvidence>;
export type GroupReview = z.infer<typeof GroupReview>;
export type AccessReviewSummary = z.infer<typeof AccessReviewSummary>;
export type GroupContentOf<K extends keyof typeof GroupContentByKind> = z.infer<(typeof GroupContentByKind)[K]>;
