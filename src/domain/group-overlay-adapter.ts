// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Versioned contract of the M1 + IAM group → overlay adapter, v0.2 (M4a).
 *
 * A separate contract next to `m1-overlay-adapter.ts` (v0.1), which does not
 * change. A v0.2 output holds:
 *
 * - the v0.1 output of the same M1 snapshot, unchanged and with its own
 *   digest, so the M1 policy-slot evidence keeps its v0.1 meaning;
 * - one evidence state and one seed overlay that hold the M1 records and
 *   bindings exactly as the v0.1 output has them, plus the informational
 *   group evidence of one normalized group-evidence artefact under a
 *   separate subject kind, so no group record can share a key with an M1
 *   record;
 * - correspondence tables for the group evidence;
 * - the exact, ordered document selection of both sources, inside the
 *   artefact digest.
 *
 * Group evidence is informational. Memberships are recorded as observed;
 * nothing derives an inherited, effective or authorization effect from them,
 * and group policy slots are not authorization inputs.
 *
 * Encodings (recomputed and checked on every read):
 *
 * - group subject: the v0.1 subject encoding of the complete identity id
 *   (entity type, partition, account, native id and incarnation) or of the
 *   `unresolved:` key of an owner the group evidence could not attribute,
 *   under the subject kind `m1-group-owner`;
 * - membership key: `m-` + SHA-256 over `{ d: "stratovigil.group-adapter.membership-key/v1", member }`;
 * - user-group key: `g-` + SHA-256 over `{ d: "stratovigil.group-adapter.user-group-key/v1", group }`;
 * - group policy slot key: `n-`/`p-` (inline name, managed policy ARN) + SHA-256 over
 *   `{ d: "stratovigil.group-adapter.slot-key/v1", slotKey }`;
 * - attributes: `e:<class>:<slot>`, `c:<class>:<slot>` and `l:<class>:<digest of the observation id>`;
 * - record id: `r-` + SHA-256 over `{ d: "stratovigil.group-adapter.record/v1", observationId, role, key }`.
 *
 * SHA-256 is deterministic and collision-resistant; it is not injective.
 * Every encoding is checked against its original value, and any collision
 * found within the accepted input is rejected.
 *
 * Recording the document selection binds the artefact to it and makes it
 * reproducible. It does not independently authenticate the historical
 * execution that produced it. A digest identifies content; it does not
 * authenticate a source.
 */
import { z } from 'zod';
import { EvidenceState, StateKey } from './evidence-state.js';
import { FixtureFile } from './fixture.js';
import { Applicability, InventoryState } from './group-evidence.js';
import { M1OverlayAdapterOutput } from './m1-overlay-adapter.js';
import { AccountId, Arn, LocalId, Partition, Sha256Hex, Timestamp } from './primitives.js';
import { CanonicalRef, RawRef } from './refs.js';
import { IdentityExistence } from './snapshot.js';
import { SlotViewAsOf } from './state-freshness.js';
import { SlotStatus, SlotView, StateOverlay } from './state-overlay.js';

/**
 * Version of the rules an output must satisfy, bound into every output. The
 * shape is that of the schema id. 0.3.0: the recorded completeness of a
 * membership inventory must follow from its own parts and from every pair
 * the two directions contradict. 0.4.0: a membership inventory is declared
 * complete only when every entry is attributed to an identity with a
 * recorded unique id. A reader accepts only this version.
 */
export const GROUP_OVERLAY_ADAPTER_CONTRACT_VERSION = '0.4.0';
export const GROUP_OVERLAY_ADAPTER_SCHEMA = 'stratovigil.m1-group-overlay-adapter/v0.2';
/** The subject kind of every group-evidence owner (groups and users); never the M1 subject kind. */
export const GROUP_SUBJECT_KIND = 'm1-group-owner';
/** Evidence-state scope id and overlay id of every combined state. */
export const GROUP_ADAPTER_SCOPE_ID = 'm1-group-adapter';
/** The declared overlay writer; it must not be a source of the base. */
export const GROUP_ADAPTER_WRITER = 'm1-group-adapter.modeller';

/**
 * Slot classes of the group evidence, all `multi` and owned by group-evidence subjects:
 * - `group-membership`: the users a group's membership listing (GetGroup) names, owned by the group;
 * - `user-group-membership`: the groups a user's group listing (ListGroupsForUser) names, owned by the user;
 * - `group-inline-policy`: inline policies of a group, by name;
 * - `group-managed-attachment`: managed policies attached to a group, by ARN.
 */
export const GroupSlotClass = z.enum(['group-inline-policy', 'group-managed-attachment', 'group-membership', 'user-group-membership']);

/** Bounds of the group part of a v0.2 output. The combined state and overlay keep their own bounds. */
export const GROUP_ADAPTER_LIMITS = Object.freeze({
  maxSubjects: 4096,
  maxSlots: 4096,
  maxListings: 1024,
  maxRecords: 4096,
  maxPartsPerListing: 64,
  maxRecordsPerSlot: 256,
  maxMembersPerListing: 4096,
  maxMembers: 16_384,
  /** Possible matches named by one membership view (their total is always given). */
  maxPossibleMatches: 64,
  /** Document files of one source in the recorded selection. */
  maxSelectedDocuments: 10_000,
  maxIssues: 64,
  maxTextLength: 1024,
  /** Canonical size of one serialized v0.2 output (it holds a v0.1 output). */
  maxSerializedBytes: 32 * 1024 * 1024,
  maxDepth: 24,
});

const L = GROUP_ADAPTER_LIMITS;
const Subject = StateKey.shape.subject;

/**
 * The document selection with which an output was produced: the number of
 * files named by the evidence, and the files whose bytes were checked against
 * their recorded disposition, sorted and unique. Their number is `verified`.
 */
export const DocumentSelection = z.strictObject({
  named: z.number().int().min(0),
  verified: z.number().int().min(0),
  files: z.array(FixtureFile).max(L.maxSelectedDocuments),
});

export const GroupAdapterInputSummary = z.strictObject({
  m1: z.strictObject({
    /** Digest of the embedded v0.1 output. */
    artifactDigest: Sha256Hex,
    documents: DocumentSelection,
  }),
  group: z.strictObject({
    /** RFC 8785 digest of the normalized group evidence the adapter verified and translated. */
    evidenceDigest: Sha256Hex,
    bundleRaw: RawRef,
    /** The configuration digest of the group evidence (configuration and component version). */
    configDigest: Sha256Hex,
    analysisAsOf: Timestamp,
    componentVersion: z.string().min(1).max(64),
    scope: z.strictObject({ partition: Partition, accountIds: z.array(AccountId).min(1).max(1000) }),
    documents: DocumentSelection,
  }),
});

export const GroupSubjectEntry = z.strictObject({
  subject: Subject,
  /** The complete identity id, or the `unresolved:` key of an owner the group evidence could not attribute. */
  owner: z.string().min(1).max(4096),
  entityType: z.enum(['group', 'user']),
  existence: z.union([IdentityExistence, z.literal('unresolved')]),
});

/** The original key of a group-evidence slot. */
export const GroupSlotKey = z.discriminatedUnion('by', [
  /** A member of a group: the complete identity id or `unresolved:` key of the user. */
  z.strictObject({ by: z.literal('member'), member: z.string().min(1).max(4096) }),
  /** A group of a user: the complete identity id or `unresolved:` key of the group. */
  z.strictObject({ by: z.literal('group'), group: z.string().min(1).max(4096) }),
  z.strictObject({ by: z.literal('name'), name: z.string().min(1).max(128) }),
  z.strictObject({ by: z.literal('policy-arn'), policyArn: Arn }),
]);

export const GroupRecordRole = z.enum(['listing-part', 'listing-existence', 'slot-existence', 'slot-content']);

export const GroupRecordEntry = z.strictObject({
  recordId: LocalId,
  observationId: LocalId,
  rawPointer: z.string().regex(/^\/observations\/(0|[1-9][0-9]{0,8})$/),
  role: GroupRecordRole,
});

export const GroupSlotEntry = z.strictObject({
  subject: Subject,
  slotClass: GroupSlotClass,
  slotKey: GroupSlotKey,
  slotName: LocalId,
  existenceAttribute: LocalId,
  /** The content key of a policy slot; null for a membership. */
  contentAttribute: z.union([LocalId, z.null()]),
  /** The group-evidence inventory the slot belongs to. */
  inventoryId: z.string().min(1).max(4200),
  applicability: Applicability,
  /** Records of the existence and content keys (sorted, unique). */
  records: z.array(LocalId).max(L.maxRecordsPerSlot),
});

export const GroupListingPart = z.strictObject({
  observationId: LocalId,
  recordId: LocalId,
  usable: z.boolean(),
  completeness: z.enum(['complete', 'incomplete', 'unknown', 'not-usable']),
});

export const GroupListingEntry = z.strictObject({
  subject: Subject,
  slotClass: GroupSlotClass,
  inventoryId: z.string().min(1).max(4200),
  /**
   * Observed completeness and state of the inventory, as the group evidence records them (never degraded). For a membership
   * inventory, `contradicted` when its own parts disagree or a pair contradicts it (see `groupMembershipContradictionsOf`);
   * checked against the tables.
   */
  observedCompleteness: z.enum(['complete', 'incomplete', 'unknown', 'contradicted']),
  state: InventoryState,
  applicability: Applicability,
  /**
   * `complete` exactly when the inventory state is complete (complete-empty or complete-non-empty), which requires it to be
   * current and not contradicted, and, for a membership inventory, every entry is attributed to an identity with a recorded unique id.
   */
  declared: z.enum(['complete', 'incomplete']),
  basis: z.array(LocalId).max(64),
  parts: z.array(GroupListingPart).max(L.maxPartsPerListing),
  /** The slots the inventory enumerates (original keys, sorted): the observed membership or attachment set. */
  members: z.array(GroupSlotKey).max(L.maxMembersPerListing),
});

export const GroupTables = z.strictObject({
  subjects: z.array(GroupSubjectEntry).max(L.maxSubjects),
  slots: z.array(GroupSlotEntry).max(L.maxSlots),
  listings: z.array(GroupListingEntry).max(L.maxListings),
  records: z.array(GroupRecordEntry).max(L.maxRecords),
});

export const GroupOverlayAdapterBody = z.strictObject({
  schema: z.literal(GROUP_OVERLAY_ADAPTER_SCHEMA),
  contractVersion: z.literal(GROUP_OVERLAY_ADAPTER_CONTRACT_VERSION),
  input: GroupAdapterInputSummary,
  /** The v0.1 output of the M1 snapshot, unchanged. */
  m1: M1OverlayAdapterOutput,
  /** The combined evidence state: the M1 records of `m1.state` and the group records. */
  state: EvidenceState,
  /** The combined seed overlay: the M1 bindings and declarations of `m1.overlay` and the group ones. */
  overlay: StateOverlay,
  group: GroupTables,
});

export const GroupOverlayAdapterOutput = z.strictObject({
  ...GroupOverlayAdapterBody.shape,
  /** Derived: RFC 8785 digest of the body. */
  artifactDigest: Sha256Hex,
});

export const GROUP_ADAPTER_ISSUE_CODES = [
  'decode',
  'malformed',
  'bounds',
  'unsupported',
  'evidence-mismatch',
  'scope-mismatch',
  'selection-invalid',
  'encoding-collision',
  'derivation-mismatch',
  'state-rejected',
  'overlay-rejected',
  'm1-rejected',
  'integrity-mismatch',
  'unvalidated-output',
] as const;

export const GroupAdapterIssue = z.strictObject({
  code: z.enum(GROUP_ADAPTER_ISSUE_CODES),
  pointer: z.string().max(512),
  message: z.string().max(L.maxTextLength),
});

// ---------------------------------------------------------------------------
// Membership query

const MembershipSide = z.enum(['group-membership', 'user-group-membership']);
/** The complete identity id, or the `unresolved:` key, of a group or a user. */
const MembershipParty = z.string().min(1).max(4096);

/** Whether the listing of one direction holds the membership of `user` in `group`. */
export const GroupMembershipQuery = z.strictObject({
  /** `group-membership`: the listing of the group; `user-group-membership`: the listing of the user. */
  observedBy: MembershipSide,
  group: MembershipParty,
  user: MembershipParty,
});

/** A current listing that names a membership which may be the asked one under other keys. */
export const PossibleMembership = z.strictObject({ observedBy: MembershipSide, group: MembershipParty, user: MembershipParty, inventoryId: z.string().min(1).max(4200) });

/**
 * Why a membership is not known although the slot of its exact key is read as
 * absent, or why the slot itself says nothing:
 *
 * - `slot-unknown`: no observation of the exact slot, and no complete listing;
 * - `party-not-identified`: the group or the user of the query has no recorded
 *   unique id, so the query names no particular incarnation;
 * - `possible-match`: a current listing names a membership that may be the
 *   asked one: the same unique id under another name, or the same name where
 *   a unique id is missing.
 */
export const MembershipUnknownReason = z.enum(['slot-unknown', 'party-not-identified', 'possible-match']);

const membershipViewShape = {
  query: GroupMembershipQuery,
  /**
   * What the observed evidence says of the membership of these two identities.
   * It differs from the exact slot only where the slot is absent because a
   * complete listing does not hold its key: that absence of a key is an absence
   * of the membership only when no reason above applies.
   */
  status: SlotStatus,
  unknownReason: z.union([MembershipUnknownReason, z.null()]),
  /** Possible matches, sorted, at most `maxPossibleMatches`; never merged into the asked membership. */
  possible: z.array(PossibleMembership).max(L.maxPossibleMatches),
  possibleTotal: z.number().int().min(0),
};

/** A membership as observed, next to the unchanged view of its exact slot. Informational: it gives no permission. */
export const GroupMembershipView = z.strictObject({ ...membershipViewShape, slot: SlotView });
/** The same at the analysis time of a freshness assessment. */
export const GroupMembershipViewAsOf = z.strictObject({ ...membershipViewShape, slot: SlotViewAsOf });

/**
 * Why an absence read from a complete listing does not reach the analysis
 * time, beyond the reasons of `MembershipUnknownReason`. A listing observed at
 * t says nothing of an incarnation created after t, so the absence holds only
 * for parties shown to exist when the listing was observed:
 *
 * - `party-not-observed`: the group evidence has no description (GetGroup,
 *   GetUser) of the party with its unique id;
 * - `party-not-current`: the party is not current at the analysis time;
 * - `observation-time-unknown`: the time of the listing, or of every
 *   description of the party that could precede it, is unknown;
 * - `observed-after-listing`: every description of the party is later than the
 *   first observation of the listing.
 */
export const MembershipTimingReason = z.enum(['party-not-observed', 'party-not-current', 'observation-time-unknown', 'observed-after-listing']);

/** How the group evidence places one party of the query in time. */
export const MembershipPartyTiming = z.strictObject({
  /** The existence of the party in the group evidence, or `not-observed`. */
  existence: z.union([IdentityExistence, z.literal('not-observed')]),
  /** Earliest known time of a description of the party; `unknown` when it has descriptions and none has a known time. */
  firstDescribedAt: z.union([Timestamp, z.literal('unknown'), z.null()]),
  /** Whether a description of known time is not later than the listing, or null when nothing was compared. */
  describedByListingTime: z.union([z.boolean(), z.null()]),
});

/**
 * A membership at the analysis time of an assessment, read with the times of
 * the group evidence. Its absence is the only one a consumer may take as an
 * absence of the membership of these two incarnations at the analysis time.
 */
export const GroupMembershipViewAt = z.strictObject({
  ...membershipViewShape,
  unknownReason: z.union([MembershipUnknownReason, MembershipTimingReason, z.null()]),
  /** The listing an absence was read from, with its first observation time; null when the absence does not come from a listing. */
  listing: z.union([z.strictObject({ inventoryId: z.string().min(1).max(4200), firstObservedAt: z.union([Timestamp, z.literal('unknown')]) }), z.null()]),
  /** Null unless a listing absence was compared with the times of the parties. */
  timing: z.union([z.strictObject({ group: MembershipPartyTiming, user: MembershipPartyTiming }), z.null()]),
  slot: SlotViewAsOf,
});

// ---------------------------------------------------------------------------
// Group-evidence manifest

export const GROUP_EVIDENCE_MANIFEST_SCHEMA = 'stratovigil.group-evidence-manifest/v0.1';

/** Bounds of a group-evidence manifest. */
export const GROUP_EVIDENCE_MANIFEST_LIMITS = Object.freeze({
  maxDocuments: 10_000,
  maxFileNameLength: 240,
});

/**
 * A group-evidence manifest: binds the normalized group evidence to the
 * original ingest run it is linked to and to every artefact needed to
 * reproduce it. Stored as a canonical object; its identity is the SHA-256 of
 * its RFC 8785 bytes, the trust anchor a verifier is given. The ingest run
 * manifest is not changed: it does not contain group evidence.
 */
export const GroupEvidenceManifest = z.strictObject({
  schema: z.literal(GROUP_EVIDENCE_MANIFEST_SCHEMA),
  /** The verified ingest run this group evidence is linked to. */
  ingestRun: z.strictObject({ runId: Sha256Hex, semanticDigest: Sha256Hex }),
  groupBundle: RawRef,
  configuration: z.strictObject({ raw: RawRef, semanticConfigDigest: Sha256Hex }),
  normalization: z.strictObject({ component: z.literal('stratovigil-group-evidence'), version: z.string().min(1).max(64) }),
  /** The retained document files (accepted or rejected bytes), sorted by file, unique. */
  documents: z.array(z.strictObject({ file: FixtureFile, ref: RawRef })).max(GROUP_EVIDENCE_MANIFEST_LIMITS.maxDocuments),
  groupEvidence: CanonicalRef,
});

export type GroupSlotClass = z.infer<typeof GroupSlotClass>;
export type DocumentSelection = z.infer<typeof DocumentSelection>;
export type GroupAdapterInputSummary = z.infer<typeof GroupAdapterInputSummary>;
export type GroupSubjectEntry = z.infer<typeof GroupSubjectEntry>;
export type GroupSlotKey = z.infer<typeof GroupSlotKey>;
export type GroupRecordRole = z.infer<typeof GroupRecordRole>;
export type GroupRecordEntry = z.infer<typeof GroupRecordEntry>;
export type GroupSlotEntry = z.infer<typeof GroupSlotEntry>;
export type GroupListingPart = z.infer<typeof GroupListingPart>;
export type GroupListingEntry = z.infer<typeof GroupListingEntry>;
export type GroupTables = z.infer<typeof GroupTables>;
export type GroupOverlayAdapterBody = z.infer<typeof GroupOverlayAdapterBody>;
export type GroupOverlayAdapterOutput = z.infer<typeof GroupOverlayAdapterOutput>;
export type GroupAdapterIssueCode = (typeof GROUP_ADAPTER_ISSUE_CODES)[number];
export type GroupAdapterIssue = z.infer<typeof GroupAdapterIssue>;
export type GroupMembershipQuery = z.infer<typeof GroupMembershipQuery>;
export type PossibleMembership = z.infer<typeof PossibleMembership>;
export type MembershipUnknownReason = z.infer<typeof MembershipUnknownReason>;
export type GroupMembershipView = z.infer<typeof GroupMembershipView>;
export type GroupMembershipViewAsOf = z.infer<typeof GroupMembershipViewAsOf>;
export type MembershipTimingReason = z.infer<typeof MembershipTimingReason>;
export type MembershipPartyTiming = z.infer<typeof MembershipPartyTiming>;
export type GroupMembershipViewAt = z.infer<typeof GroupMembershipViewAt>;
export type GroupEvidenceManifest = z.infer<typeof GroupEvidenceManifest>;
