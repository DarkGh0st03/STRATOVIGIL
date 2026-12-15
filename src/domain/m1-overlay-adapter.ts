// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Versioned contract of the M1 → overlay adapter (M4a, R1).
 *
 * The adapter translates the M1 policy-slot and listing evidence of one
 * snapshot into a validated evidence state (`evidence-state.ts`) and a seed
 * overlay over it (`state-overlay.ts`), with bounded correspondence tables
 * that map every encoded subject, slot, listing and record back to the M1
 * evidence it was derived from. Neither the evidence-state nor the overlay
 * contract changes.
 *
 * Encodings (recomputed and checked on every read):
 *
 * - subject: `id-` + SHA-256 over the RFC 8785 form of
 *   `{ d: "stratovigil.m1-adapter.subject/v1", owner }`, where `owner` is the
 *   complete M1 identity id (partition, account, region, entity type, native
 *   id and incarnation) or an `unresolved:` alias. Always a digest, whatever
 *   the length, so distinct identities never share a subject through an ARN,
 *   a name or an alias;
 * - slot key: `{ by: "singleton" }` for a singleton class; otherwise
 *   `n-`/`p-`/`o-` (name, policy ARN, Organizations policy id) + SHA-256 over
 *   `{ d: "stratovigil.m1-adapter.slot-key/v1", slotKey }`;
 * - attributes: `e:<class>:<slot>` (existence), `c:<class>:<slot>` (content),
 *   `l:<class>:<digest of the observation id>` (one listing part);
 * - record id: `r-` + SHA-256 over the observation id, the role and the key.
 *
 * SHA-256 is deterministic and collision-resistant; it is not injective. The
 * adapter therefore checks every encoding against the original value it came
 * from and rejects any collision found within the accepted input.
 *
 * A digest identifies content; it does not authenticate a source.
 */
import { z } from 'zod';
import { EvidenceState, StateKey } from './evidence-state.js';
import { SlotClass, SlotKey } from './fixture.js';
import { LocalId, Sha256Hex, Timestamp } from './primitives.js';
import { RawRef } from './refs.js';
import { CurrentApplicability, IdentityExistence, IdentityId } from './snapshot.js';
import { StateOverlay } from './state-overlay.js';

export const M1_OVERLAY_ADAPTER_CONTRACT_VERSION = '0.1.0';
export const M1_OVERLAY_ADAPTER_SCHEMA = 'stratovigil.m1-overlay-adapter/v0.1';
/** The one subject kind of every adapted owner. */
export const M1_SUBJECT_KIND = 'm1-owner';
/** Evidence-state scope id and overlay id of every adapted state. */
export const M1_ADAPTER_SCOPE_ID = 'm1-adapter';
/** The declared overlay writer; it must not be a source of the base. */
export const M1_ADAPTER_WRITER = 'm1-adapter.modeller';

/** Slot classes with one slot position per owner (the M1 singleton key form). */
export const M1_SINGLETON_CLASSES: readonly SlotClass[] = Object.freeze(['permissions-boundary', 'resource-policy', 'trust-policy']);

/** Bounds of the adapter input and output. Exceeding any of them is an explicit `bounds` issue, never a truncated result. */
export const M1_ADAPTER_LIMITS = Object.freeze({
  maxSubjects: 4096,
  /** Bound slots (one overlay binding each). */
  maxSlots: 4096,
  maxListings: 1024,
  /** Evidence-state records over every role. */
  maxRecords: 4096,
  maxPartsPerListing: 64,
  maxRecordsPerSlot: 256,
  maxMembersPerListing: 4096,
  maxMembers: 16_384,
  maxIssues: 64,
  maxTextLength: 1024,
  /** Canonical size of one serialized adapter output and of one decoded input document. */
  maxSerializedBytes: 16 * 1024 * 1024,
  maxDepth: 16,
});

const L = M1_ADAPTER_LIMITS;
const Subject = StateKey.shape.subject;
const Text = z.string().max(L.maxTextLength);

export const M1SubjectEntry = z.strictObject({
  subject: Subject,
  /** The complete M1 identity id, or the `unresolved:` alias of an owner M1 could not resolve. */
  owner: IdentityId,
  /** Existence of the owner at the analysis time, as M1 recorded it. */
  existence: z.union([IdentityExistence, z.literal('unresolved')]),
});

export const M1RecordRole = z.enum(['slot-existence', 'slot-content', 'listing-existence', 'listing-part']);

export const M1RecordEntry = z.strictObject({
  recordId: LocalId,
  /** The M1 observation the record was read from, and its place in the bundle. */
  observationId: LocalId,
  rawPointer: z.string().regex(/^\/observations\/(0|[1-9][0-9]{0,8})$/),
  role: M1RecordRole,
});

export const M1SlotEntry = z.strictObject({
  subject: Subject,
  slotClass: SlotClass,
  /** The original M1 slot key. */
  slotKey: SlotKey,
  /** The encoded overlay slot name; null for the singleton position. */
  slotName: z.union([LocalId, z.null()]),
  existenceAttribute: LocalId,
  contentAttribute: LocalId,
  /** `m1-slot`: an M1 policy slot; `singleton-listing`: the empty singleton position of a complete, current listing. */
  origin: z.enum(['m1-slot', 'singleton-listing']),
  /** Observed M1 status (never degraded); null for a `singleton-listing` slot. */
  m1Status: z.union([z.enum(['present', 'present-content-unknown', 'known-absent', 'unknown']), z.null()]),
  applicability: CurrentApplicability,
  /** Whether an M1 listing of the owner and class enumerates the slot, and whether that listing applies now. */
  listed: z.enum(['current', 'not-current', 'no']),
  /** Records of the existence and content keys (sorted, unique). */
  records: z.array(LocalId).max(L.maxRecordsPerSlot),
});

export const M1ListingPart = z.strictObject({
  observationId: LocalId,
  recordId: LocalId,
  usable: z.boolean(),
  completeness: z.enum(['complete', 'incomplete', 'unknown', 'not-usable']),
});

export const M1ListingEntry = z.strictObject({
  subject: Subject,
  slotClass: SlotClass,
  cardinality: z.enum(['singleton', 'multi']),
  /** Observed M1 completeness (never degraded). */
  observedCompleteness: z.enum(['complete', 'incomplete', 'unknown']),
  applicability: CurrentApplicability,
  /** The overlay declaration: `complete` only when observed complete and current; singleton classes take none. */
  declared: z.enum(['complete', 'incomplete', 'not-declared']),
  basis: z.array(LocalId).max(64),
  parts: z.array(M1ListingPart).min(1).max(L.maxPartsPerListing),
  /** The slots the listing enumerates (union of its usable parts, as M1 computed it): the observed membership set. */
  members: z.array(SlotKey).max(L.maxMembersPerListing),
});

export const M1AdapterInputSummary = z.strictObject({
  /** RFC 8785 digest of the snapshot the adapter verified and translated. */
  snapshotDigest: Sha256Hex,
  bundleId: LocalId,
  bundleRaw: RawRef,
  semanticConfigDigest: Sha256Hex,
  analysisAsOf: Timestamp,
  normalizerVersion: z.string().min(1).max(64),
  /** Document files named by the snapshot, and those whose dispositions were checked against supplied bytes. */
  documents: z.strictObject({ named: z.number().int().min(0), verified: z.number().int().min(0) }),
});

export const M1OverlayAdapterBody = z.strictObject({
  schema: z.literal(M1_OVERLAY_ADAPTER_SCHEMA),
  contractVersion: z.literal(M1_OVERLAY_ADAPTER_CONTRACT_VERSION),
  input: M1AdapterInputSummary,
  state: EvidenceState,
  overlay: StateOverlay,
  subjects: z.array(M1SubjectEntry).max(L.maxSubjects),
  slots: z.array(M1SlotEntry).max(L.maxSlots),
  listings: z.array(M1ListingEntry).max(L.maxListings),
  records: z.array(M1RecordEntry).max(L.maxRecords),
});

export const M1OverlayAdapterOutput = z.strictObject({
  ...M1OverlayAdapterBody.shape,
  /** Derived: RFC 8785 digest of the body. */
  artifactDigest: Sha256Hex,
});

export const M1_ADAPTER_ISSUE_CODES = [
  'decode',
  'malformed',
  'bounds',
  'unsupported',
  'evidence-mismatch',
  'encoding-collision',
  'derivation-mismatch',
  'state-rejected',
  'overlay-rejected',
  'integrity-mismatch',
  'unvalidated-output',
] as const;

export const M1AdapterIssue = z.strictObject({
  code: z.enum(M1_ADAPTER_ISSUE_CODES),
  /** JSON Pointer of the offending value in the input. */
  pointer: z.string().max(512),
  message: Text,
});

export type M1SubjectEntry = z.infer<typeof M1SubjectEntry>;
export type M1RecordRole = z.infer<typeof M1RecordRole>;
export type M1RecordEntry = z.infer<typeof M1RecordEntry>;
export type M1SlotEntry = z.infer<typeof M1SlotEntry>;
export type M1ListingPart = z.infer<typeof M1ListingPart>;
export type M1ListingEntry = z.infer<typeof M1ListingEntry>;
export type M1AdapterInputSummary = z.infer<typeof M1AdapterInputSummary>;
export type M1OverlayAdapterBody = z.infer<typeof M1OverlayAdapterBody>;
export type M1OverlayAdapterOutput = z.infer<typeof M1OverlayAdapterOutput>;
export type M1AdapterIssueCode = (typeof M1_ADAPTER_ISSUE_CODES)[number];
export type M1AdapterIssue = z.infer<typeof M1AdapterIssue>;
