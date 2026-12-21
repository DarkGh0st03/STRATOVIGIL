// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Versioned freshness contracts for evidence states (M4a).
 *
 * A freshness policy names an analysis time and the maximum age an
 * observation may have at that time. An assessment classifies every record
 * of one evidence state under one policy. Both are separate documents: the
 * evidence-state and overlay contracts, and their identities, are unchanged.
 *
 * Freshness is about time only. A stale record is not false, a fresh one is
 * not true, and an unavailable one holds no value however recent it is. The
 * analysis time is always given; nothing reads a clock.
 *
 * Time-aware views show, next to the untimed content, what is supported by
 * records that are fresh. They are read views: they are not stored, change
 * nothing and resolve no conflict of the evidence state.
 *
 * See docs/phase-08/m4a/STATE_FRESHNESS_MODEL.md.
 */
import { z } from 'zod';
import { IngestConfig } from './config.js';
import { EVIDENCE_STATE_LIMITS, ObservedRecord, Proposition, StateConflict, StateKey, StateView, type StateIssueCode } from './evidence-state.js';
import { LocalId, Sha256Hex, TimeOrUnknown, Timestamp } from './primitives.js';
import { Freshness } from './snapshot.js';
import { ClassKnowledge, ClassKnowledgeReason, ListingView, STATE_OVERLAY_LIMITS, SlotCardinality, SlotClassView, SlotRef, SlotStatus, SlotView, type OverlayIssueCode } from './state-overlay.js';

export const STATE_FRESHNESS_CONTRACT_VERSION = '0.1.0';
export const STATE_FRESHNESS_POLICY_SCHEMA = 'stratovigil.state-freshness-policy/v0.1';
export const STATE_FRESHNESS_ASSESSMENT_SCHEMA = 'stratovigil.state-freshness-assessment/v0.1';

/** Bounds of policies and assessments. Exceeding any of them is an explicit `bounds` issue. */
export const STATE_FRESHNESS_LIMITS = Object.freeze({
  /** Source overrides of one policy: no more than the sources of a state. */
  maxSourceOverrides: EVIDENCE_STATE_LIMITS.maxSources,
  /** Entries of one assessment: one for each record of the state. */
  maxRecords: EVIDENCE_STATE_LIMITS.maxRecords,
  maxPolicyBytes: 64 * 1024,
  /** Every assessment within the other bounds fits; the bound applies to the bytes that are read. */
  maxAssessmentBytes: 2 * 1024 * 1024,
  maxDepth: 8,
  maxIssues: 64,
});

const F = STATE_FRESHNESS_LIMITS;
const S = EVIDENCE_STATE_LIMITS;

const notNegativeZero = (n: number): boolean => !Object.is(n, -0);
const NEGATIVE_ZERO = 'negative zero is not accepted (the canonical form would change it to 0)';

/** Durations and the policy name are those of the ingest configuration, not copies of them. */
const MaxAgeSeconds = IngestConfig.shape.freshness.shape.defaultMaxAgeSeconds.refine(notNegativeZero, NEGATIVE_ZERO);
const ToleranceSeconds = IngestConfig.shape.consistencyWindowSeconds.refine(notNegativeZero, NEGATIVE_ZERO);
const PolicyVersion = IngestConfig.shape.freshness.shape.policyVersion;

/** The maximum age of one source; replaces the default for it, longer or shorter. */
export const SourceMaxAge = z.strictObject({ sourceId: LocalId, maxAgeSeconds: MaxAgeSeconds });

export const StateFreshnessPolicy = z.strictObject({
  schema: z.literal(STATE_FRESHNESS_POLICY_SCHEMA),
  contractVersion: z.literal(STATE_FRESHNESS_CONTRACT_VERSION),
  /** Name and version of the policy, chosen by its author. */
  policyVersion: PolicyVersion,
  /** The analysis time. Never defaulted. Its text is content: it is not normalized. */
  asOf: Timestamp,
  defaultMaxAgeSeconds: MaxAgeSeconds,
  /** At most one override for each source (canonical order: by source id). */
  perSource: z.array(SourceMaxAge).max(F.maxSourceOverrides),
  /** How much later than `asOf` an observation may be and still be current. */
  futureToleranceSeconds: ToleranceSeconds,
});

/** The freshness of one record, with the parameters that applied to it. */
export const RecordFreshness = z.strictObject({
  recordId: ObservedRecord.shape.recordId,
  sourceId: LocalId,
  observedAt: TimeOrUnknown,
  maxAgeSeconds: MaxAgeSeconds,
  maxAgeOrigin: z.enum(['default', 'source']),
  freshness: Freshness,
});

/** Content covered by the assessment digest. */
export const StateFreshnessAssessmentBody = z.strictObject({
  schema: z.literal(STATE_FRESHNESS_ASSESSMENT_SCHEMA),
  contractVersion: z.literal(STATE_FRESHNESS_CONTRACT_VERSION),
  /** The assessed evidence state. */
  state: z.strictObject({ stateDigest: Sha256Hex, observedDigest: Sha256Hex }),
  policy: StateFreshnessPolicy,
  /** Digest of the canonical policy: the identity of the policy. */
  policyDigest: Sha256Hex,
  /** One entry for each record of the state, unavailable ones included, sorted by record id. */
  records: z.array(RecordFreshness).max(F.maxRecords),
});

/**
 * The digest identifies the content. It does not show that the
 * classifications are right: a reader computes them again from the state and
 * the policy.
 */
export const StateFreshnessAssessment = z.strictObject({ ...StateFreshnessAssessmentBody.shape, assessmentDigest: Sha256Hex });

/** Issue codes of this contract; operations also report those of the evidence state and the overlay. */
export const STATE_FRESHNESS_ISSUE_CODES = [
  'decode',
  'malformed',
  'bounds',
  'unsupported-version',
  'duplicate-source',
  /** An override names a source the evidence state does not declare. */
  'unknown-source',
  /** An assessment that this module did not compute or check. */
  'unvalidated-assessment',
  /** An assessment of another evidence state. */
  'state-mismatch',
  /** An assessment under another policy. */
  'policy-mismatch',
  /** Entries or digest are not those computed from the state and the policy. */
  'integrity-mismatch',
  /** The adapter output is not valid under its own contract. */
  'adapter-rejected',
  /** The analysis time is not the one the adapter input was normalized for. */
  'analysis-time-mismatch',
] as const;

export type StateFreshnessIssueCode = (typeof STATE_FRESHNESS_ISSUE_CODES)[number] | StateIssueCode | OverlayIssueCode;

export interface StateFreshnessIssue {
  readonly code: StateFreshnessIssueCode;
  /** JSON Pointer of the offending value in the input document. */
  readonly pointer: string;
  readonly message: string;
}

// ---------------------------------------------------------------------------
// Time-aware views

/** What a time-aware view was computed from. */
export const FreshnessBinding = z.strictObject({ assessmentDigest: Sha256Hex, stateDigest: Sha256Hex, policyDigest: Sha256Hex, asOf: Timestamp });

/** A record that does not support a view, and its freshness. */
export const JudgedRecord = z.strictObject({ recordId: LocalId, freshness: Freshness });

/**
 * One key at the analysis time. `status` and `value` come from definite
 * (present or absent) records that are fresh, and from nothing else. Lists
 * are complete: every record of the key is in exactly one of `records`,
 * `excluded` and `unavailable`.
 */
export const KeyAsOf = z.strictObject({
  key: StateKey,
  status: StateView.shape.status,
  value: StateView.shape.value,
  /** Null unless unknown. `not-fresh`: definite records exist and none is fresh. */
  unknownReason: z.union([z.enum(['no-observation', 'unavailable', 'not-fresh']), z.null()]),
  /** Definite fresh records (sorted): the support of `status`. */
  records: z.array(LocalId).max(S.maxRecords),
  /** Definite records that are not fresh (sorted by id). */
  excluded: z.array(JudgedRecord).max(S.maxRecords),
  /** Unavailable records (sorted by id). They support nothing, fresh or not. */
  unavailable: z.array(JudgedRecord).max(S.maxRecords),
  /** The conflict among fresh records, or null. */
  conflict: z.union([StateConflict, z.null()]),
  /** The conflict the evidence state records for this key, whatever its age, or null. */
  originalConflict: z.union([StateConflict, z.null()]),
  /** The view without time, as `viewKey` gives it. */
  observed: StateView,
});

export const StateViewAsOf = z.strictObject({ assessment: FreshnessBinding, ...KeyAsOf.shape });

/** The completeness of one listing at the analysis time. */
export const ListingAsOf = z.strictObject({
  /** The declaration of the overlay, unchanged. */
  declared: z.strictObject({ completeness: ListingView.shape.completeness, origin: ListingView.shape.completenessOrigin, basis: ListingView.shape.basis }),
  /** Every basis record with its freshness, in the order of the declaration. */
  basis: z.array(JudgedRecord).max(STATE_OVERLAY_LIMITS.maxBasis),
  /**
   * `complete` only when declared complete and every basis record is fresh.
   * With origin `singleton` it is the number of positions (one) and says
   * nothing about the content.
   */
  completeness: ListingView.shape.completeness,
  /** The basis records that made a complete listing incomplete. */
  downgradedBy: z.array(JudgedRecord).max(STATE_OVERLAY_LIMITS.maxBasis),
});

/** One slot at the analysis time, with its four contents kept apart. */
export const SlotAsOf = z.strictObject({
  slot: SlotRef,
  cardinality: SlotCardinality,
  /** Observed content without time, as `viewSlot` gives it. */
  observed: SlotView.shape.observed,
  /** Observed content supported by fresh records. */
  current: z.strictObject({
    status: SlotStatus,
    /** `binding`: the bound key; `listing`: unbound slot of a listing that is complete now; `none`: unbound and unknown. */
    origin: SlotView.shape.observed.shape.origin,
    value: z.union([Proposition, z.null()]),
    /**
     * Null unless unknown. For an unbound slot: `unbound` (singleton class),
     * `listing-incomplete` (declared incomplete, or not declared) or
     * `listing-not-fresh` (declared complete, basis no longer fresh).
     */
    unknownReason: z.union([z.enum(['no-observation', 'unavailable', 'not-fresh', 'unbound', 'listing-incomplete', 'listing-not-fresh']), z.null()]),
    /** The view of the bound key, or null for an unbound slot. */
    key: z.union([KeyAsOf, z.null()]),
    /** The listing of an unbound slot of a multi class, or null. */
    listing: z.union([ListingAsOf, z.null()]),
  }),
  /** Last hypothetical write, as `viewSlot` gives it. It has no observation time and no freshness. */
  modelled: SlotView.shape.modelled,
  /** Content of the hypothetical state: the write if there is one, otherwise `current`. */
  resolved: SlotView.shape.resolved,
});

export const OverlayFreshnessBinding = z.strictObject({ ...FreshnessBinding.shape, overlayDigest: Sha256Hex });

export const SlotViewAsOf = z.strictObject({ assessment: OverlayFreshnessBinding, ...SlotAsOf.shape });

/** One page of the slots of an owner and class at the analysis time; order, cursor and total are those of `listSlots`. */
export const ListingViewAsOf = z.strictObject({
  assessment: OverlayFreshnessBinding,
  owner: ListingView.shape.owner,
  slotClass: ListingView.shape.slotClass,
  cardinality: ListingView.shape.cardinality,
  listing: ListingAsOf,
  total: ListingView.shape.total,
  entries: z.array(SlotAsOf).max(STATE_OVERLAY_LIMITS.maxPage),
  nextAfter: ListingView.shape.nextAfter,
});

/** Why a class is closed or open at the analysis time: as before time, or because the basis of its complete listing is no longer fresh. */
export const ClassKnowledgeReasonAsOf = z.enum([...ClassKnowledgeReason.options, 'listing-not-fresh']);

/** What is known of the slots of one owner and class at the analysis time. */
export const SlotClassViewAsOf = z.strictObject({
  assessment: OverlayFreshnessBinding,
  owner: SlotClassView.shape.owner,
  slotClass: SlotClassView.shape.slotClass,
  cardinality: SlotClassView.shape.cardinality,
  knowledge: ClassKnowledge,
  reason: ClassKnowledgeReasonAsOf,
  /** The declaration, the freshness of its basis and what reopened the class. */
  listing: ListingAsOf,
  /** The knowledge without time, as `viewSlotClass` gives it. */
  observed: z.strictObject({ knowledge: SlotClassView.shape.knowledge, reason: SlotClassView.shape.reason }),
});

export type SourceMaxAge = z.infer<typeof SourceMaxAge>;
export type StateFreshnessPolicy = z.infer<typeof StateFreshnessPolicy>;
export type RecordFreshness = z.infer<typeof RecordFreshness>;
export type StateFreshnessAssessmentBody = z.infer<typeof StateFreshnessAssessmentBody>;
export type StateFreshnessAssessment = z.infer<typeof StateFreshnessAssessment>;
export type FreshnessBinding = z.infer<typeof FreshnessBinding>;
export type OverlayFreshnessBinding = z.infer<typeof OverlayFreshnessBinding>;
export type JudgedRecord = z.infer<typeof JudgedRecord>;
export type KeyAsOf = z.infer<typeof KeyAsOf>;
export type StateViewAsOf = z.infer<typeof StateViewAsOf>;
export type ListingAsOf = z.infer<typeof ListingAsOf>;
export type SlotAsOf = z.infer<typeof SlotAsOf>;
export type SlotViewAsOf = z.infer<typeof SlotViewAsOf>;
export type ListingViewAsOf = z.infer<typeof ListingViewAsOf>;
export type ClassKnowledgeReasonAsOf = z.infer<typeof ClassKnowledgeReasonAsOf>;
export type SlotClassViewAsOf = z.infer<typeof SlotClassViewAsOf>;
