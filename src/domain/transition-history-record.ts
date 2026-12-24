// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The record of a checked transition history (M4a; FR14, FR15, FR37).
 *
 * The engine writes what it concluded about one supplied history, bound to
 * the history, the environment and the evidence state it was checked
 * against; the independent verifier reconstructs the conclusion and compares
 * it field by field. A record never states that a step is authorized,
 * possible or executed. See docs/phase-08/m4a/HISTORY_VERIFICATION_MODEL.md.
 */
import { z } from 'zod';
import { LocalId, Sha256Hex } from './primitives.js';
import { IdentityId } from './snapshot.js';

export const TRANSITION_HISTORY_RECORD_SCHEMA = 'stratovigil.transition-history-record/v0.1';

/** Bounds of one record (the conclusion of at most one history of at most 64 steps). */
export const TRANSITION_HISTORY_RECORD_LIMITS = Object.freeze({ maxSteps: 64, maxCodes: 64, maxDetail: 16, maxTagKeys: 2_500, maxSerializedBytes: 4 * 1024 * 1024 });

const R = TRANSITION_HISTORY_RECORD_LIMITS;
const Text = z.string().min(0).max(4096);
const Precondition = z.enum(['authorization', 'call-succeeds', 'prior-state-undocumented', 'visibility']);

export const HistoryPrincipalRecord = z.strictObject({
  identityId: IdentityId,
  session: z.union([LocalId, z.null()]),
  sourceIdentity: z.union([Text, z.null()]),
  transitiveTagKeys: z.array(Text).max(R.maxTagKeys),
  sessionPolicy: z.boolean(),
});

export const HistoryStepRecord = z.discriminatedUnion('kind', [
  z.strictObject({ stepId: LocalId, kind: z.literal('operation'), operation: Text, request: LocalId, preOverlay: Sha256Hex, postOverlay: Sha256Hex, undischarged: z.array(Precondition).max(4) }),
  z.strictObject({ stepId: LocalId, kind: z.literal('assume-role'), principal: HistoryPrincipalRecord, chained: z.boolean() }),
  z.strictObject({ stepId: LocalId, kind: z.literal('launch-instance'), principal: HistoryPrincipalRecord }),
  z.strictObject({ stepId: LocalId, kind: z.literal('read-object') }),
]);

const Steps = z.array(HistoryStepRecord).max(R.maxSteps);
const Unchecked = z.array(LocalId).max(R.maxSteps);

export const HistoryConclusion = z.discriminatedUnion('outcome', [
  z.strictObject({ outcome: z.literal('refused'), codes: z.array(Text).min(1).max(R.maxCodes) }),
  z.strictObject({
    outcome: z.literal('consistent'),
    historyId: LocalId,
    steps: Steps,
    final: z.strictObject({ principal: HistoryPrincipalRecord, overlayDigest: Sha256Hex }),
    undischarged: z.array(Precondition).max(4),
    authority: z.literal('hypothetical'),
  }),
  z.strictObject({
    outcome: z.literal('constraint-violated'),
    historyId: LocalId,
    steps: Steps,
    violation: z.strictObject({ stepId: LocalId, constraint: z.enum(['source-identity', 'transitive-tag-key']), inherited: Text, requested: Text, sources: z.array(Text).max(8) }),
    unchecked: Unchecked,
  }),
  z.strictObject({
    outcome: z.literal('unknown'),
    historyId: LocalId,
    steps: Steps,
    reasons: z.array(z.strictObject({ stepId: z.union([LocalId, z.null()]), reason: Text, detail: z.array(Text).max(R.maxDetail) })).min(1).max(R.maxSteps + 1),
    unchecked: Unchecked,
  }),
]);

export const TransitionHistoryRecord = z.strictObject({
  schema: z.literal(TRANSITION_HISTORY_RECORD_SCHEMA),
  /** RFC 8785 digest of the history document; null when it was refused before it parsed. */
  historyDigest: z.union([Sha256Hex, z.null()]),
  environmentDigest: Sha256Hex,
  /** Digest of the evidence state of the M1 adapter output the history was checked against. */
  m1StateDigest: Sha256Hex,
  versions: z.strictObject({ catalog: Text, interpreter: Text, checker: Text }),
  conclusion: HistoryConclusion,
  /** RFC 8785 digest of the record without this field. */
  recordDigest: Sha256Hex,
});

export type HistoryPrincipalRecord = z.infer<typeof HistoryPrincipalRecord>;
export type HistoryStepRecord = z.infer<typeof HistoryStepRecord>;
export type HistoryConclusion = z.infer<typeof HistoryConclusion>;
export type TransitionHistoryRecord = z.infer<typeof TransitionHistoryRecord>;

/** Verification statuses of a record (MC4). */
export type HistoryVerificationStatus = 'VERIFIED' | 'FAILED' | 'INCONCLUSIVE';
