// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Conditions at the post-state of a supplied history that was independently
 * verified (M4b).
 *
 * `partitionEnvironment` checks a supplied history with the engine and says
 * so (`basis: structurally-checked`). This entry point takes the record of
 * the history as well, has the independent verifier reconstruct it from the
 * same history and evidence, and gives a result only when the record says
 * `consistent` and the verification is VERIFIED. The result names the record
 * and the verifier next to the partition, under one digest, so it cannot be
 * taken for a result over a history that was only checked.
 *
 * What was verified is the structure of the history. Nothing here says that a
 * step or a request is authorized. Pure.
 */
import { canonicalDigest } from '../foundation/index.js';
import { partitionEnvironment, type EnvironmentPartition, type EnvironmentPartitionInput, type OperationContext } from '../validation/index.js';
import { HISTORY_VERIFIER_VERSION, verifyTransitionHistoryRecord } from '../verification/index.js';
import { TransitionHistoryRecord, type HistoryVerificationStatus } from '../domain/index.js';

export interface VerifiedPostStateInput extends Omit<EnvironmentPartitionInput, 'context' | 'after'> {
  readonly context: OperationContext;
  readonly after: { readonly history: unknown; readonly stepId: string; readonly record: unknown };
}

export interface HistoryVerificationBinding {
  readonly historyDigest: string;
  readonly recordDigest: string;
  readonly checkerVersion: string;
  readonly verifierVersion: typeof HISTORY_VERIFIER_VERSION;
  readonly status: 'VERIFIED';
}

export interface VerifiedPostState {
  readonly partition: EnvironmentPartition;
  readonly verification: HistoryVerificationBinding;
  /** Digest of the binding of the partition and of the verification together. */
  readonly digest: string;
}

export type VerifiedPostStateResult =
  | { readonly ok: true; readonly value: VerifiedPostState }
  | { readonly ok: false; readonly reason: 'history-not-verified'; readonly status: HistoryVerificationStatus; readonly failed: readonly string[] }
  | { readonly ok: false; readonly reason: 'history-not-consistent'; readonly outcome: string }
  | { readonly ok: false; readonly reason: 'partition-refused'; readonly issues: readonly { readonly code: string; readonly detail: string }[] };

/** The partition and the residuals after an operation of a history whose record the independent verifier confirms. */
export function partitionVerifiedPostState(input: VerifiedPostStateInput): VerifiedPostStateResult {
  const { context, after } = input;
  const v = verifyTransitionHistoryRecord({ record: after.record, history: after.history, context });
  if (v.status !== 'VERIFIED') return { ok: false, reason: 'history-not-verified', status: v.status, failed: v.checks.filter((c) => c.status !== 'pass').map((c) => c.id) };
  const record = TransitionHistoryRecord.parse(after.record);
  if (record.conclusion.outcome !== 'consistent') return { ok: false, reason: 'history-not-consistent', outcome: record.conclusion.outcome };
  const p = partitionEnvironment({ ...input, after: { history: after.history, stepId: after.stepId } });
  if (!p.ok) return { ok: false, reason: 'partition-refused', issues: p.issues };
  const historyDigest = p.value.binding.history?.historyDigest;
  if (historyDigest === undefined || historyDigest !== record.historyDigest) throw new Error('verified post-state: the engine read another history');
  const verification: HistoryVerificationBinding = Object.freeze({ historyDigest, recordDigest: record.recordDigest, checkerVersion: record.versions.checker, verifierVersion: HISTORY_VERIFIER_VERSION, status: 'VERIFIED' });
  const digest = canonicalDigest({ partition: p.value.bindingDigest, verification });
  if (!digest.ok) throw new Error(`verified post-state: ${digest.error}`);
  return { ok: true, value: Object.freeze({ partition: p.value, verification, digest: digest.value }) };
}
