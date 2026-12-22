// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Exposure of a checked transition history (M4a).
 *
 * The engine records its conclusion about a supplied history; the
 * independent verifier reconstructs it. A history is exposed as `modelled`
 * only when the record says `consistent` and the verification is VERIFIED.
 * Every other combination is `not-established`, with both statuses: a
 * verification that fails or cannot be completed never improves what is
 * exposed, and a `modelled` history remains hypothetical (no step is stated
 * to be authorized, possible or executed). Pure. See
 * docs/phase-08/m4a/HISTORY_VERIFICATION_MODEL.md.
 */
import type { TransitionHistoryRecord } from '../domain/index.js';
import { recordTransitionHistory, type OperationContext } from '../validation/index.js';
import { verifyTransitionHistoryRecord, type HistoryVerification } from '../verification/index.js';

export interface VerifiedHistory {
  readonly exposed: 'modelled' | 'not-established';
  readonly record: TransitionHistoryRecord;
  readonly verification: HistoryVerification;
}

/** What may be exposed from a record and its verification. */
export function exposeHistory(record: TransitionHistoryRecord, verification: HistoryVerification): 'modelled' | 'not-established' {
  return record.conclusion.outcome === 'consistent' && verification.status === 'VERIFIED' ? 'modelled' : 'not-established';
}

/** Records a supplied history with the engine, verifies the record independently and states what may be exposed. */
export function assessVerifiedHistory(history: unknown, context: OperationContext): VerifiedHistory {
  const record = recordTransitionHistory(history, context);
  const verification = verifyTransitionHistoryRecord({ record, history, context });
  return Object.freeze({ exposed: exposeHistory(record, verification), record, verification });
}
