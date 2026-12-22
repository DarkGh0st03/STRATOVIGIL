// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Exposure of a checked transition history (M4a): `modelled` only for a
 * consistent record with a VERIFIED verification; a verifier failure or an
 * inconclusive verification never improves what is exposed.
 */
import { describe, expect, it } from 'vitest';
import { assessVerifiedHistory, exposeHistory } from '../../src/application/history-verification.js';
import type { HistoryVerificationStatus, TransitionHistoryRecord } from '../../src/domain/index.js';
import { recordTransitionHistory } from '../../src/validation/index.js';
import { HISTORY_VERIFIER_VERSION, type HistoryVerification } from '../../src/verification/index.js';
import { BOB, OLD } from '../validation/operation-world.js';
import { CTX, LONG_TERM, S1, assumeStep, historyDoc, straight } from '../validation/history-world.js';

const verification = (status: HistoryVerificationStatus): HistoryVerification => ({ status, verifierVersion: HISTORY_VERIFIER_VERSION, checks: [] });

describe('exposure', () => {
  const consistent = recordTransitionHistory(straight(), CTX);
  const unknown = recordTransitionHistory(historyDoc([assumeStep('s1', LONG_TERM(BOB), { target: OLD })]), CTX);
  const violated = recordTransitionHistory(historyDoc([assumeStep('s1', LONG_TERM(BOB), { sourceIdentity: 'alice' }), assumeStep('s2', S1, { sourceIdentity: 'carol' })]), CTX);
  const refused = recordTransitionHistory({ ...straight(), steps: [] }, CTX);

  it('is modelled only for a consistent record that is VERIFIED', () => {
    const table: [TransitionHistoryRecord, HistoryVerificationStatus, string][] = [];
    for (const r of [consistent, unknown, violated, refused]) for (const s of ['VERIFIED', 'FAILED', 'INCONCLUSIVE'] as const) table.push([r, s, exposeHistory(r, verification(s))]);
    expect(table.filter(([, , e]) => e === 'modelled').map(([r, s]) => [r.conclusion.outcome, s])).toEqual([['consistent', 'VERIFIED']]);
  });

  it('runs the engine and the verifier', () => {
    const v = assessVerifiedHistory(straight(), CTX);
    expect([v.exposed, v.record.conclusion.outcome, v.verification.status]).toEqual(['modelled', 'consistent', 'VERIFIED']);
    const u = assessVerifiedHistory(historyDoc([assumeStep('s1', LONG_TERM(BOB), { target: OLD })]), CTX);
    expect([u.exposed, u.record.conclusion.outcome, u.verification.status]).toEqual(['not-established', 'unknown', 'VERIFIED']);
  });

  it('exposes nothing when the evidence was not validated, and the engine refuses it too', () => {
    for (const h of [straight(), historyDoc([assumeStep('s1', LONG_TERM(BOB))])]) {
      const v = assessVerifiedHistory(h, { ...CTX, m1: { ...CTX.m1 } });
      expect(v.record.conclusion).toEqual({ outcome: 'refused', codes: ['unvalidated-support'] });
      expect([v.exposed, v.verification.status]).toEqual(['not-established', 'INCONCLUSIVE']);
    }
  });
});
