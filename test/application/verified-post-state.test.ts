// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Conditions at the post-state of a verified history (M4b): only a consistent
 * record that the independent verifier confirms gives a result, and the
 * result is bound to that record. Synthetic histories only.
 */
import { describe, expect, it } from 'vitest';
import { partitionVerifiedPostState, type VerifiedPostState, type VerifiedPostStateInput, type VerifiedPostStateResult } from '../../src/application/verified-post-state.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { partitionEnvironment, recordTransitionHistory } from '../../src/validation/index.js';
import { HISTORY_VERIFIER_VERSION } from '../../src/verification/index.js';
import { req } from '../evidence/environment-world.js';
import { BOB, F, OLD, POLICY_ARN } from '../validation/operation-world.js';
import { CTX, HENV, HW, LONG_TERM, assumeStep, historyDoc, straight } from '../validation/history-world.js';

const record = recordTransitionHistory(straight(), CTX);
const input = (over: Partial<VerifiedPostStateInput> = {}, after: Partial<VerifiedPostStateInput['after']> = {}): VerifiedPostStateInput => ({
  context: CTX,
  request: req(HENV, 2),
  keys: [{ key: 'iam:PolicyARN', valued: 'single', subject: F.arn }],
  policies: [{ Statement: [{ Effect: 'Deny', Condition: { ArnEquals: { 'iam:PolicyARN': POLICY_ARN } } }] }],
  after: { history: straight(), stepId: 'o1', record, ...after },
  ...over,
});
const got = (r: VerifiedPostStateResult): VerifiedPostState => {
  if (!r.ok) throw new Error(JSON.stringify(r));
  return r.value;
};
const reason = (r: VerifiedPostStateResult): unknown => (r.ok ? 'ok' : r.reason === 'history-not-verified' ? [r.reason, r.status] : r.reason);

describe('the post-state of a verified history', () => {
  it('is read by the engine, and names the record and the verifier', () => {
    const v = got(partitionVerifiedPostState(input()));
    const engine = partitionEnvironment({ ...input(), after: { history: straight(), stepId: 'o1' } });
    expect(engine.ok && engine.value.bindingDigest).toBe(v.partition.bindingDigest);
    expect(v.verification).toEqual({ historyDigest: record.historyDigest, recordDigest: record.recordDigest, checkerVersion: '0.4.0', verifierVersion: HISTORY_VERIFIER_VERSION, status: 'VERIFIED' });
    const digest = canonicalDigest({ partition: v.partition.bindingDigest, verification: v.verification });
    expect(digest.ok && digest.value).toBe(v.digest);
    expect(v.partition.residuals[0]?.[0]?.applicability).toBe('applies');
    expect(Object.isFrozen(v) && Object.isFrozen(v.verification)).toBe(true);
  });

  it('is refused without a record, and with an altered one', () => {
    expect(reason(partitionVerifiedPostState(input({}, { record: null })))).toEqual(['history-not-verified', 'INCONCLUSIVE']);
    expect(reason(partitionVerifiedPostState(input({}, { record: { ...record, recordDigest: 'f'.repeat(64) } })))).toEqual(['history-not-verified', 'FAILED']);
    const altered = partitionVerifiedPostState(input({}, { record: { ...record, recordDigest: 'f'.repeat(64) } }));
    expect(!altered.ok && altered.reason === 'history-not-verified' && altered.failed).toEqual(['record:digest']);
  });

  it('is refused when record and history are not of one another', () => {
    const other = { ...straight(), historyId: 'h-2' };
    expect(reason(partitionVerifiedPostState(input({}, { history: other })))).toEqual(['history-not-verified', 'FAILED']);
    expect(reason(partitionVerifiedPostState(input({}, { record: recordTransitionHistory(other, CTX) })))).toEqual(['history-not-verified', 'FAILED']);
    const v = got(partitionVerifiedPostState(input({}, { history: other, record: recordTransitionHistory(other, CTX) })));
    expect(v.digest).not.toBe(got(partitionVerifiedPostState(input())).digest);
  });

  it('is refused when the evidence was not validated, also with no key to read', () => {
    for (const context of [{ ...CTX, m1: { ...CTX.m1 } }, { ...CTX, support: { ...HW.support, assessment: { ...HW.assessment } } }, { ...CTX, support: { ...HW.support, overlays: [] } }]) {
      expect(reason(partitionVerifiedPostState(input({ context, keys: [] })))).toEqual(['history-not-verified', 'INCONCLUSIVE']);
    }
  });

  it('is refused for a verified history that is not consistent, and for a step that is not an operation', () => {
    const unknown = historyDoc([assumeStep('s1', LONG_TERM(BOB), { target: OLD })]);
    expect(reason(partitionVerifiedPostState(input({}, { history: unknown, record: recordTransitionHistory(unknown, CTX), stepId: 's1' })))).toBe('history-not-consistent');
    expect(reason(partitionVerifiedPostState(input({}, { stepId: 's1' })))).toBe('partition-refused');
    expect(reason(partitionVerifiedPostState(input({}, { stepId: 'o2' })))).toBe('partition-refused');
  });
});
