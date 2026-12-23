// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Classification of a stored supplied history (M4c): nothing is classified
 * without a verification record that holds now, and nothing is exposed
 * beyond what the verifier rebuilt. What the positions of a history give is
 * tested with the verifier; here it is the way from the store. Synthetic.
 */
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedHistory } from '../../src/application/history-classification.js';
import { exposeHistoryClassification, type ExposeHistoryResult, type ExposedHistoryClassification, type SuppliedHistoryRequests } from '../../src/application/history-exposure.js';
import { REQUEST_SPEC_SCHEMA, type RequestSpec } from '../../src/domain/index.js';
import { A1 } from '../evidence/helpers.js';
import { BOB, M1_EVIDENCE, TWIN } from '../validation/operation-world.js';
import { LONG_TERM, S1, assumeStep, historyDoc, straight } from '../validation/history-world.js';
import { withStore } from './ancestry-world.js';
import { BUILD, PROFILE, storeHistory, storedHistoryWorld, type StoredHistory, type StoredHistoryWorld } from './stored-history-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 180_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-history-'));
let evaluator: WorkerEvaluator;
let w: StoredHistoryWorld;
let plain: StoredHistory;
let violated: StoredHistory;

const stored = (history: Record<string, unknown>, profile = PROFILE): Promise<StoredHistory> => storeHistory(w, history, profile);

beforeAll(async () => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
  w = await storedHistoryWorld(scratch);
  plain = await stored(straight());
  violated = await stored(historyDoc([assumeStep('s1', LONG_TERM(BOB), { sourceIdentity: 'alice' }), assumeStep('s2', S1, { target: TWIN, sourceIdentity: 'carol' })]));
});
afterAll(async () => {
  await evaluator.dispose();
  rmSync(scratch, { recursive: true, force: true });
});

const SPEC: RequestSpec = {
  schema: REQUEST_SPEC_SCHEMA,
  requestId: 'req-s1',
  principalArn: `arn:aws:iam::${A1}:user/bob`,
  action: 'sts:AssumeRole',
  resourceArn: `arn:aws:iam::${A1}:role/app`,
  resourceAccountId: A1,
  sessionPolicy: { state: 'unknown' },
  network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' },
  declaredContext: [],
};
type Over = Partial<Omit<SuppliedHistoryRequests, 'store'>>;
const input = (store: SuppliedHistoryRequests['store'], h: StoredHistory, over: Over): SuppliedHistoryRequests => ({ store, ...h, profile: PROFILE, build: BUILD, snapshot: M1_EVIDENCE.snapshot, requests: [{ stepId: 's1', spec: SPEC, domains: [] }], documents: [], evaluator, ...over });
const run = (h: StoredHistory, over: Over = {}): Promise<ExposeHistoryResult> => withStore(w.ws, (store) => classifySuppliedHistory(input(store, h, over)));
const again = (claim: unknown, h: StoredHistory, over: Over = {}): Promise<ExposeHistoryResult> => withStore(w.ws, (store) => exposeHistoryClassification(claim, input(store, h, over)));
const got = (r: ExposeHistoryResult): ExposedHistoryClassification => {
  if (!r.ok) throw new Error(r.issues.join('; '));
  return r.value;
};
const issue = (r: ExposeHistoryResult): string => (r.ok ? 'ok' : (r.issues[0] ?? ''));

describe('the classification of a stored history', () => {
  it('is bound to the history and to its record, and keeps what is not discharged', async () => {
    const e = got(await run(plain));
    expect([e.classification.engineStatus, e.verification.verificationStatus, e.outcome, e.dependsOn]).toEqual(['unknown', 'VERIFIED', 'UNKNOWN', null]);
    expect(e.classification.binding).toMatchObject({ suppliedHistory: plain.suppliedHistory, historyVerification: plain.verification, profileDigest: PROFILE.digest });
    expect(e.classification.positions.map((p) => [p.stepId, p.reasons[0]?.code ?? null])).toEqual([['s1', null], ['o1', 'no-request'], ['o2', 'no-request'], ['o3', 'no-request']]);
    expect(e.undischarged).toEqual(expect.arrayContaining(['authorization', 'call-succeeds', 'visibility']));
    expect([e.classification.authorization, e.verification.authorization]).toEqual(['not-established', 'not-established']);
    expect(got(await again(e.classification, plain))).toEqual(e);
  });

  it('a violated constraint is REJECTED from the verified record', async () => {
    const e = got(await run(violated, { requests: [] }));
    expect([e.classification.engineStatus, e.classification.decidedBy, e.outcome, e.undischarged]).toEqual(['constraint-violated', 's2', 'REJECTED', []]);
  });

  it('a claim under another history is exposed as FAILED and UNKNOWN', async () => {
    const e = got(await run(violated, { requests: [] }));
    const other = got(await again(e.classification, plain, { requests: [] }));
    expect([other.classification.engineStatus, other.verification.verificationStatus, other.outcome]).toEqual(['constraint-violated', 'FAILED', 'UNKNOWN']);
  });
});

describe('nothing is classified without what it rests on', () => {
  it('a record of another history, build or profile, and a missing record', async () => {
    expect(issue(await run({ ...plain, verification: violated.verification }))).toContain('history: ');
    expect(issue(await run(plain, { build: { ...BUILD, distributionSha256: 'c'.repeat(64) } }))).toContain('history: ');
    expect(issue(await run(plain, { profile: { ...PROFILE, digest: 'c'.repeat(64) } }))).toContain('history: ');
    expect(issue(await run({ ...plain, verification: { ...plain.verification, sha256: 'c'.repeat(64) } }))).toContain('history: ');
    expect(issue(await again({}, { ...plain, verification: violated.verification }))).toContain('history: ');
  });

  it('a history stored for another profile than that of this build', async () => {
    const profile = { ...PROFILE, digest: 'c'.repeat(64) };
    expect(issue(await run(await stored(straight(), profile), { profile }))).toBe('profile: not the one of this build');
  });

  it('a malformed or another snapshot, a malformed claim, a request for no step', async () => {
    expect(issue(await run(plain, { snapshot: {} }))).toContain('snapshot: does not follow');
    expect(issue(await run(plain, { snapshot: { ...M1_EVIDENCE.snapshot, policySlots: [] } }))).toContain('snapshot: not the one');
    expect(issue(await again({ engineStatus: 'allowed-at-every-position' }, plain))).toContain('classification: malformed');
    expect(issue(await run(plain, { requests: [{ stepId: 'zz', spec: SPEC, domains: [] }] }))).toContain('no step zz');
  });
});
