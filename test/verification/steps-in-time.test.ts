// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The requests of a history do not go back in time, and none says that its
 * credentials were delivered to an instance. The engine and the verifier are
 * asked alone. Synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import type { DeclaredKeyDomain, HistoryClassification, PositionRequest } from '../../src/domain/index.js';
import { classifyHistory, fragmentProfile, fragmentProfileDigest } from '../../src/validation/index.js';
import { verifyHistoryClassification } from '../../src/verification/index.js';
import { establishedCase, type HistoryInput } from './history-classification-world.js';
import { assumed, environment } from './request-world.js';

vi.setConfig({ testTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(() => evaluator.dispose());

const PROFILE_DIGEST = fragmentProfileDigest(fragmentProfile());
type Said = Readonly<Record<string, ReturnType<typeof assumed>[]>>;
type Domains = Readonly<Record<string, readonly DeclaredKeyDomain[]>>;
/** Three role assumptions in a row, with what their requests declare. */
function supplied(said: Said, domains: Domains = {}): HistoryInput {
  const input = establishedCase({ steps: 3, requests: Object.fromEntries(Object.entries(said).map(([id, declaredContext]) => [id, { declaredContext }])) }, evaluator);
  return { ...input, requests: (input.requests as PositionRequest[]).map((r) => ({ ...r, domains: [...(domains[r.stepId] ?? [])] })) };
}
async function classified(input: HistoryInput): Promise<HistoryClassification> {
  const r = await classifyHistory(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return r.value;
}
const verify = (claim: unknown, i: HistoryInput) =>
  verifyHistoryClassification({ ...i, classification: claim, profileDigest: PROFILE_DIGEST, read: async (ref) => {
    const r = await i.store.read(ref);
    return r.ok ? r.value : null;
  } });
const accepted = async (said: Said, domains?: Domains): Promise<void> => {
  const input = supplied(said, domains);
  const claim = await classified(input);
  expect([claim.positions.flatMap((p) => p.reasons.map((r) => r.source)), (await verify(claim, input)).outcome], JSON.stringify([said, domains])).toEqual([[], 'VALIDATED']);
};
/** The engine refuses the request of a step, and the verifier the claim of the same history without these declarations. */
const refused = async (said: Said, stepId: string, why: string, detail: string, domains?: Domains): Promise<void> => {
  const input = supplied(said, domains);
  const claim = await classified(input);
  const text = JSON.stringify([said, domains]);
  expect(claim.positions.flatMap((p) => p.reasons.map((r) => [p.stepId, r.code, r.source])), text).toEqual([[stepId, 'request-mismatch', why]]);
  expect((await verify(claim, input)).outcome, text).toBe('UNKNOWN');
  const plain = await classified(supplied({}));
  const f = await verify({ ...structuredClone(plain), binding: claim.binding }, input);
  expect([f.status, f.outcome, f.positions.find((p) => p.stepId === stepId)?.detail], text).toEqual(['FAILED', 'UNKNOWN', detail]);
};

const [DATE, EPOCH] = ['aws:CurrentTime', 'aws:EpochTime'];
const [first, second] = ['2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z'];
const seconds = (iso: string): string => String(Date.parse(iso) / 1000);
const DETAIL = 'the request cannot come after one of an earlier step';
const domain = (...values: string[]): DeclaredKeyDomain => ({ key: DATE, valued: 'single', values, absent: false, empty: false, assumptionId: 'one-of-these' });
/** A time that varies, with a value that somebody saw. */
const varying = (value: string): ReturnType<typeof assumed> => ({ ...assumed(DATE, value), justification: environment(DATE).justification });

describe('the requests of a history', () => {
  it('can be at one time, or each after the one before', async () => {
    await accepted({ s2: [assumed(DATE, first)], s3: [assumed(DATE, first)], s4: [assumed(DATE, second)] });
    await accepted({ s2: [assumed(EPOCH, seconds(first))], s4: [assumed(DATE, second)] });
    // What is no time, or varies, says nothing of when.
    await accepted({ s2: [assumed(DATE, 'later')], s3: [assumed(DATE, first)] });
    await accepted({ s2: [varying(second)], s3: [assumed(DATE, first)] });
  });

  it('do not go back in time, under either name of the key', async () => {
    await refused({ s2: [assumed(DATE, second)], s3: [assumed(DATE, first)] }, 's3', `${DATE} is before the time of an earlier request`, DETAIL);
    await refused({ s2: [assumed(DATE, second)], s4: [assumed(EPOCH, seconds(first))] }, 's4', `${EPOCH} is before the time of an earlier request`, DETAIL);
    await refused({ s2: [assumed(EPOCH, seconds(second))], s4: [assumed(DATE, first)] }, 's4', `${DATE} is before the time of an earlier request`, DETAIL);
  });

  it('do not go back by one value of a domain', async () => {
    await accepted({ s2: [assumed(DATE, first)] }, { s3: [domain(first, second)] });
    await refused({ s2: [assumed(DATE, second)] }, 's3', `${DATE} is before the time of an earlier request`, DETAIL, { s3: [domain(first, second)] });
    await refused({ s4: [assumed(DATE, first)] }, 's4', `${DATE} is before the time of an earlier request`, DETAIL, { s2: [domain(first, second)] });
  });

  it('do not say that the credentials of a role assumption were delivered to an instance', async () => {
    const key = 'ec2:RoleDelivery';
    await accepted({ s3: [assumed(key, null)] });
    await refused({ s3: [assumed(key, '2.0')] }, 's3', `${key.toLowerCase()} is declared, which the credentials of the history do not carry`, 'the request is not the act of the step');
  });
});
