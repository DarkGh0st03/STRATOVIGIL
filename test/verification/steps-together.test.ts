// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What the requests of a history say together: a change names the policy of
 * its step, the credentials of one session were issued once, and time does
 * not go back. The engine and the verifier are asked alone. Synthetic
 * evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import type { DeclaredKeyDomain, HistoryClassification, InitialSession } from '../../src/domain/index.js';
import { classifyHistory, fragmentProfile, fragmentProfileDigest } from '../../src/validation/index.js';
import { verifyHistoryClassification } from '../../src/verification/index.js';
import { MEMBER } from '../validation/world.js';
import { historyCase, type HistoryCase, type HistoryInput } from './history-classification-world.js';
import { allow, assumed, doc, environment } from './request-world.js';

vi.setConfig({ testTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(() => evaluator.dispose());

const PROFILE_DIGEST = fragmentProfileDigest(fragmentProfile());
const classify = async (c: HistoryCase): Promise<{ readonly input: HistoryInput; readonly claim: HistoryClassification }> => {
  const input = historyCase(c, evaluator);
  expect(input.conclusion.outcome).toBe('consistent');
  const r = await classifyHistory(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return { input, claim: r.value };
};
const verify = (claim: unknown, i: HistoryInput) =>
  verifyHistoryClassification({ ...i, classification: claim, profileDigest: PROFILE_DIGEST, read: async (ref) => {
    const r = await i.store.read(ref);
    return r.ok ? r.value : null;
  } });
const accepted = async (c: HistoryCase): Promise<void> => {
  const { input, claim } = await classify(c);
  expect([claim.positions.flatMap((p) => p.reasons.map((r) => r.source)), (await verify(claim, input)).outcome], JSON.stringify([c.requests, c.domains])).toEqual([[], 'VALIDATED']);
};
/** The engine refuses the request of a step, and the verifier the claim of the same history without these declarations. */
const refused = async (c: HistoryCase, stepId: string, why: string, detail: string): Promise<void> => {
  const { input, claim } = await classify(c);
  const said = JSON.stringify([c.requests, c.domains]);
  expect(claim.positions.flatMap((p) => p.reasons.map((r) => [p.stepId, r.code, r.source])), said).toEqual([[stepId, 'request-mismatch', why]]);
  expect((await verify(claim, input)).outcome, said).toBe('UNKNOWN');
  const plain = await classify({ ...c, requests: {}, domains: {} });
  const f = await verify({ ...structuredClone(plain.claim), binding: claim.binding }, input);
  expect([f.status, f.positions.find((p) => p.stepId === stepId)?.detail], said).toEqual(['FAILED', detail]);
};

/** A key that varies, with a value that somebody saw. */
const varying = (key: string, value: string): ReturnType<typeof assumed> => ({ ...assumed(key, value), justification: environment(key).justification });
const begins: InitialSession = { origin: { kind: 'assume-role' }, sessionName: 'at-work', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false };
const LIMIT = `arn:aws:iam::${MEMBER}:policy/limit`;
const FULL = doc({ Effect: 'Allow', Action: '*', Resource: '*' });
const world = { managedPolicies: [{ arn: LIMIT, doc: FULL }] };

describe('a change of a policy or of a boundary', () => {
  it.each<[string, HistoryCase, string]>([
    ['attaches', { begins, world, changes: [{ op: 'attach', policyArn: LIMIT }] }, 'iam:PolicyARN'],
    ['sets', { begins, world, changes: [{ op: 'limit', policyArn: LIMIT }] }, 'iam:PermissionsBoundary'],
  ])('names in its request the policy that the step %s', async (_name, c, key) => {
    const [why, detail] = [`${key.toLowerCase()} is not the policy of the step`, 'the request is not the act of the step'];
    const said = (d: ReturnType<typeof assumed>): HistoryCase => ({ ...c, requests: { o1: { declaredContext: [d] } } });
    await accepted(c);
    await accepted(said(assumed(key, LIMIT)));
    for (const d of [assumed(key, `${LIMIT}-not`), assumed(key, null), assumed(key, [LIMIT]), environment(key), varying(key, LIMIT)]) await refused(said(d), 'o1', why, detail);
    const domain: DeclaredKeyDomain = { key, valued: 'single', values: [LIMIT], absent: false, empty: false, assumptionId: 'one-of-these' };
    await refused({ ...c, domains: { o1: [domain] } }, 'o1', why, detail);
  });
});

describe('the requests of one session', () => {
  const put = { op: 'put', name: 'more', document: doc(allow()) } as const;
  const c: HistoryCase = { begins, changes: [put], returns: true };
  const at = (requests: Readonly<Record<string, ReturnType<typeof assumed>[]>>): HistoryCase => ({ ...c, requests: Object.fromEntries(Object.entries(requests).map(([id, declaredContext]) => [id, { declaredContext }])) });
  const DETAIL = 'the request cannot come after one of an earlier step';
  const NOT_ONE = 'two requests of one session do not describe its credentials in the same way';
  const ONCE = 'the credentials are not issued when the step gives them';
  const [first, second] = ['2026-12-01T00:00:00Z', '2026-12-01T00:30:00Z'];

  it('have credentials that were issued once, and say the same of a second factor', async () => {
    for (const [key, a, b, detail] of [['aws:TokenIssueTime', first, second, ONCE], ['aws:MultiFactorAuthPresent', 'false', null, NOT_ONE]] as const) {
      await accepted(at({ o1: [assumed(key, a)], s2: [assumed(key, a)] }));
      await accepted(at({ o1: [assumed(key, a)] }));
      await refused(at({ o1: [assumed(key, a)], s2: [assumed(key, b)] }), 's2', `${key.toLowerCase()} is not declared as in another request of the session`, detail);
    }
    // Those of the session that the history begins in were issued before the first step.
    const [date, issued] = ['aws:CurrentTime', 'aws:TokenIssueTime'];
    await accepted(at({ o1: [assumed(date, second)], s2: [assumed(issued, first)] }));
    await refused(at({ o1: [assumed(date, first)], s2: [assumed(issued, second)] }), 's2', 'aws:tokenissuetime is after a request that the credentials make', 'the credentials of the request cannot be issued at that time');
    // Another session has other credentials.
    await accepted(at({ o1: [assumed('aws:TokenIssueTime', first)], s3: [assumed('aws:TokenIssueTime', second)] }));
    await accepted(at({ s2: [assumed('aws:MultiFactorAuthPresent', 'false')], s3: [assumed('aws:MultiFactorAuthPresent', null)] }));
  });

  it('are not those of the credentials of a user, who can use a second factor for a role alone', async () => {
    const mfa = (value: string | null) => ({ declaredContext: [assumed('aws:MultiFactorAuthPresent', value)] });
    for (const requests of [{ s1: mfa('true') }, { o1: mfa(null), s1: mfa('true') }]) {
      const { input, claim } = await classify({ changes: [put], byUser: true, last: null, requests });
      // The groups of the user are not known, so nothing is decided; the claim still has to stand.
      expect([claim.positions.map((x) => x.stepId), claim.positions.flatMap((x) => x.reasons), (await verify(claim, input)).status]).toEqual([['o1', 's1'], [], 'VERIFIED']);
    }
  });

  it('do not go back in time, whoever makes them', async () => {
    const [date, epoch] = ['aws:CurrentTime', 'aws:EpochTime'];
    const seconds = (iso: string): string => String(Date.parse(iso) / 1000);
    await accepted(at({ o1: [assumed(date, first)], s2: [assumed(date, first)], s3: [assumed(date, second)] }));
    await accepted(at({ o1: [assumed(epoch, seconds(first))], s3: [assumed(date, second)] }));
    await accepted(at({ o1: [varying(date, second)], s3: [assumed(date, first)] }));
    await refused(at({ o1: [assumed(date, second)], s3: [assumed(date, first)] }), 's3', `${date} is before the time of an earlier request`, DETAIL);
    await refused(at({ o1: [assumed(date, second)], s2: [assumed(epoch, seconds(first))] }), 's2', `${epoch} is before the time of an earlier request`, DETAIL);
    await refused(at({ o1: [assumed(epoch, seconds(second))], s3: [assumed(date, first)] }), 's3', `${date} is before the time of an earlier request`, DETAIL);
  });

  it('do not go back in time by one of the values of a domain either', async () => {
    const [date, epoch] = ['aws:CurrentTime', 'aws:EpochTime'];
    const seconds = (iso: string): string => String(Date.parse(iso) / 1000);
    const among = (key: string, ...values: string[]): DeclaredKeyDomain => ({ key, valued: 'single', values, absent: true, empty: false, assumptionId: 'one-of-these' });
    await accepted({ ...c, domains: { o1: [among(date, first)], s3: [among(epoch, seconds(first), seconds(second))] } });
    await accepted({ ...at({ s3: [assumed(date, second)] }), domains: { o1: [among(date, first, second)] } });
    await refused({ ...c, domains: { o1: [among(date, second)], s3: [among(date, first)] } }, 's3', `${date} is before the time of an earlier request`, DETAIL);
    await refused({ ...at({ o1: [assumed(date, second)] }), domains: { s3: [among(epoch, seconds(first), seconds(second))] } }, 's3', `${epoch} is before the time of an earlier request`, DETAIL);
    await refused({ ...at({ s3: [assumed(date, first)] }), domains: { o1: [among(date, first, second)] } }, 's3', `${date} is before the time of an earlier request`, DETAIL);
  });
});
