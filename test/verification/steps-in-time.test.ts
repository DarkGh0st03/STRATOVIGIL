// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What the requests of a history cannot say of the time, of their credentials
 * and of who makes them. The engine and the verifier are asked alone.
 * Synthetic evidence only. That the credentials of a role assumption hold
 * nothing about a second factor is on the AWS page about MFA-protected API access.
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
const [first, second] = ['2026-12-01T23:30:00Z', '2026-12-02T00:00:00Z'];
const seconds = (iso: string): string => String(Date.parse(iso) / 1000);
const ISSUED = 'aws:TokenIssueTime';
const [NOT_READ, NOT_ISSUED, NOT_THE_ACT] = ['the request declares a time that is not read', 'the credentials of the request cannot be issued at that time', 'the request is not the act of the step'];
const DETAIL = 'the request cannot come after one of an earlier step';
const domain = (...values: string[]): DeclaredKeyDomain => ({ key: DATE, valued: 'single', values, absent: false, empty: false, assumptionId: 'one-of-these' });
/** A time that varies, with a value that somebody saw. */
const varying = (value: string): ReturnType<typeof assumed> => ({ ...assumed(DATE, value), justification: environment(DATE).justification });

describe('the requests of a history', () => {
  it('can be at one time, or each after the one before', async () => {
    await accepted({ s2: [assumed(DATE, first)], s3: [assumed(DATE, first)], s4: [assumed(DATE, second)] });
    await accepted({ s2: [assumed(EPOCH, seconds(first))], s4: [assumed(DATE, second)] });
    // What varies says nothing of when.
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

  it('say a time only in a form that is read', async () => {
    const forms = ['later', '2026-12-02', '2026-12-02T00:00:00', '+1796083200', ' 1796083200', '1796083200.5', '1.7960832e9', ''];
    for (const value of forms.filter((v) => v !== '2026-12-02')) for (const key of [DATE, EPOCH]) await refused({ s3: [assumed(key, value)] }, 's3', `the value of ${key} is not read as a time`, NOT_READ);
    await accepted({ s2: [assumed(DATE, first)], s3: [assumed(DATE, '2026-12-02')] });
    await refused({ s3: [assumed(ISSUED, 'later')] }, 's3', `the value of ${ISSUED} is not read as a time`, NOT_READ);
    await refused({}, 's3', `the value of ${DATE} is not read as a time`, NOT_READ, { s3: [domain(first, 'later')] });
    // The step that is not read leaves the order of the others as it is.
    const input = supplied({ s2: [assumed(DATE, 'later')], s3: [assumed(DATE, second)], s4: [assumed(DATE, first)] });
    expect((await classified(input)).positions.flatMap((p) => p.reasons.map((r) => r.source))).toEqual([`the value of ${DATE} is not read as a time`, `${DATE} is before the time of an earlier request`]);
    const f = await verify({ ...structuredClone(await classified(supplied({}))), binding: (await classified(input)).binding }, input);
    expect([f.positions[0]?.detail, f.positions[2]?.detail]).toEqual([NOT_READ, DETAIL]);
  });

  it('use credentials that are issued after the step that gives them and before their use', async () => {
    const [before, after] = ['aws:tokenissuetime is before the step that gives the credentials', 'aws:tokenissuetime is after a request that the credentials make'];
    await accepted({ s2: [assumed(DATE, first)], s3: [assumed(ISSUED, first), assumed(DATE, second)], s4: [assumed(ISSUED, second), assumed(DATE, second)] });
    await accepted({ s3: [assumed(ISSUED, first), assumed(EPOCH, seconds(second))] });
    // The time of an issue has whole seconds, and that of a request can have more.
    await accepted({ s2: [assumed(DATE, '2026-12-01T23:30:00.900Z')], s3: [assumed(ISSUED, first)] });
    await accepted({ s3: [assumed(ISSUED, '2026-12-01T23:30:00.900Z'), assumed(DATE, first)] });
    await refused({ s2: [assumed(DATE, second)], s3: [assumed(ISSUED, first)] }, 's3', before, NOT_ISSUED);
    await refused({ s3: [assumed(ISSUED, second)], s4: [assumed(ISSUED, first)] }, 's4', before, NOT_ISSUED);
    for (const now of [assumed(DATE, first), assumed(EPOCH, seconds(first))]) await refused({ s3: [assumed(ISSUED, second), now] }, 's3', after, NOT_ISSUED);
    // A later step comes after the issue too.
    await refused({ s3: [assumed(ISSUED, second)], s4: [assumed(DATE, first)] }, 's4', `${DATE} is before the time of an earlier request`, DETAIL);
    // One value of a domain is enough.
    await refused({ s2: [assumed(DATE, second)] }, 's3', before, NOT_ISSUED, { s3: [{ ...domain(first, second), key: ISSUED }] });
    await refused({ s3: [assumed(ISSUED, second)] }, 's3', after, NOT_ISSUED, { s3: [domain(first, second)] });
  });

  it('use credentials that are issued by the step that gives them, once', async () => {
    const [notThen, before] = ['aws:tokenissuetime is not the time of the step that gives the credentials', 'aws:tokenissuetime is before the step that gives the credentials'];
    const AT = 'the credentials are not issued when the step gives them';
    const next = '2026-12-01T23:30:01Z';
    await refused({ s2: [assumed(DATE, first)], s3: [assumed(ISSUED, next)] }, 's3', notThen, AT);
    await refused({ s2: [assumed(EPOCH, seconds(first))], s3: [assumed(ISSUED, second), assumed(DATE, second)] }, 's3', notThen, AT);
    await refused({ s2: [assumed(DATE, first)] }, 's3', notThen, AT, { s3: [{ ...domain(first, next), key: ISSUED }] });
    // One issue cannot be at two times.
    await refused({}, 's3', notThen, AT, { s2: [domain(first, second)], s3: [{ ...domain(second), key: ISSUED }] });
    await refused({ s3: [assumed(DATE, first)], s4: [assumed(ISSUED, second)] }, 's4', notThen, AT);
    await refused({ s2: [assumed(DATE, second)], s3: [assumed(ISSUED, first)] }, 's3', before, NOT_ISSUED);
    // A step that says no time leaves the issue open between what is known.
    await accepted({ s3: [assumed(ISSUED, first)], s4: [assumed(ISSUED, second)] });
    await accepted({ s2: [assumed(DATE, first)], s4: [assumed(ISSUED, second)] });
  });

  it('use credentials that can still be valid: 12 hours, and one hour when a session asked for them', async () => {
    const [late, LATE] = ['it is not established that the credentials are still valid at the time of a request that they make', 'the credentials of the request may have ended'];
    const at = (after: number): string => new Date(Date.parse(first) + after * 1000).toISOString();
    const HOUR = 3600;
    await accepted({ s2: [assumed(DATE, first)], s3: [assumed(DATE, at(12 * HOUR))] });
    await refused({ s2: [assumed(DATE, first)], s3: [assumed(DATE, at(12 * HOUR + 1))] }, 's3', late, LATE);
    await refused({ s2: [assumed(DATE, first)], s3: [assumed(EPOCH, seconds(at(19 * 24 * HOUR)))] }, 's3', late, LATE);
    await refused({ s2: [assumed(DATE, first)] }, 's3', late, LATE, { s3: [domain(first, at(13 * HOUR))] });
    await accepted({ s3: [assumed(DATE, first)], s4: [assumed(DATE, at(HOUR))] });
    await refused({ s3: [assumed(DATE, first)], s4: [assumed(DATE, at(HOUR + 1))] }, 's4', late, LATE);
    // From the issue, where the request says it.
    await accepted({ s4: [assumed(ISSUED, first), assumed(DATE, at(HOUR))] });
    await refused({ s4: [assumed(ISSUED, first), assumed(DATE, at(HOUR + 1))] }, 's4', late, LATE);
    // Through a step that says no time: its call is in the 12 hours of its own credentials, and gives one hour more.
    await accepted({ s2: [assumed(DATE, first)], s4: [assumed(DATE, at(13 * HOUR))] });
    await refused({ s2: [assumed(DATE, first)], s4: [assumed(DATE, at(13 * HOUR + 1))] }, 's4', late, LATE);
    await accepted({ s3: [assumed(ISSUED, first)], s4: [assumed(DATE, at(13 * HOUR))] });
    await refused({ s3: [assumed(ISSUED, first)], s4: [assumed(DATE, at(13 * HOUR + 1))] }, 's4', late, LATE);
    // The issue itself is in the time of the credentials that asked for it.
    await refused({ s2: [assumed(DATE, first)], s4: [assumed(ISSUED, at(12 * HOUR + 1))] }, 's4', 'aws:tokenissuetime is not the time of the step that gives the credentials', 'the credentials are not issued when the step gives them');
    // Several times of the step that gives them ask nothing of a request that says no time.
    await accepted({}, { s3: [domain(first, at(2 * HOUR))] });
    // Nothing is known of when the first ones were given.
    await accepted({ s3: [assumed(DATE, first)] });
  });

  it('have no second factor in the credentials of a role assumption', async () => {
    const [factor, age] = ['aws:MultiFactorAuthPresent', 'aws:MultiFactorAuthAge'];
    const why = 'a second factor is declared for the credentials of a role assumption';
    // These histories begin with a role. That a user can have one is tested where a history begins with a user (declared-context.test.ts).
    await accepted({ s2: [assumed(factor, null)], s3: [assumed(factor, 'false'), assumed(age, null)], s4: [assumed(factor, null)] });
    for (const said of [[assumed(factor, 'true')], [assumed(factor, 'True')], [assumed(factor, ['false'])], [assumed(factor, 'true'), assumed(age, '10')], [assumed(age, '10')]]) await refused({ s3: said }, 's3', why, NOT_THE_ACT);
    for (const key of [factor, age]) {
      await refused({ s3: [environment(key)] }, 's3', `${key} is said to vary, and the history determines it`, NOT_THE_ACT);
      await refused({}, 's3', `a domain is declared for ${key}, which the history determines`, NOT_THE_ACT, { s3: [{ ...domain('false'), key }] });
    }
  });

  it('have no key of credentials that another origin gives', async () => {
    const keys = ['ec2:RoleDelivery', 'aws:FederatedProvider', 'aws:ChatbotSourceArn', 'aws:SignInSessionArn', 'aws:CrossPartitionSourceRegion', 'aws:OriginIdentity/InitialAWSSessionIssueTime', 'glue:RoleAssumedBy', 'glue:CredentialIssuingService', 'identitystore:UserId', 'identitystore:IdentityStoreArn', 'saml:aud', 'accounts.google.com:sub', 'cognito-identity.amazonaws.com:aud', 'token.actions.githubusercontent.com:sub'];
    for (const key of keys) {
      for (const stepId of ['s2', 's3']) await refused({ [stepId]: [assumed(key, 'x')] }, stepId, `${key.toLowerCase()} is declared, which the credentials of the history do not carry`, NOT_THE_ACT);
      await refused({ s3: [environment(key)] }, 's3', `${key} is said to vary, and the history determines it`, NOT_THE_ACT);
      await refused({}, 's3', `a domain is declared for ${key}, which the history determines`, NOT_THE_ACT, { s3: [{ ...domain('x'), key }] });
      await accepted({ s2: [assumed(key, null)], s3: [assumed(key, null)] });
    }
    // The name of a tag can have a point.
    await accepted({ s3: [assumed('aws:PrincipalTag/example.com:a', 'x')] });
  });

  it('are not made by a service', async () => {
    const why = (key: string): string => `${key.toLowerCase()} says that a service makes the call, and the credentials would not be given to the caller`;
    const [via, list] = ['aws:ViaAWSService', 'aws:CalledVia'];
    const named = ['aws:SourceArn', 'aws:SourceAccount', 'aws:SourceOrgID', 'aws:SourceOrgPaths'];
    await accepted({ s2: [assumed(via, 'false')], s3: [assumed(via, 'false'), ...['', 'First', 'Last'].map((k) => assumed(`${list}${k}`, null)), ...named.map((k) => assumed(k, null))] });
    for (const stepId of ['s2', 's3']) {
      await refused({ [stepId]: [assumed(via, 'true')] }, stepId, why(via), NOT_THE_ACT);
      await refused({ [stepId]: [assumed(`${list}First`, 'athena.amazonaws.com')] }, stepId, why(`${list}First`), NOT_THE_ACT);
      await refused({ [stepId]: [assumed(list, ['athena.amazonaws.com'])] }, stepId, why(list), NOT_THE_ACT);
      for (const key of named) await refused({ [stepId]: [assumed(key, 'x')] }, stepId, `${key.toLowerCase()} is declared, which only the request of a service has`, NOT_THE_ACT);
    }
    for (const key of [via, list, `${list}First`, `${list}Last`, ...named]) {
      await refused({ s3: [environment(key)] }, 's3', `${key} is said to vary, and the history determines it`, NOT_THE_ACT);
      await refused({}, 's3', `a domain is declared for ${key}, which the history determines`, NOT_THE_ACT, { s3: [{ ...domain('false'), key }] });
    }
  });
});
