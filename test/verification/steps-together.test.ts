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
import { ENCRYPTED, historyCase, LAUNCHED, type HistoryCase, type HistoryInput } from './history-classification-world.js';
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
    // One that varies in one request and not in the other is no single time either.
    await refused(at({ o1: [assumed(issued, first)], s2: [environment(issued)] }), 's2', `${issued.toLowerCase()} is not declared as in another request of the session`, NOT_ONE);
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

  it('say when the credentials were issued for all of them', async () => {
    // The second change comes before the first one, and before its own credentials: the claim about the third step does not stand either.
    const twice: HistoryCase = { begins, changes: [put, { ...put, name: 'again' }], requests: { o1: { declaredContext: [assumed('aws:TokenIssueTime', second)] }, o2: { declaredContext: [assumed('aws:CurrentTime', first)] } } };
    const { input, claim } = await classify(twice);
    expect([claim.positions.map((p) => [p.stepId, p.reasons.map((r) => r.code)]), (await verify(claim, input)).status]).toEqual([[['o1', []], ['o2', ['request-mismatch']], ['s2', ['request-mismatch']]], 'VERIFIED']);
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

describe('the requests of one step', () => {
  type Declared = ReturnType<typeof assumed>;
  const ROOT = { AWS: `arn:aws:iam::${MEMBER}:root` };
  const inline = { ask: FULL };
  const parts = LAUNCHED.map((_r, i) => `s2.resource-${String(i + 1)}`);
  const launch: HistoryCase = { begins, launch: {}, inline, trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }) };
  const passes: HistoryCase = { begins, last: { sourceIdentity: 'carol' }, inline, trust: doc({ Effect: 'Allow', Principal: ROOT, Action: ['sts:AssumeRole', 'sts:SetSourceIdentity'] }) };
  const reads: HistoryCase = { begins, last: null, inline, reads: { step: { encryption: ENCRYPTED }, key: doc({ Effect: 'Allow', Principal: ROOT, Action: 'kms:*', Resource: '*' }) } };
  const byUser: HistoryCase = { first: { sourceIdentity: 'carol' }, changes: [{ op: 'put', name: 'more', document: doc(allow()) }], last: null, appTrust: doc({ Effect: 'Allow', Principal: ROOT, Action: ['sts:AssumeRole', 'sts:SetSourceIdentity'] }) };
  /** Each kind of step, with its first request and the next one. */
  const STEPS: readonly (readonly [string, HistoryCase, string, string])[] = [
    ['a launch', launch, 's2', parts[0] ?? ''],
    ['a role assumption', passes, 's2', 's2.set-source-identity'],
    ['a reading', reads, 'r1', 'r1.decrypt'],
  ];
  type Says = readonly [said: readonly Declared[], domains?: readonly DeclaredKeyDomain[]];
  const both = (c: HistoryCase, a: string, one: Says, b: string, two: Says): HistoryCase => ({ ...c, requests: { [a]: { declaredContext: [...one[0]] }, [b]: { declaredContext: [...two[0]] } }, domains: { [a]: [...(one[1] ?? [])], [b]: [...(two[1] ?? [])] } });
  /** The step is unknown from its second request on, for the engine and for the verifier. */
  const apart = async (c: HistoryCase, stepId: string, why: RegExp, detail: string): Promise<void> => {
    const { input, claim } = await classify(c);
    const said = JSON.stringify([c.requests, c.domains]);
    expect(claim.positions.find((p) => p.stepId === stepId)?.reasons, said).toEqual([expect.objectContaining({ code: 'request-mismatch', source: expect.stringMatching(why) as string })]);
    expect((await verify(claim, input)).outcome, said).toBe('UNKNOWN');
    const plain = await classify({ ...c, requests: Object.fromEntries(Object.keys(c.requests ?? {}).map((id) => [id, {}])), domains: {} });
    const f = await verify({ ...structuredClone(plain.claim), binding: claim.binding }, input);
    expect([f.status, f.positions.find((p) => p.stepId === stepId)?.detail], said).toEqual(['FAILED', detail]);
  };
  const [early, late] = ['2026-12-01T00:00:00Z', '2026-12-01T00:30:00Z'];
  const NOT_ONE = 'the requests of the step are not about one call';
  const among = (key: string, values: string[], over: Partial<DeclaredKeyDomain> = {}): DeclaredKeyDomain => ({ key, valued: key === 'aws:CalledVia' ? 'multi' : 'single', values, absent: false, empty: false, assumptionId: `one-of-${key.toLowerCase().replaceAll(':', '-')}`, ...over });

  it.each(STEPS)('of %s use credentials that are issued before each of them', async (_name, c, a, b) => {
    const [date, issued] = ['aws:CurrentTime', 'aws:TokenIssueTime'];
    const [why, detail] = [/^aws:tokenissuetime is after a request that the credentials make$/u, 'the credentials of the request cannot be issued at that time'];
    for (const [one, two] of [[a, b], [b, a]] as const) {
      await accepted(both(c, one, [[assumed(issued, early)]], two, [[assumed(date, late)]]));
      await accepted(both(c, one, [[assumed(issued, early)]], two, [[assumed(date, early)]]));
      await apart(both(c, one, [[assumed(issued, late)]], two, [[assumed(date, early)]]), b, why, detail);
      await apart(both(c, one, [[], [among(issued, [early, late])]], two, [[assumed(date, early)]]), b, why, detail);
      await apart(both(c, one, [[assumed(issued, late)]], two, [[], [among(date, [early, late])]]), b, why, detail);
    }
  });

  const [VIA, ALL, FIRST, LAST] = ['aws:ViaAWSService', 'aws:CalledVia', 'aws:CalledViaFirst', 'aws:CalledViaLast'];
  const [A, B] = ['a.amazonaws.com', 'b.amazonaws.com'];
  it.each<[string, Says, Says, boolean]>([
    ['a service that calls, and its name', [[assumed(VIA, 'true')]], [[assumed(FIRST, A)]], true],
    ['no service, and no name', [[assumed(VIA, 'false')]], [[assumed(FIRST, null)]], true],
    ['no service, and a name that some requests lack', [[assumed(VIA, 'false')]], [[], [among(LAST, [], { absent: true })]], true],
    ['a service, and a name that varies', [[assumed(VIA, 'true')]], [[environment(FIRST)]], true],
    ['no name, and a service that may call', [[assumed(FIRST, null)]], [[environment(VIA)]], true],
    ['a list, and its ends', [[assumed(ALL, [A, B])]], [[assumed(FIRST, A), assumed(LAST, B)]], true],
    ['two names of one list', [[assumed(FIRST, A)]], [[assumed(LAST, B)]], true],
    ['no service, and a name', [[assumed(VIA, 'false')]], [[assumed(FIRST, A)]], false],
    ['no service, and a list', [[assumed(VIA, null)]], [[assumed(ALL, [A])]], false],
    ['no service, and a name in a domain', [[assumed(VIA, 'false')]], [[], [among(LAST, [A], { absent: true })]], false],
    ['a domain of services, and a name', [[], [among(VIA, ['true', 'false'])]], [[assumed(LAST, A)]], false],
    ['no service, and a name that varies', [[assumed(VIA, 'false')]], [[environment(FIRST)]], false],
    ['a name, and a service that may call', [[assumed(FIRST, A)]], [[environment(VIA)]], false],
    ['a service that may call, and a name that varies', [[environment(VIA)]], [[environment(LAST)]], false],
    ['another first service', [[assumed(FIRST, A)]], [[assumed(ALL, [B, A])]], false],
    ['another last service', [[assumed(LAST, A)]], [[assumed(ALL, [A, B])]], false],
    ['a list, and no first service', [[assumed(FIRST, null)]], [[assumed(ALL, [A])]], false],
    ['a first service, and no last one', [[assumed(FIRST, A)]], [[assumed(LAST, null)]], false],
    ['a list, and a first service that varies', [[assumed(ALL, [A])]], [[environment(FIRST)]], false],
    ['a list, and a domain of last services', [[assumed(ALL, [A])]], [[], [among(LAST, [A, B])]], false],
    ['a last service, and a first one that varies', [[assumed(LAST, A)]], [[environment(FIRST)]], false],
    ['a first service, and a domain of last ones that some requests lack', [[assumed(FIRST, A)]], [[], [among(LAST, [A], { absent: true })]], false],
    ['a first service, and a domain of lists', [[assumed(FIRST, A)]], [[], [among(ALL, [A])]], false],
    ['two domains', [[], [among(FIRST, [A])]], [[], [among(LAST, [A])]], false],
  ])('of a launch name the services that call as one request can: %s', async (_name, one, two, fits) => {
    for (const [a, b] of [['s2', parts[0]], [parts[0], 's2']] as const) {
      const c = both(launch, a ?? '', one, b ?? '', two);
      if (fits) expect((await classify(c)).claim.positions.flatMap((p) => p.reasons.filter((r) => r.code === 'request-mismatch')), JSON.stringify(c.requests)).toEqual([]);
      else await apart(c, parts[0] ?? '', /another request of the step/u, NOT_ONE);
    }
    // What a claim says with it still stands for the verifier.
    if (!fits) return;
    const { input, claim } = await classify(both(launch, 's2', one, parts[0] ?? '', two));
    expect((await verify(claim, input)).status).toBe('VERIFIED');
  });

  it('of a reading each have their own names of services', async () => {
    await accepted(both(reads, 'r1', [[assumed(VIA, 'false'), assumed(FIRST, null)]], 'r1.decrypt', [[assumed(VIA, 'true'), assumed(FIRST, 's3.amazonaws.com')]]));
  });

  it('of a user say the age of a second factor only beside one', async () => {
    const [MFA, AGE] = ['aws:MultiFactorAuthPresent', 'aws:MultiFactorAuthAge'];
    for (const [a, b] of [['s1', 's1.set-source-identity'], ['s1.set-source-identity', 's1']] as const) {
      const { input, claim } = await classify(both(byUser, a, [[assumed(AGE, '10')]], b, [[assumed(MFA, 'true')]]));
      expect([claim.positions.flatMap((p) => p.reasons.filter((r) => r.code === 'request-mismatch')), (await verify(claim, input)).status]).toEqual([[], 'VERIFIED']);
      await apart(both(byUser, a, [[assumed(AGE, '10')]], b, [[assumed(MFA, null)]]), 's1.set-source-identity', /another request of the step/u, NOT_ONE);
    }
  });

  it('of a reading are sent to the region of the key of the object', async () => {
    const [key, region] = ['aws:RequestedRegion', ENCRYPTED.keyArn.split(':')[3] ?? ''];
    const with_ = (...says: Says): HistoryCase => ({ ...reads, requests: { r1: { declaredContext: [...says[0]] } }, domains: { r1: [...(says[1] ?? [])] } });
    await accepted(with_([assumed(key, region)]));
    const detail = 'the request is not the act of the step';
    for (const other of ['sa-east-1', null]) await refused(with_([assumed(key, other)]), 'r1', 'the region of the request is not that of the step', detail);
    await refused(with_([varying(key, region)]), 'r1', `${key} is said to vary, and the history determines it`, detail);
    await refused(with_([], [among(key, [region])]), 'r1', `a domain is declared for ${key}, which the history determines`, detail);
  });
});

describe('the credentials of an instance', () => {
  const HOUR = 3600;
  const [NOW, ISSUED] = ['aws:CurrentTime', 'aws:TokenIssueTime'];
  const [LATE, ENDED] = ['it is not established that the credentials are still valid at the time of a request that they make', 'the credentials of the request may have ended'];
  const [BEFORE, CANNOT] = ['aws:tokenissuetime is after a request that the credentials make', 'the credentials of the request cannot be issued at that time'];
  const at = (seconds: number): string => new Date(Date.parse('2026-12-01T00:00:00Z') + seconds * 1000).toISOString();
  const put = { op: 'put', name: 'more', document: doc(allow()) } as const;
  const arn = `arn:aws:ec2:eu-west-1:${MEMBER}:instance/i-0123456789abcdef0`;
  const instance: InitialSession = { ...begins, origin: { kind: 'ec2-instance', instanceArn: arn }, sessionName: 'i-0123456789abcdef0' };
  type Times = Readonly<Record<string, readonly (readonly [key: string, seconds: number])[]>>;
  const says = (c: HistoryCase, times: Times): HistoryCase => ({ ...c, requests: Object.fromEntries(Object.entries(times).map(([id, said]) => [id, { declaredContext: said.map(([key, s]) => assumed(key, at(s))) }])) });
  /** The role of the instance changes itself and assumes another, which assumes the first again. */
  const running = (times: Times): HistoryCase => says({ begins: instance, changes: [put], returns: true }, times);
  const held = (times: Times): HistoryCase => says({ begins, changes: [put], returns: true }, times);

  it('are renewed while it runs: two steps can have those of two issues, and each lasts 12 hours', async () => {
    await accepted(running({ o1: [[ISSUED, 0]], s2: [[ISSUED, 6 * HOUR]] }));
    await accepted(running({ o1: [[ISSUED, 0], [NOW, 12 * HOUR]], s2: [[NOW, 300 * HOUR]] }));
    await accepted(running({ o1: [[NOW, 0]], s2: [[ISSUED, 40 * HOUR], [NOW, 52 * HOUR]] }));
    // Older ones can still be in use at a later step, as long as they last.
    await accepted(running({ o1: [[ISSUED, 12 * HOUR]], s2: [[ISSUED, 0]] }));
    await refused(running({ o1: [[ISSUED, 12 * HOUR + 1]], s2: [[ISSUED, 0]] }), 's2', LATE, ENDED);
    await refused(running({ o1: [[NOW, 12 * HOUR + 1]], s2: [[ISSUED, 0]] }), 's2', LATE, ENDED);
    // What they say of a second factor does not change.
    const [none, no] = [assumed('aws:MultiFactorAuthPresent', null), assumed('aws:MultiFactorAuthPresent', 'false')];
    await refused({ ...running({}), requests: { o1: { declaredContext: [none] }, s2: { declaredContext: [no] } } }, 's2', 'aws:multifactorauthpresent is not declared as in another request of the session', 'two requests of one session do not describe its credentials in the same way');
    // What a session has done says that its credentials were there: 12 hours after its first request it has none.
    await accepted(held({ o1: [[NOW, 0]], s2: [[NOW, 12 * HOUR]] }));
    await refused(held({ o1: [[NOW, 0]], s2: [[NOW, 12 * HOUR + 1]] }), 's2', LATE, ENDED);
    await accepted(held({ o1: [[NOW, 0]], s3: [[NOW, 13 * HOUR]] }));
    await refused(held({ o1: [[NOW, 0]], s3: [[NOW, 13 * HOUR + 1]] }), 's3', LATE, ENDED);
    await accepted(running({ o1: [[NOW, 0]], s2: [[NOW, 2400 * HOUR]] }));
    // The times of a domain are asked one by one, and not of each other.
    const either = (...values: number[]): DeclaredKeyDomain => ({ key: NOW, valued: 'single', values: values.map(at), absent: false, empty: false, assumptionId: 'one-of-these' });
    await accepted({ ...held({}), domains: { o1: [either(0, 24 * HOUR)] } });
    // Those of any other session are not: one issue, and 12 hours from it.
    await accepted(held({ o1: [[ISSUED, 0]], s2: [[NOW, 12 * HOUR]] }));
    await refused(held({ o1: [[ISSUED, 0]], s2: [[NOW, 12 * HOUR + 1]] }), 's2', LATE, ENDED);
    await refused(held({ o1: [[NOW, 0]], s2: [[ISSUED, 1]] }), 's2', BEFORE, CANNOT);
  });

  it('give those of a role for 12 hours, and those of a session for one', async () => {
    for (const hours of [1, 5, 12]) await accepted(running({ s2: [[NOW, 0]], s3: [[NOW, hours * HOUR]] }));
    await refused(running({ s2: [[NOW, 0]], s3: [[NOW, 12 * HOUR + 1]] }), 's3', LATE, ENDED);
    await accepted(held({ s2: [[NOW, 0]], s3: [[NOW, HOUR]] }));
    await refused(held({ s2: [[NOW, 0]], s3: [[NOW, HOUR + 1]] }), 's3', LATE, ENDED);
    // The end of a renewed one is not known by what an earlier step says.
    await accepted(running({ o1: [[ISSUED, 0]], s3: [[NOW, 100 * HOUR]] }));
    await accepted(held({ o1: [[ISSUED, 0]], s3: [[NOW, 13 * HOUR]] }));
    await refused(held({ o1: [[ISSUED, 0]], s3: [[NOW, 13 * HOUR + 1]] }), 's3', LATE, ENDED);
    await accepted(running({ s2: [[ISSUED, 0]], s3: [[NOW, 24 * HOUR]] }));
    await refused(running({ s2: [[ISSUED, 0]], s3: [[NOW, 24 * HOUR + 1]] }), 's3', LATE, ENDED);
  });

  it('are of one issue in the requests of one step', async () => {
    const inline = { ask: FULL };
    const trust = doc({ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:root` }, Action: ['sts:AssumeRole', 'sts:SetSourceIdentity'] });
    const names = (first: InitialSession, times: Times): HistoryCase => says({ begins: first, last: { sourceIdentity: 'carol' }, inline, trust }, times);
    const part = 's2.set-source-identity';
    for (const first of [instance, begins]) for (const [a, b] of [['s2', part], [part, 's2']] as const) {
      await accepted(names(first, { [a]: [[ISSUED, 0]], [b]: [[NOW, 12 * HOUR]] }));
      const c = names(first, { [a]: [[ISSUED, 0]], [b]: [[NOW, 12 * HOUR + 1]] });
      const { input, claim } = await classify(c);
      expect(claim.positions.flatMap((p) => p.reasons.map((r) => [p.stepId, r.source]))).toEqual([[part, LATE]]);
      const plain = await classify(names(first, { [a]: [], [b]: [] }));
      const f = await verify({ ...structuredClone(plain.claim), binding: claim.binding }, input);
      expect([f.status, f.positions.at(-1)?.detail]).toEqual(['FAILED', ENDED]);
    }
  });

  it('are those of the instance that a step launches', async () => {
    const trust = doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' });
    const launch = (times: Times): HistoryCase => says({ begins, launch: {}, inline: { ask: FULL }, trust, returns: true }, times);
    await accepted(launch({ s2: [[NOW, 0]], s3: [[ISSUED, 100 * HOUR], [NOW, 112 * HOUR]] }));
    await accepted(launch({ s2: [[NOW, 0]], s3: [[NOW, 1000 * HOUR]] }));
    await refused(launch({ s2: [[NOW, HOUR]], s3: [[ISSUED, 0]] }), 's3', 'aws:tokenissuetime is before the step that gives the credentials', CANNOT);
  });
});

describe('a change of a role', () => {
  it('is asked of IAM, which answers only over TLS', async () => {
    const TLS = 'aws:SecureTransport';
    const c: HistoryCase = { begins, changes: [{ op: 'put', name: 'more', document: doc(allow()) }] };
    await accepted({ ...c, requests: { o1: { declaredContext: [assumed(TLS, 'true')] } } });
    const said = { ...c, requests: { o1: { declaredContext: [assumed(TLS, 'false')] } } };
    const { input, claim } = await classify(said);
    expect([claim.positions[0]?.classification?.engineStatus, claim.engineStatus, (await verify(claim, input)).outcome]).toEqual(['unknown', 'unknown', 'UNKNOWN']);
    const plain = await classify(c);
    expect((await verify({ ...structuredClone(plain.claim), binding: claim.binding }, input)).outcome).toBe('UNKNOWN');
  });
});
