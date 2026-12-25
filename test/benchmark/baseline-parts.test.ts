// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a step needs beside its action, in the baseline of isolated steps
 * (M7b): the resources of a launch, the key of an object, a source identity
 * and session tags. Where no step says anything of another one, the baseline
 * and the product have the same evidence and the same requests, so they have
 * to agree. Invented paths over synthetic evidence, with the real evaluator.
 */
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { baseline } from '../../src/application/benchmark/baseline.js';
import { classifyPath } from '../../src/application/classify-path.js';
import { BaselineResult, type ExposedOutcome } from '../../src/domain/index.js';
import { SCRATCH, groupRun, printed, saved, worldRun, type At, type Json } from '../application/classify-world.js';
import { requireBuild, workerFactory } from '../application/m3-world.js';
import { MEMBER } from '../validation/world.js';
import { BOB, BOB_ID } from '../verification/group-request-world.js';
import { TARGET, allow, doc, trusts } from '../verification/request-world.js';
import { LAUNCHED, chain, launches, sessionIn, thenReads, type Assumption } from './path-world.js';

vi.setConfig({ testTimeout: 180_000, hookTimeout: 180_000 });
afterAll(() => {
  SCRATCH.dispose();
});

const role = (name: string): string => `arn:aws:iam::${MEMBER}:role/${name}`;
const [APP, MARKED, UNMARKED, LAUNCHER, HALF, WORKER, CLOSED, HANDED, CHANGER, DIRECT] = ['app', 'marked', 'unmarked', 'launcher', 'half', 'worker', 'closed', 'handed', 'changer', 'direct'].map(role) as [string, string, string, string, string, string, string, string, string, string];
const [KEY, OTHER_KEY] = ['1234abcd', '5678abcd'].map((id) => `arn:aws:kms:eu-west-1:${MEMBER}:key/${id}`) as [string, string];
const POLICY = `arn:aws:iam::${MEMBER}:policy/more`;
const BUCKET = 'arn:aws:s3:::data-1';
const BESIDE = ['sts:AssumeRole', 'sts:SetSourceIdentity', 'sts:TagSession'];
const KEY_POLICY = doc({ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:root` }, Action: 'kms:*', Resource: '*' });

let groups: { readonly fixture: string; readonly config: string };
let at: At;
beforeAll(async () => {
  requireBuild();
  ({ groups } = await groupRun());
  let n = 0;
  const of = (arn: string, statements: readonly object[], trust: object = trusts()) => ({ arn, type: 'role' as const, uniqueId: `AROAROLEROLEROLEROL${String(n++)}`, trust: doc(trust), inline: statements.length === 0 ? {} : { ask: doc(...statements) }, boundary: null });
  const pass = allow(undefined, { Action: 'iam:PassRole', Resource: [WORKER, CLOSED] });
  at = await worldRun({
    managedPolicies: [{ arn: POLICY, doc: doc(allow(undefined, { Resource: APP })) }],
    principals: [
      { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null },
      of(TARGET, [allow(undefined, { Action: BESIDE, Resource: [MARKED, UNMARKED, APP, CHANGER] }), allow(undefined, { Action: 's3:GetObject', Resource: `${BUCKET}/open/*` }), allow(undefined, { Action: 'kms:Decrypt', Resource: KEY })]),
      of(APP, []),
      of(CHANGER, [allow(undefined, { Action: 'iam:AttachRolePolicy', Resource: CHANGER })]),
      of(HANDED, [], { ...trusts(), Action: BESIDE }),
      of(MARKED, [allow(undefined, { Resource: APP }), allow(undefined, { Action: BESIDE, Resource: HANDED })], { ...trusts(), Action: BESIDE }),
      of(UNMARKED, []),
      // Its trust policy names the role that asks, which has no policy about it.
      of(DIRECT, [], { Effect: 'Allow', Principal: { AWS: TARGET }, Action: BESIDE }),
      of(LAUNCHER, [pass, allow(undefined, { Action: 'ec2:RunInstances', Resource: '*' })]),
      of(HALF, [pass, allow(undefined, { Action: 'ec2:RunInstances', Resource: LAUNCHED.slice(1) })]),
      of(WORKER, [allow(undefined, { Resource: APP })], { Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }),
      of(CLOSED, [allow(undefined, { Resource: APP })]),
    ],
    resources: [{ arn: BUCKET, type: 'bucket', account: MEMBER, region: null, policy: null }, ...[KEY, OTHER_KEY].map((arn) => ({ arn, type: 'key', account: MEMBER, policy: KEY_POLICY }))],
  });
});

const measured = async (spec: unknown): Promise<BaselineResult> => {
  const output = SCRATCH.fresh('baseline.json');
  printed(await baseline({ ...at, path: saved('path.json', spec), groups, output, evaluatorFactory: workerFactory }));
  return BaselineResult.parse(JSON.parse(readFileSync(output, 'utf8')));
};
const product = async (spec: unknown): Promise<Json> => printed(await classifyPath({ ...at, path: saved('path.json', spec), groups, evaluatorFactory: workerFactory }));
const steps = (b: BaselineResult): string[] => b.steps.map((s) => `${s.stepId ?? '-'} ${s.outcome}${s.outcome === 'UNKNOWN' ? ` ${s.reasons.map((r) => r.code).join()}` : ''}`);
/** Both outcomes of the baseline and that of the product, and what the baseline says of each request. */
async function both(spec: Json): Promise<readonly [ExposedOutcome, ExposedOutcome, unknown, string[]]> {
  const [b, p] = [await measured(spec), await product(spec)];
  return [b.engineOutcome, b.outcome, p['outcome'], steps(b)];
}
/** The declared path with a change in the request of one step or part; null leaves it out. */
function but(spec: Json, stepId: string, change: Json | null): Json {
  const requests = spec['requests'] as { readonly stepId: string; readonly spec: Json }[];
  return { ...spec, requests: requests.flatMap((r) => (r.stepId !== stepId ? [r] : change === null ? [] : [{ ...r, spec: { ...r.spec, ...change } }])) };
}
const says = (key: string, value: string): Json => ({ declaredContext: [{ key, value: { state: 'present', value }, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } }] });
const FIRST: Assumption = { id: 's1', from: BOB, to: TARGET };
const RESOURCES = LAUNCHED.map((_r, i) => `s1.resource-${String(i + 1)}`);

describe('a launch in the baseline', () => {
  it('is asked for the role and for every resource, as in the product', async () => {
    expect(await both(launches(LAUNCHER, WORKER, APP))).toEqual(['VALIDATED', 'VALIDATED', 'VALIDATED', ['s1', ...RESOURCES, 's2'].map((s) => `${s} VALIDATED`)]);
    const [engine, outcome, p, all] = await both(launches(HALF, WORKER, APP));
    expect([engine, outcome, p]).toEqual(['REJECTED', 'REJECTED', 'REJECTED']);
    expect(all.filter((s) => !s.endsWith('VALIDATED'))).toEqual(['s1.resource-1 REJECTED']);
    // A role that may not be passed is refused, whoever can assume it.
    const refused = await both(launches(TARGET, CLOSED, APP));
    expect([refused.slice(0, 3), refused[3][0]]).toEqual([['REJECTED', 'REJECTED', 'REJECTED'], 's1 REJECTED']);
  });

  it('is unknown when the service is not known to assume the role, or a request is missing or says something else', async () => {
    const spec = launches(LAUNCHER, WORKER, APP);
    const cases: readonly (readonly [Json, string])[] = [
      [launches(LAUNCHER, CLOSED, APP), 's1 UNKNOWN service-trust-not-established'],
      [but(spec, 's1.resource-3', null), 's1.resource-3 UNKNOWN no-request'],
      [but(spec, 's1', says('iam:PassedToService', 'lambda.amazonaws.com')), 's1 UNKNOWN request-mismatch'],
      [but(spec, 's1.resource-2', { resourceArn: LAUNCHED[2] }), 's1.resource-2 UNKNOWN request-mismatch'],
      [but(spec, 's1.resource-2', says('aws:SourceIp', '192.0.2.1')), ''],
      [but(but(spec, 's1', says('aws:SourceIp', '192.0.2.2')), 's1.resource-2', says('aws:SourceIp', '192.0.2.1')), 's1.resource-2 UNKNOWN request-mismatch'],
    ];
    for (const [asked, said] of cases) {
      const [engine, outcome, p, all] = await both(asked);
      expect([said, engine, outcome, p, all.filter((s) => s.includes('UNKNOWN'))]).toEqual([said, ...Array<string>(3).fill(said === '' ? 'VALIDATED' : 'UNKNOWN'), said === '' ? [] : [said]]);
    }
  });
});

describe('the key of an object in the baseline', () => {
  const reads = (key: string, keyArn: string): Json => thenReads(chain(BOB, [FIRST]), `${BUCKET}/${key}`, { from: TARGET, session: sessionIn(TARGET, 's1'), keyArn });
  it('is asked for as in the product', async () => {
    for (const [key, keyArn, expected, said] of [
      ['open/a', KEY, 'VALIDATED', ['r1 VALIDATED', 'r1.decrypt VALIDATED']],
      ['open/a', OTHER_KEY, 'REJECTED', ['r1 VALIDATED', 'r1.decrypt REJECTED']],
      ['closed', KEY, 'REJECTED', ['r1 REJECTED', 'r1.decrypt VALIDATED']],
    ] as const) expect(await both(reads(key, keyArn))).toEqual([expected, expected, expected, ['s1 VALIDATED', ...said]]);
  });

  it('is unknown when the request for it is missing or is not that of Amazon S3', async () => {
    const spec = reads('open/a', KEY);
    const context = 'kms:EncryptionContext:aws:s3:arn';
    expect((await both(but(spec, 'r1.decrypt', says(context, BUCKET)))).slice(0, 3)).toEqual(['VALIDATED', 'VALIDATED', 'VALIDATED']);
    for (const [change, code] of [[null, 'no-request'], [says(context, 'arn:aws:s3:::data-2'), 'request-mismatch'], [{ network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' } }, 'request-mismatch']] as const) {
      expect(await both(but(spec, 'r1.decrypt', change))).toEqual(['UNKNOWN', 'UNKNOWN', 'UNKNOWN', ['s1 VALIDATED', 'r1 VALIDATED', `r1.decrypt UNKNOWN ${code}`]]);
    }
  });

  it('is in the region of the subnet that the reading leaves', async () => {
    const from = (region: string): Json => ({ network: { state: 'from-vpc-subnet', assumptionId: 'no-endpoint', subnetArn: `arn:aws:ec2:${region}:${MEMBER}:subnet/subnet-1` } });
    // Nothing of a network is in this evidence, so the way stays open.
    for (const [region, code] of [['eu-west-1', 'network-not-derived'], ['us-east-1', 'request-mismatch']] as const) {
      const [engine, outcome, p, all] = await both(but(reads('open/a', KEY), 'r1', from(region)));
      const said = all.find((s) => s.startsWith('r1 ')) ?? '';
      expect([engine, outcome, p, said.includes(code), said.includes('request-mismatch')], region).toEqual(['UNKNOWN', 'UNKNOWN', 'UNKNOWN', true, code === 'request-mismatch']);
    }
  });
});

describe('what a role assumption passes, in the baseline', () => {
  it('does not see what the session has from another step', async () => {
    // The second call passes another source identity than the one its session has: it can never be made.
    const spec = chain(BOB, [FIRST, { id: 's2', from: TARGET, to: MARKED, session: sessionIn(TARGET, 's1'), sourceIdentity: 'someone', beside: true }, { id: 's3', from: MARKED, to: HANDED, session: sessionIn(MARKED, 's2'), sourceIdentity: 'another', beside: true }]);
    expect((await both(spec)).slice(0, 3)).toEqual(['VALIDATED', 'VALIDATED', 'REJECTED']);
  });

  it('is asked for what a session hands on, when the path has a request for it', async () => {
    const third = (to: string, beside: boolean): Json => chain(BOB, [FIRST, { id: 's2', from: TARGET, to: MARKED, session: sessionIn(TARGET, 's1'), sourceIdentity: 'someone', beside: true }, { id: 's3', from: MARKED, to, session: sessionIn(MARKED, 's2'), beside }]);
    expect(await both(third(HANDED, true))).toEqual(['VALIDATED', 'VALIDATED', 'VALIDATED', ['s1', 's2', 's2.set-source-identity', 's3', 's3.set-source-identity'].map((s) => `${s} VALIDATED`)]);
    expect((await both(third(APP, true))).slice(0, 3)).toEqual(['REJECTED', 'REJECTED', 'REJECTED']);
    // That the session has a source identity comes from another step: without the request only the product knows.
    expect((await both(third(HANDED, false))).slice(0, 3)).toEqual(['VALIDATED', 'VALIDATED', 'UNKNOWN']);
  });

  const second = (to: string, over: Partial<Assumption> = {}): Json => chain(BOB, [FIRST, { id: 's2', from: TARGET, to, session: sessionIn(TARGET, 's1'), sourceIdentity: 'someone', beside: true, ...over }]);
  it('needs the permission in a policy of the caller and in the trust policy, as in the product', async () => {
    expect(await both(second(MARKED))).toEqual(['VALIDATED', 'VALIDATED', 'VALIDATED', ['s1 VALIDATED', 's2 VALIDATED', 's2.set-source-identity VALIDATED']]);
    const [engine, outcome, p, all] = await both(second(UNMARKED));
    expect([engine, outcome]).toEqual([p, p]);
    expect(all.at(-1)).not.toContain('VALIDATED');
    expect(await both(second(DIRECT))).toEqual(['UNKNOWN', 'UNKNOWN', 'UNKNOWN', ['s1 VALIDATED', 's2 VALIDATED', 's2.set-source-identity UNKNOWN permission-in-one-policy']]);
    expect((await both(but(second(MARKED), 's2.set-source-identity', { action: 'sts:AssumeRole' })))).toEqual(['UNKNOWN', 'UNKNOWN', 'UNKNOWN', ['s1 VALIDATED', 's2 VALIDATED', 's2.set-source-identity UNKNOWN request-mismatch']]);
    expect(await both(second(MARKED, { beside: false }))).toEqual(['UNKNOWN', 'UNKNOWN', 'UNKNOWN', ['s1 VALIDATED', 's2 VALIDATED', 's2.set-source-identity UNKNOWN no-request']]);
  });

  it('may declare the source identity in both requests', async () => {
    const declared = says('sts:SourceIdentity', 'someone');
    const spec = but(but(second(MARKED), 's2', declared), 's2.set-source-identity', declared);
    expect((await both(spec)).slice(0, 3)).toEqual(['VALIDATED', 'VALIDATED', 'VALIDATED']);
  });

  it('is asked for tags too, and for what only the path has a request for', async () => {
    const tagged = (needed: boolean, to: string): Json => {
      const spec = chain(BOB, [FIRST, { id: 's2', from: TARGET, to, session: sessionIn(TARGET, 's1'), ...(needed ? { sessionTags: ['team'] } : {}) }]);
      const requests = spec['requests'] as { readonly spec: Json }[];
      return { ...spec, requests: [...requests, { ...requests[1], stepId: 's2.tag-session', spec: { ...requests[1]?.spec, requestId: 'req-tag', action: 'sts:TagSession' } }] };
    };
    expect(steps(await measured(tagged(true, MARKED)))).toEqual(['s1 VALIDATED', 's2 VALIDATED', 's2.tag-session VALIDATED']);
    // Whether tags that a session hands on need it is not documented: a denial of it says nothing.
    const [certain, open] = [steps(await measured(tagged(true, UNMARKED))).at(-1), steps(await measured(tagged(false, UNMARKED))).at(-1)];
    expect([certain?.split(' ')[1], open]).toEqual(['REJECTED', 's2.tag-session UNKNOWN permission-not-documented']);
  });
});

describe('a change of a policy in the baseline', () => {
  /** A role attaches a policy to itself, and then uses it. */
  function changes(policyArn: string): Json {
    const session = sessionIn(CHANGER, 's2');
    const spec = chain(BOB, [FIRST, { id: 's2', from: TARGET, to: CHANGER, session: sessionIn(TARGET, 's1') }, { id: 'o1', from: CHANGER, to: CHANGER, session }, { id: 's3', from: CHANGER, to: APP, session }]);
    const candidate = spec['candidate'] as Json;
    const [parameters, operation] = [{ PolicyArn: policyArn }, 'iam:AttachRolePolicy'];
    return but({
      ...spec,
      steps: (spec['steps'] as Json[]).map((s) => (s['stepId'] === 'o1' ? { kind: 'operation', stepId: 'o1', operation, targetArn: CHANGER, parameters } : s)),
      candidate: { ...candidate, transitions: (candidate['transitions'] as Json[]).map((t) => (t['step'] === 3 ? { ...t, family: 'modify-iam-policy', parameters: [{ name: 'PolicyArn', value: policyArn }] } : t)), domain: { accountIds: [MEMBER], regions: [], services: ['iam', 'sts'] } },
    }, 'o1', { action: operation });
  }
  it('is asked like any step, and the next step does not see it', async () => {
    expect(await both(changes(POLICY))).toEqual(['REJECTED', 'REJECTED', 'VALIDATED', ['s1 VALIDATED', 's2 VALIDATED', 'o1 VALIDATED', 's3 REJECTED']]);
    expect(await both(but(changes(POLICY), 'o1', says('iam:PolicyARN', `${POLICY}-2`)))).toMatchObject(['REJECTED', 'REJECTED', 'UNKNOWN', ['s1 VALIDATED', 's2 VALIDATED', 'o1 UNKNOWN request-mismatch', 's3 REJECTED']]);
  });
});
