// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A step that launches an instance with a role, after which the credentials
 * of the instance act. The step needs `iam:PassRole` on the role and
 * `ec2:RunInstances` on every resource, and a role that Amazon EC2 can
 * assume. The engine and each verifier are asked alone, and a claim that
 * leaves out one of these has to fail or to stay open. Synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { INITIAL_SESSION, LAUNCHED_SESSION_NAME, LONG_TERM_CAPABILITY, LaunchInstanceStep, SESSION_CAPABILITY, type CandidatePath, type HistoryClassification, type InitialSession, type RequestSpec, type TransitionHistoryRecord } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { bindPath, checkTransitionHistory, classifyHistory, fragmentProfile, fragmentProfileDigest, recordTransitionHistory } from '../../src/validation/index.js';
import { trustsService } from '../../src/validation/service-trust.js';
import { EvidenceView } from '../../src/verification/evidence-view.js';
import { verifyHistoryClassification, verifyPathBinding, verifyTransitionHistoryRecord } from '../../src/verification/index.js';
import { policySet } from '../../src/verification/reconstruct.js';
import { CTX, assumeStep, historyDoc, opClaim, opStep } from '../validation/history-world.js';
import { APP, BOB } from '../validation/operation-world.js';
import { MEMBER } from '../validation/world.js';
import { LAUNCHED, PROFILE, historyCase, type HistoryCase, type HistoryInput } from './history-classification-world.js';
import { CALLER, TARGET, allow, assumed, deny, doc, environment, inOrganization, trusts } from './request-world.js';

vi.setConfig({ testTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(() => evaluator.dispose());

const ec2 = (resource: string, region = 'eu-west-1', account = MEMBER): string => `arn:aws:ec2:${region}:${account}:${resource}`;
const swap = (from: string, to: string): string[] => LAUNCHED.map((r) => (r === from ? to : r));
const without = (type: string): string[] => LAUNCHED.filter((r) => !r.includes(`:${type}/`));

describe('the contract of a launch', () => {
  const parses = (over: object): boolean => LaunchInstanceStep.safeParse({ kind: 'launch-instance', stepId: 'l1', actor: { identityId: BOB, session: null }, target: { identityId: APP }, instanceProfile: PROFILE, resources: LAUNCHED, ...over }).success;
  it('takes the resources that AWS requires, and those a launch can add', () => {
    expect(parses({})).toBe(true);
    expect(parses({ resources: [...LAUNCHED, ec2('key-pair/ops'), ec2('security-group/sg-2'), ec2('capacity-reservation/cr-1'), ec2('placement-group/pg'), 'arn:aws:ec2:eu-west-1::snapshot/snap-1'] })).toBe(true);
    expect(parses({ resources: swap(ec2('network-interface/*'), ec2('network-interface/eni-1')) })).toBe(true);
  });
  it.each<[string, object]>([
    ...['image', 'instance', 'network-interface', 'security-group', 'subnet', 'volume'].map((t): [string, object] => [`a launch without ${t}`, { resources: [...without(t), ec2('key-pair/ops')] }]),
    ['a resource named twice', { resources: [...LAUNCHED, LAUNCHED[0]] }],
    ['two images', { resources: [...LAUNCHED, 'arn:aws:ec2:eu-west-1::image/ami-2'] }],
    ['two regions', { resources: swap(ec2('volume/*'), ec2('volume/*', 'eu-west-2')) }],
    ['another partition', { resources: LAUNCHED.map((r) => r.replace('arn:aws:', 'arn:aws-us-gov:')) }],
    ['an instance that is there', { resources: swap(ec2('instance/*'), ec2('instance/i-0123456789abcdef0')) }],
    ['an instance beside a new one', { resources: [...LAUNCHED, ec2('instance/i-0123456789abcdef0')] }],
    ['an instance of another account than the profile', { resources: swap(ec2('instance/*'), ec2('instance/*', 'eu-west-1', '222222222222')) }],
    ['a launch template', { resources: [...LAUNCHED, ec2('launch-template/lt-1')] }],
    ['a spot request', { resources: [...LAUNCHED, ec2('spot-instances-request/*')] }],
    ['a pattern', { resources: [...LAUNCHED, ec2('key-pair/op*')] }],
    ['a profile that is a role', { instanceProfile: { ...PROFILE, arn: CALLER } }],
    ['a profile nobody answers for', { instanceProfile: { arn: PROFILE.arn } }],
    ['more than it says', { tags: [] }],
  ])('refuses %s', (_name, over) => {
    expect(parses(over)).toBe(false);
  });
});

describe('the check of a history with a launch', () => {
  const actor = { identityId: BOB, session: null };
  const launch = (over: object = {}): object => ({ kind: 'launch-instance', stepId: 'l1', actor, target: { identityId: APP }, instanceProfile: PROFILE, resources: LAUNCHED, ...over });
  const AFTER = { identityId: APP, session: 'l1' };
  const says = (h: unknown): unknown => {
    const r = checkTransitionHistory(h, CTX);
    return r.ok ? r.value.outcome : [...new Set(r.issues.map((i) => i.code))].join();
  };
  const verified = (h: unknown, record: unknown): string => verifyTransitionHistoryRecord({ record, history: h, context: CTX }).status;
  const reseal = (record: TransitionHistoryRecord, edit: (principal: Record<string, unknown>) => void): unknown => {
    const r = structuredClone(record) as unknown as { recordDigest?: string; conclusion: { steps: { kind: string; principal: Record<string, unknown> }[]; final: { principal: Record<string, unknown> } } };
    for (const s of r.conclusion.steps) if (s.kind === 'launch-instance') edit(s.principal);
    edit(r.conclusion.final.principal);
    delete r.recordDigest;
    const d = canonicalDigest(r);
    return { ...r, recordDigest: d.ok ? d.value : '' };
  };

  it.each<[string, unknown[], string]>([
    ['it is the last step', [launch()], 'consistent'],
    ['the instance acts next', [launch(), opStep('o1', AFTER, opClaim(1))], 'consistent'],
    ['the caller goes on as itself', [launch(), assumeStep('s1', actor)], 'actor-mismatch'],
    ['the role acts without its session', [launch(), opStep('o1', { identityId: APP, session: null }, opClaim(1))], 'actor-mismatch'],
    ['it passes a user', [launch({ target: { identityId: BOB } })], 'target-invalid'],
    ['another acts', [launch({ actor: AFTER })], 'actor-mismatch'],
    ['two steps have its name', [launch(), assumeStep('l1', AFTER)], 'duplicate-step'],
    ['it has the name of an earlier step', [launch(), launch({ actor: AFTER })], 'duplicate-step'],
    ['it is not a whole one', [launch({ resources: without('subnet') })], 'malformed'],
  ])('when %s', (_name, steps, expected) => {
    const h = historyDoc(steps);
    expect(says(h)).toBe(expected);
    expect(verified(h, recordTransitionHistory(h, CTX))).toBe('VERIFIED');
  });

  it('nothing of the caller goes with the instance', () => {
    const session: InitialSession = { origin: { kind: 'assume-role' }, sessionName: 'at-work', sourceIdentity: 'alice', transitiveTagKeys: ['team'], sessionPolicy: true };
    const at = { identityId: APP, session: INITIAL_SESSION };
    // After a role assumption another source identity, a tag of that key and the session policy would each stop the next step.
    const h = historyDoc([launch({ actor: at }), assumeStep('s1', AFTER, { sourceIdentity: 'carol', sessionTags: ['team'] })], APP, { initial: { identityId: APP, session } });
    const record = recordTransitionHistory(h, CTX);
    const bare = { identityId: APP, session: 'l1', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false };
    expect(record.conclusion).toMatchObject({ outcome: 'consistent', undischarged: ['authorization', 'call-succeeds'], steps: [{ kind: 'launch-instance', principal: bare }, { kind: 'assume-role', chained: true }] });
    expect(verified(h, record)).toBe('VERIFIED');
    const last = historyDoc([launch({ actor: at })], APP, { initial: { identityId: APP, session } });
    const own = recordTransitionHistory(last, CTX);
    expect(verified(last, own)).toBe('VERIFIED');
    for (const forged of [{ sourceIdentity: 'alice' }, { transitiveTagKeys: ['team'] }, { sessionPolicy: true }, { session: null }]) expect([forged, verified(last, reseal(own, (p) => Object.assign(p, forged)))]).toEqual([forged, 'FAILED']);
  });
});

const PROFILE_DIGEST = fragmentProfileDigest(fragmentProfile());
const EC2 = { Service: 'ec2.amazonaws.com' };
const ROOT = { AWS: `arn:aws:iam::${MEMBER}:root` };
const trusting = (Principal: unknown = EC2, over: object = {}): object => ({ Effect: 'Allow', Principal, Action: 'sts:AssumeRole', ...over });
const pass = (Condition?: object): object => allow(Condition, { Action: 'iam:PassRole' });
const run = (Condition?: object): object => allow(Condition, { Action: 'ec2:RunInstances', Resource: '*' });
const held: InitialSession = { origin: { kind: 'assume-role' }, sessionName: 'at-work', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false };
/** A session of `app` launches an instance with `target`. */
const base: HistoryCase = { begins: held, launch: {}, inline: { ask: doc(pass(), run()) }, trust: doc(trusting()) };
const PARTS = LAUNCHED.map((_r, i) => `s2.resource-${String(i + 1)}`);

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
const outcome = async (c: HistoryCase): Promise<unknown[]> => {
  const { input, claim } = await classify(c);
  const v = await verify(claim, input);
  return [v.status, v.outcome, claim.decidedBy];
};
const reasons = (claim: HistoryClassification): string[] => claim.positions.flatMap((p) => p.reasons.map((r) => `${p.stepId} ${r.code}`));
/** The claim of another case, presented for this one. */
const borrowed = async (from: HistoryCase, to: HistoryCase) => {
  const [donor, own] = [await classify(from), await classify(to)];
  return verify({ ...structuredClone(donor.claim), binding: own.claim.binding }, own.input);
};

describe('the requests of a launch', () => {
  it('are one for the role and one for each resource, and all have to be allowed', async () => {
    const { input, claim } = await classify(base);
    expect(claim.positions.map((p) => [p.stepId, p.kind])).toEqual([['s2', 'launch-instance'], ...PARTS.map((id) => [id, 'part'])]);
    const v = await verify(claim, input);
    expect([v.status, v.outcome]).toEqual(['VERIFIED', 'VALIDATED']);
  });

  it.each<[string, Partial<HistoryCase>, string, string | null]>([
    ['the role cannot be passed', { inline: { ask: doc(run()) } }, 'REJECTED', 's2'],
    ['the role can be passed to another service only', { inline: { ask: doc(pass({ StringEquals: { 'iam:PassedToService': 'lambda.amazonaws.com' } }), run()) }, requests: { s2: { declaredContext: [assumed('iam:PassedToService', 'ec2.amazonaws.com')] } } }, 'REJECTED', 's2'],
    ['nothing can be launched', { inline: { ask: doc(pass()) } }, 'REJECTED', PARTS[0] ?? ''],
    ['one resource is denied', { inline: { ask: doc(pass(), run(), deny(undefined, { Action: 'ec2:RunInstances', Resource: ec2('subnet/*') })) } }, 'REJECTED', PARTS[3] ?? ''],
    ['one resource has no request', { requests: { [PARTS[4] ?? '']: null } }, 'UNKNOWN', null],
    ['the role has no request', { requests: { s2: null } }, 'UNKNOWN', null],
  ])('when %s', async (_name, change, expected, by) => {
    expect(await outcome({ ...base, ...change })).toEqual(['VERIFIED', expected, by]);
  });

  it('refuses a request for a resource the launch does not have', async () => {
    const input = historyCase({ ...base, launch: {} }, evaluator);
    const [first] = input.requests as { stepId: string }[];
    const r = await classifyHistory({ ...input, requests: [...input.requests, { ...first, stepId: 's2.resource-7' }] });
    expect(r.ok ? [] : r.issues).toEqual(['requests: the history has no step s2.resource-7']);
  });

  const NOT_THE_ACT = 'the request is not the act of the step';
  const NOT_ONE_CALL = 'the requests of the step are not about one call';
  const [INSTANCE, , VOLUME, , GROUP, LAST] = PARTS as [string, string, string, string, string, string];
  const at = (id: string, ...declaredContext: RequestSpec['declaredContext']): NonNullable<HistoryCase['requests']> => ({ [id]: { declaredContext } });
  it.each<[string, Partial<HistoryCase>, string, string | null]>([
    ['the service that gets the role', { requests: at('s2', assumed('iam:PassedToService', 'ec2.amazonaws.com')) }, 's2', null],
    ['another service', { requests: at('s2', assumed('iam:PassedToService', 'lambda.amazonaws.com')) }, 's2', NOT_THE_ACT],
    ['no service', { requests: at('s2', assumed('iam:PassedToService', null)) }, 's2', NOT_THE_ACT],
    ['a service that varies', { requests: at('s2', environment('iam:PassedToService')) }, 's2', NOT_THE_ACT],
    ['a domain of services', { domains: { s2: [{ key: 'iam:PassedToService', valued: 'single', absent: false, empty: false, values: ['ec2.amazonaws.com'], assumptionId: 'd' }] } }, 's2', NOT_THE_ACT],
    ['its instance profile', { requests: at(INSTANCE, assumed('ec2:InstanceProfile', PROFILE.arn)) }, INSTANCE, null],
    ['another instance profile', { requests: at(INSTANCE, assumed('ec2:InstanceProfile', `${PROFILE.arn}-2`)) }, INSTANCE, NOT_THE_ACT],
    ['a launch template', { requests: at(INSTANCE, assumed('ec2:LaunchTemplate', ec2('launch-template/lt-1'))) }, INSTANCE, NOT_THE_ACT],
    ['no launch template', { requests: at(INSTANCE, assumed('ec2:LaunchTemplate', null)) }, INSTANCE, null],
    ['no tag', { requests: at(INSTANCE, assumed('aws:RequestTag/team', null), assumed('aws:TagKeys', null)) }, INSTANCE, null],
    ['a tag', { requests: at(INSTANCE, assumed('aws:RequestTag/team', 'x')) }, INSTANCE, NOT_THE_ACT],
    ['the key of a tag', { requests: at(INSTANCE, assumed('aws:TagKeys', ['team'])) }, INSTANCE, NOT_THE_ACT],
    ['a tag that varies', { requests: at(INSTANCE, environment('aws:RequestTag/team')) }, INSTANCE, NOT_THE_ACT],
    ['another resource', { requests: { [VOLUME]: { resourceArn: ec2('volume/*', 'eu-west-2') } } }, VOLUME, NOT_THE_ACT],
    ['the caller without its session', { requests: { [VOLUME]: { principalArn: CALLER } } }, VOLUME, NOT_THE_ACT],
    ['another network', { requests: { [LAST]: { network: { state: 'unknown' } } } }, LAST, NOT_ONE_CALL],
    ['one zone in two requests', { requests: { ...at(INSTANCE, assumed('ec2:AvailabilityZone', 'eu-west-1a')), ...at(VOLUME, assumed('ec2:AvailabilityZone', 'eu-west-1a')) } }, VOLUME, null],
    ['two zones', { requests: { ...at(INSTANCE, assumed('ec2:AvailabilityZone', 'eu-west-1a')), ...at(VOLUME, assumed('ec2:AvailabilityZone', 'eu-west-1b')) } }, VOLUME, NOT_ONE_CALL],
    ['two ids of a zone', { requests: { ...at(INSTANCE, assumed('ec2:AvailabilityZoneId', 'euw1-az1')), ...at(VOLUME, assumed('ec2:AvailabilityZoneId', 'euw1-az2')) } }, VOLUME, NOT_ONE_CALL],
    ['one id of a zone', { requests: { ...at(INSTANCE, assumed('ec2:AvailabilityZoneId', 'euw1-az1')), ...at(VOLUME, assumed('ec2:AvailabilityZoneId', 'euw1-az1')) } }, VOLUME, null],
    ['two addresses', { requests: { ...at(INSTANCE, assumed('aws:SourceIp', '203.0.113.1')), ...at(GROUP, assumed('aws:SourceIp', '203.0.113.2')) } }, GROUP, NOT_ONE_CALL],
    ['tags of two resources under the name of every service', { requests: { ...at(PARTS[3] ?? '', assumed('aws:ResourceTag/team', 'a')), ...at(GROUP, assumed('aws:ResourceTag/team', 'b')) } }, GROUP, null],
    ['tags of two resources', { requests: { ...at(PARTS[3] ?? '', assumed('ec2:ResourceTag/team', 'a')), ...at(GROUP, assumed('ec2:ResourceTag/team', 'b')) } }, GROUP, null],
  ])('that say %s', async (_name, change, id, detail) => {
    const { input, claim } = await classify({ ...base, ...change });
    expect(reasons(claim)).toEqual(detail === null ? [] : [`${id} request-mismatch`]);
    const v = await verify(claim, input);
    expect([v.status, v.outcome]).toEqual(['VERIFIED', detail === null ? 'VALIDATED' : 'UNKNOWN']);
    if (detail === null) return;
    const f = await borrowed(base, { ...base, ...change });
    expect([f.status, f.positions.find((p) => p.stepId === id)?.detail]).toEqual(['FAILED', detail]);
  });

  /** The launch as the first act of the role `app` with credentials of its own: the history contract begins with a user, and then the evidence about its groups would be needed. */
  const longTerm = (c: HistoryCase): HistoryInput => {
    const input = historyCase(c, evaluator);
    const { identityId } = input.history.initial;
    return {
      ...input,
      history: { ...input.history, initial: { identityId }, steps: input.history.steps.map((step) => ({ ...(step as object), actor: { identityId, session: null } })) },
      requests: (input.requests as { spec: RequestSpec }[]).map((r) => ({ ...r, spec: { ...r.spec, principalArn: CALLER, sessionPolicy: { state: 'unknown' } } })),
    };
  };
  it.each([['aws:MultiFactorAuthPresent', 'true'], ['aws:MultiFactorAuthAge', '10'], ['aws:TokenIssueTime', '2026-12-01T00:00:00Z']])('of long-term credentials cannot say %s', async (key, value) => {
    const [plain, said] = [longTerm(base), longTerm({ ...base, requests: at(INSTANCE, assumed(key, value)) })];
    const [own, open] = [await classifyHistory(plain), await classifyHistory(said)];
    if (!own.ok || !open.ok) throw new Error('refused');
    expect((await verify(own.value, plain)).outcome).toBe('VALIDATED');
    expect(reasons(open.value)).toEqual([`${INSTANCE} request-mismatch`]);
    const f = await verify({ ...structuredClone(own.value), binding: open.value.binding }, said);
    expect([f.status, f.positions[1]?.detail]).toEqual(['FAILED', NOT_THE_ACT]);
  });
  it('of a session can say only that there is no second factor', async () => {
    for (const [value, expected] of [['false', 'VALIDATED'], [null, 'VALIDATED'], ['true', 'UNKNOWN']] as const) expect(await outcome({ ...base, requests: at(INSTANCE, assumed('aws:MultiFactorAuthPresent', value)) })).toEqual(['VERIFIED', expected, null]);
  });
});

describe('the trust policy of the role of a launch', () => {
  // For each document: whether it lets the service assume the role in every request.
  const TABLE: [string, object, boolean][] = [
    ['names the service', doc(trusting()), true],
    ['names it in a list', doc(trusting({ Service: ['lambda.amazonaws.com', 'ec2.amazonaws.com'], ...ROOT }, { Action: ['sts:TagSession', 'sts:assumerole'] })), true],
    ['allows by a pattern', doc(trusting(EC2, { Action: 'sts:Assume*e' })), true],
    ['names another service', doc(trusting({ Service: 'lambda.amazonaws.com' })), false],
    ['names the account', doc(trusting(ROOT)), false],
    ['names everyone', doc(trusting('*')), false],
    ['allows another call', doc(trusting(EC2, { Action: 'sts:TagSession' })), false],
    ['allows a longer name', doc(trusting(EC2, { Action: 'sts:AssumeRole?' })), false],
    ...([['*role', true], ['*s:*s?me*e', true], ['?ts:assumerole', true], ['sts:assumerole**', true], ['**', true], ['*s*s*s*s*', true], ['*s*s*s*s*s*', false], ['sts:assume*x', false], ['sts:assumerol', false], ['ts:assumerole', false], ['*??:assumerole', true], ['*sts:assumerole?', false], ['*:*:*', false]] as const).map(([Action, open]) => [`allows ${Action}`, doc(trusting(EC2, { Action })), open] as const),
    ['has a condition', doc(trusting(EC2, { Condition: { StringEquals: { 'aws:SourceAccount': MEMBER } } })), false],
    ['allows all calls but one', doc(trusting(EC2, { Action: undefined, NotAction: 'sts:TagSession' })), false],
    ['denies the service', doc(trusting(), trusting(EC2, { Effect: 'Deny' })), false],
    ['denies the service in capitals', doc(trusting(), trusting({ Service: 'EC2.amazonaws.com' }, { Effect: 'Deny' })), false],
    ['denies everyone', doc(trusting(), trusting('*', { Effect: 'Deny' })), false],
    ['denies everyone, in the other form', doc(trusting(), trusting({ AWS: '*' }, { Effect: 'Deny' })), false],
    ['may deny the service', doc(trusting(), trusting(EC2, { Effect: 'Deny', Condition: { Bool: { 'aws:SecureTransport': 'false' } } })), false],
    ['denies all calls but one', doc(trusting(), trusting(EC2, { Effect: 'Deny', Action: undefined, NotAction: 'sts:TagSession' })), false],
    ['denies the service another call', doc(trusting(), trusting(EC2, { Effect: 'Deny', Action: 'sts:TagSession' })), true],
    ['denies another service', doc(trusting(), trusting({ Service: 'lambda.amazonaws.com' }, { Effect: 'Deny' })), true],
    ['denies a role', doc(trusting(), trusting({ AWS: CALLER }, { Effect: 'Deny' })), true],
  ].map(([name, document, open]) => [name as string, JSON.parse(JSON.stringify(document)) as object, open as boolean]);

  it.each(TABLE)('that %s', async (_name, trust, opens) => {
    expect(trustsService(trust)).toBe(opens);
    const { input, claim } = await classify({ ...base, trust });
    expect(reasons(claim)).toEqual(opens ? [] : ['s2 service-trust-not-established']);
    const v = await verify(claim, input);
    expect([v.status, v.outcome]).toEqual(['VERIFIED', opens ? 'VALIDATED' : 'UNKNOWN']);
    if (opens) return;
    const f = await borrowed(base, { ...base, trust });
    expect([f.outcome, f.positions[0]?.status]).toEqual(['UNKNOWN', 'INCONCLUSIVE']);
    expect(f.positions[0]?.detail).toContain('that the service can assume the role is not established');
  });

  it.each([[null], [[]], ['x'], [{}], [{ Statement: 'x' }], [{ Statement: [trusting(), null] }], [{ Statement: [trusting(), { ...trusting(), Effect: 'Maybe' }] }], [{ Statement: [trusting(), trusting({ Service: 7 }, { Effect: 'Deny' })] }]])('is not read into %j', (document) => {
    expect(trustsService(document)).toBe(false);
  });

  it('is read in a short time, whatever its wildcards', async () => {
    // Read with a regular expression this takes some ten seconds for each of the two, and four times as long for every two wildcards more.
    const trust = doc(trusting(), trusting(EC2, { Effect: 'Deny', Action: `s${'*'.repeat(18)}x` }));
    const began = performance.now();
    expect(trustsService(trust)).toBe(true);
    expect(performance.now() - began).toBeLessThan(2000);
    const { input, claim } = await classify({ ...base, trust });
    const asked = performance.now();
    expect((await verify(claim, input)).outcome).toBe('VALIDATED');
    expect(performance.now() - asked).toBeLessThan(5000);
  });

  it('is not enough with a resource control policy of the customer', async () => {
    const other = doc({ Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: '*' });
    expect(await outcome({ ...base, world: inOrganization() })).toEqual(['VERIFIED', 'VALIDATED', null]);
    const c: HistoryCase = { ...base, world: inOrganization({}, { 'p-rcpextra00': other }) };
    const { claim } = await classify(c);
    expect(reasons(claim)).toEqual(['s2 service-trust-not-established']);
    expect(await outcome(c)).toEqual(['VERIFIED', 'UNKNOWN', null]);
    const f = await borrowed({ ...base, world: inOrganization() }, c);
    expect([f.outcome, f.positions[0]?.status]).toEqual(['UNKNOWN', 'INCONCLUSIVE']);
    expect(f.positions[0]?.detail).toContain('resource control policy');
  });

  it('is needed when passing the role depends on the context', async () => {
    const tls = 'aws:SecureTransport';
    const c = (trust: object): HistoryCase => ({ ...base, trust, inline: { ask: doc(pass({ Bool: { [tls]: 'true' } }), run()) }, requests: { s2: { declaredContext: [environment(tls)] }, ...Object.fromEntries(PARTS.map((id) => [id, { declaredContext: [environment(tls)] }])) } });
    expect(await outcome(c(doc(trusting())))).toEqual(['VERIFIED', 'CONDITIONAL', 's2']);
    const other = c(doc(trusting({ Service: 'lambda.amazonaws.com' })));
    expect(reasons((await classify(other)).claim)).toEqual(['s2 service-trust-not-established']);
    expect(await outcome(other)).toEqual(['VERIFIED', 'UNKNOWN', null]);
    const f = await borrowed(c(doc(trusting())), other);
    expect([f.outcome, f.positions[0]?.status]).toEqual(['UNKNOWN', 'INCONCLUSIVE']);
    expect(f.positions[0]?.detail).toContain('that the service can assume the role is not established');
  });

  it('is not needed for a denial', async () => {
    expect(await outcome({ ...base, trust: doc(trusting(ROOT)), inline: { ask: doc(run()) } })).toEqual(['VERIFIED', 'REJECTED', 's2']);
  });
});

describe('the credentials of the instance', () => {
  const LAUNCHED_ARN = `arn:aws:sts::${MEMBER}:assumed-role/target/${LAUNCHED_SESSION_NAME}`;
  /** The instance assumes `app` again. */
  const next = (over: Partial<HistoryCase> = {}): HistoryCase => ({ ...base, returns: true, ...over });
  const declares = (...declaredContext: RequestSpec['declaredContext']): Partial<HistoryCase> => ({ requests: { s3: { declaredContext } } });

  const exposed = async (c: HistoryCase): Promise<unknown[]> => (await outcome(c)).slice(0, 2);

  it('act next, with the policies of its role', async () => {
    const { claim, input } = await classify(next());
    expect((input.requests as { stepId: string; spec: RequestSpec }[]).find((r) => r.stepId === 's3')?.spec.principalArn).toBe(LAUNCHED_ARN);
    expect(claim.positions.at(-1)?.stepId).toBe('s3');
    expect(await exposed(next())).toEqual(['VERIFIED', 'VALIDATED']);
    expect(await exposed(next({ back: { StringEquals: { 'aws:PrincipalTag/team': 'x' } } }))).toEqual(['VERIFIED', 'UNKNOWN']);
    expect(await exposed(next({ requests: { s3: { principalArn: APP_SESSION } } }))).toEqual(['VERIFIED', 'UNKNOWN']);
  });
  const APP_SESSION = `arn:aws:sts::${MEMBER}:assumed-role/app/at-work`;

  it('have a name that nobody knows yet', async () => {
    for (const [value, more] of [[`AROAEXAMPLEEXAMPLE02:${LAUNCHED_SESSION_NAME}`, {}], ['AROAEXAMPLEEXAMPLE02:other', {}], [`AROAEXAMPLEEXAMPLE02:${LAUNCHED_SESSION_NAME}`, declares(assumed('aws:userid', `AROAEXAMPLEEXAMPLE02:${LAUNCHED_SESSION_NAME}`))], ['AROAEXAMPLEEXAMPLE02:x', declares(environment('aws:userid'))]] as const) {
      expect([value, await exposed(next({ back: { StringEquals: { 'aws:userid': value } }, ...more }))]).toEqual([value, ['VERIFIED', 'UNKNOWN']]);
      expect([value, await exposed(next({ back: { StringNotEquals: { 'aws:userid': value } }, ...more }))]).toEqual([value, ['VERIFIED', 'UNKNOWN']]);
    }
    // The ARN of the instance has the same id.
    const arn = ec2('instance/i-0123456789abcdef0');
    expect(await exposed(next({ back: { ArnEquals: { 'ec2:SourceInstanceArn': arn } } }))).toEqual(['VERIFIED', 'UNKNOWN']);
  });

  it.each<[string, Partial<HistoryCase>, boolean]>([
    ['the ARN of an instance', declares(assumed('ec2:SourceInstanceArn', ec2('instance/i-0123456789abcdef0'))), false],
    ['the ARN with the name of the model', declares(assumed('ec2:SourceInstanceArn', ec2(`instance/${LAUNCHED_SESSION_NAME}`))), false],
    ['no ARN', declares(assumed('ec2:SourceInstanceArn', null)), false],
    ['an ARN that varies', declares(environment('ec2:SourceInstanceArn')), false],
    ['ARNs of a domain', { domains: { s3: [{ key: 'ec2:SourceInstanceArn', valued: 'single', absent: false, empty: false, values: [ec2('instance/i-0123456789abcdef0')], assumptionId: 'd' }] } }, false],
    ['a source identity', declares(assumed('aws:SourceIdentity', 'alice')), false],
    ['a second factor', declares(assumed('aws:MultiFactorAuthPresent', 'true')), false],
    ['the age of a second factor', declares(assumed('aws:MultiFactorAuthAge', '10')), false],
    ['a third metadata service', declares(assumed('ec2:RoleDelivery', '3.0')), false],
    ['a function', declares(assumed('lambda:SourceFunctionArn', 'x')), false],
    ['a job', declares(assumed('glue:RoleAssumedBy', 'x')), false],
    ['a sign-in', declares(assumed('accounts.google.com:sub', 'x')), false],
    ['a service that calls', declares(assumed('aws:ViaAWSService', 'true')), false],
    ['the resource of a service that calls', declares(assumed('aws:SourceArn', 'x')), false],
    ['no second factor', declares(assumed('aws:MultiFactorAuthPresent', 'false')), true],
    ['the second metadata service', declares(assumed('ec2:RoleDelivery', '2.0')), true],
    ['its network', declares(assumed('aws:Ec2InstanceSourceVpc', 'vpc-1')), true],
  ])('and %s', async (_name, change, possible) => {
    const { input, claim } = await classify(next(change));
    expect(reasons(claim)).toEqual(possible ? [] : ['s3 request-mismatch']);
    expect((await verify(claim, input)).outcome).toBe(possible ? 'VALIDATED' : 'UNKNOWN');
    if (possible) return;
    const f = await borrowed(next(), next(change));
    expect([f.status, f.positions.at(-1)?.detail]).toEqual(['FAILED', 'the request is not the act of the step']);
  });

  it('are given when the launch is called', async () => {
    const [early, late] = ['2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z'];
    // Each request of the launch says the time of the call, and one is enough.
    for (const id of ['s2', ...PARTS]) {
      const c = (key: string, value: string): HistoryCase => next({ requests: { [id]: { declaredContext: [assumed('aws:CurrentTime', late)] }, s3: { declaredContext: [assumed(key, value)] } } });
      expect([id, await exposed(c('aws:TokenIssueTime', late)), await exposed(c('aws:CurrentTime', late))]).toEqual([id, ['VERIFIED', 'VALIDATED'], ['VERIFIED', 'VALIDATED']]);
      for (const [key, detail] of [['aws:TokenIssueTime', 'the credentials of the request cannot be issued at that time'], ['aws:CurrentTime', 'the request cannot come after one of an earlier step']] as const) {
        expect([id, key, reasons((await classify(c(key, early))).claim)]).toEqual([id, key, ['s3 request-mismatch']]);
        const f = await borrowed(next(), c(key, early));
        expect([id, key, f.status, f.positions.at(-1)?.detail]).toEqual([id, key, 'FAILED', detail]);
      }
    }
  });

  it('are not those of the caller of the launch', async () => {
    // The first instance has another ARN than the one it launches, and the launch leaves its name behind.
    const own = ec2('instance/i-0123456789abcdef0');
    const first: InitialSession = { ...held, origin: { kind: 'ec2-instance', instanceArn: own }, sessionName: 'i-0123456789abcdef0' };
    const said = [assumed('ec2:SourceInstanceArn', own)];
    expect(await outcome(next({ begins: first, requests: { s2: { declaredContext: said } } }))).toEqual(['VERIFIED', 'VALIDATED', null]);
    const c = next({ begins: first, requests: { s3: { declaredContext: said } } });
    expect(reasons((await classify(c)).claim)).toEqual(['s3 request-mismatch']);
    expect((await borrowed(next({ begins: first }), c)).status).toBe('FAILED');
  });

  const session = (name: string): string => `arn:aws:sts::${MEMBER}:assumed-role/target/${name}`;
  it.each<[string, object[], string]>([
    ['denies one session of the role', [trusts(), { Effect: 'Deny', Principal: { AWS: session('i-0123456789abcdef0') }, Action: 'sts:AssumeRole' }], 'UNKNOWN'],
    ['allows one session of the role', [trusts(), { Effect: 'Allow', Principal: { AWS: session(LAUNCHED_SESSION_NAME) }, Action: 'sts:AssumeRole' }], 'UNKNOWN'],
    ['denies a session of another role', [trusts(), { Effect: 'Deny', Principal: { AWS: APP_SESSION }, Action: 'sts:AssumeRole' }], 'VALIDATED'],
    ['denies the role', [trusts(), { Effect: 'Deny', Principal: { AWS: TARGET }, Action: 'sts:AssumeRole' }], 'REJECTED'],
  ])('meet a trust policy that %s', async (_name, statements, expected) => {
    expect(await exposed(next({ appTrust: doc(...statements) }))).toEqual(['VERIFIED', expected]);
  });
});

describe('the name of the session of the instance', () => {
  it('is not one that the verifier takes from a trust policy', async () => {
    const named = { AWS: `arn:aws:sts::${MEMBER}:assumed-role/target/${LAUNCHED_SESSION_NAME}` };
    const input = historyCase({ ...base, returns: true, appTrust: doc(trusts(), { Effect: 'Deny', Principal: named, Action: 'sts:AssumeRole' }) }, evaluator);
    const [app, target] = [CALLER, TARGET].map((arn) => input.snapshot.identities.find((i) => i.arn === arn));
    if (app === undefined || target === undefined) throw new Error('no role');
    const set = (unnamed: boolean) => policySet(new EvidenceView(input.snapshot), async (ref) => { const r = await input.store.read(ref); return r.ok ? r.value : null; }, target, app, MEMBER, MEMBER, 'read', { trust: true, rcp: true, unnamed });
    expect((await set(false)).ok).toBe(true);
    expect(await set(true)).toEqual({ ok: false, reason: 'the trust policy names a principal with the name of the caller and not its ARN' });
  });
});

describe('a candidate with a launch', () => {
  const principal = (arn: string) => ({ kind: 'principal' as const, arn });
  const PARAMETERS = [{ name: 'InstanceProfileArn', value: PROFILE.arn }, ...LAUNCHED.map((value, i) => ({ name: `Resource.${String(i + 1)}`, value }))];
  const candidate = (over: Partial<CandidatePath> = {}, transition: object = {}): unknown => ({
    candidateId: 'with-a-launch',
    initialState: { foothold: principal(CALLER), capabilities: [SESSION_CAPABILITY], abstractState: [{ name: 'RoleSessionName', value: 'at-work' }] },
    goal: { kind: 'action-on-resource', action: 'iam:PassRole', resource: principal(TARGET) },
    transitions: [{ step: 1, family: 'pass-role-run-instances', actor: principal(CALLER), target: principal(TARGET), parameters: PARAMETERS, ...transition }],
    controlledParameters: [],
    assumptions: ['no-endpoint', 'no-session-policy', PROFILE.assumptionId].map((assumptionId) => ({ assumptionId, statement: 'declared by the test' })),
    domain: { accountIds: [MEMBER], regions: ['eu-west-1'], services: ['iam', 'ec2'] },
    bounds: { maxSteps: 2, maxBranches: 1, maxEvaluations: 1 },
    ...over,
  });
  const bind = (c: unknown, input: HistoryInput, claimed?: unknown): [string, string] => {
    const suppliedHistory = { kind: 'canonical', sha256: 'a'.repeat(64), size: 1 } as const;
    const startOverlay = { overlayDigest: input.m1.overlay.overlayDigest, parent: null, generation: 0 };
    const about = { candidate: c, history: input.history, suppliedHistory, startOverlay, snapshot: input.snapshot, requests: input.requests, documents: input.documents };
    const b = bindPath(about);
    if (!b.ok) throw new Error(b.issues.join('; '));
    const v = verifyPathBinding({ ...about, binding: claimed ?? b.value, seedOverlayDigest: input.m1.overlay.overlayDigest, classified: { outcome: 'VALIDATED', dependsOn: null } });
    return [b.value.issues.map((i) => i.code).join(), `${v.verificationStatus} ${v.outcome}`];
  };
  const DOMAIN = { accountIds: [MEMBER], regions: ['eu-west-1'], services: ['iam', 'ec2'] };

  it.each<[string, unknown, string]>([
    ['the path of the history', candidate(), ''],
    ['another family', candidate({}, { family: 'assume-role' }), 'family'],
    ['another role', candidate({}, { target: principal(CALLER) }), 'target'],
    ['another resource', candidate({}, { parameters: PARAMETERS.map((p) => (p.name === 'Resource.4' ? { ...p, value: ec2('subnet/subnet-2') } : p)) }), 'parameter'],
    ['a resource less', candidate({}, { parameters: PARAMETERS.slice(0, -1) }), 'parameter'],
    ['no instance profile', candidate({}, { parameters: PARAMETERS.slice(1) }), 'parameter'],
    ['no word of what the profile holds', candidate({ assumptions: ['no-endpoint', 'no-session-policy'].map((assumptionId) => ({ assumptionId, statement: 'x' })) }), 'assumption'],
    ['a domain without the region', candidate({ domain: { ...DOMAIN, regions: [] } }), 'domain'],
    ['a domain without Amazon EC2', candidate({ domain: { ...DOMAIN, services: ['iam'] } }), 'domain'],
    ['a goal that is the launch', candidate({ goal: { kind: 'action-on-resource', action: 'ec2:RunInstances', resource: principal(TARGET) } }), 'goal'],
    ['long-term credentials', candidate({ initialState: { foothold: principal(CALLER), capabilities: [LONG_TERM_CAPABILITY], abstractState: [] } }), 'initial-state,foothold'],
  ])('says %s', (_name, c, codes) => {
    const input = historyCase(base, evaluator);
    expect(bind(c, input)).toEqual([codes, codes === '' ? 'VERIFIED VALIDATED' : 'VERIFIED UNKNOWN']);
    if (codes === '') return;
    const clean = bindPath({ candidate: candidate(), history: input.history, suppliedHistory: { kind: 'canonical', sha256: 'a'.repeat(64), size: 1 }, startOverlay: { overlayDigest: input.m1.overlay.overlayDigest, generation: 0 }, snapshot: input.snapshot, requests: input.requests, documents: input.documents });
    const d = canonicalDigest(c);
    expect(bind(c, input, clean.ok ? { ...clean.value, candidateDigest: d.ok ? d.value : '' } : null)[1]).toBe('FAILED UNKNOWN');
  });

  it('needs a request for each resource', () => {
    const input = historyCase({ ...base, requests: { [PARTS[2] ?? '']: null } }, evaluator);
    expect(bind(candidate(), input)).toEqual(['request', 'VERIFIED UNKNOWN']);
  });

  it('goes on without the tags and the source identity of the caller', () => {
    const c: HistoryCase = { ...base, returns: true, begins: { ...held, sourceIdentity: 'alice' } };
    const input = historyCase(c, evaluator);
    const two = candidate({
      initialState: { foothold: principal(CALLER), capabilities: [SESSION_CAPABILITY], abstractState: [{ name: 'RoleSessionName', value: 'at-work' }, { name: 'SourceIdentity', value: 'alice' }] },
      goal: { kind: 'action-on-resource', action: 'sts:AssumeRole', resource: principal(CALLER) },
      transitions: [
        { step: 1, family: 'pass-role-run-instances', actor: principal(CALLER), target: principal(TARGET), parameters: PARAMETERS },
        { step: 2, family: 'assume-role', actor: principal(TARGET), target: principal(CALLER), parameters: [{ name: 'RoleSessionName', value: 'session-s3' }] },
      ],
      domain: { ...DOMAIN, services: ['iam', 'ec2', 'sts'] },
    });
    expect(bind(two, input)).toEqual(['', 'VERIFIED VALIDATED']);
  });
});
