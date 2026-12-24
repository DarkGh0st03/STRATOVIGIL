// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Histories that begin in a role session which somebody holds already: one of
 * a role assumption nobody recorded, or the one that Amazon EC2 gives to an
 * instance. The engine and each verifier are asked alone, and a claim that
 * leaves out what the session carries has to fail. Synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { INITIAL_SESSION, SESSION_CAPABILITY, TransitionHistory, type CandidatePath, type DeclaredKeyDomain, type HistoryClassification, type InitialSession, type RequestSpec, type TransitionHistoryRecord } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { bindPath, checkTransitionHistory, classifyHistory, fragmentProfile, fragmentProfileDigest, recordTransitionHistory, type HistoryResult } from '../../src/validation/index.js';
import { verifyHistoryClassification, verifyPathBinding, verifyTransitionHistoryRecord } from '../../src/verification/index.js';
import { CTX, assumeStep, historyDoc, opClaim, opStep } from '../validation/history-world.js';
import { ANON, APP, BOB } from '../validation/operation-world.js';
import { MEMBER } from '../validation/world.js';
import { historyCase, type HistoryCase, type HistoryInput } from './history-classification-world.js';
import { CALLER, TARGET, allow, assumed, deny, doc, environment, trusts } from './request-world.js';

vi.setConfig({ testTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(() => evaluator.dispose());

const INSTANCE = 'i-0123456789abcdef0';
const INSTANCE_ARN = `arn:aws:ec2:eu-west-1:${MEMBER}:instance/${INSTANCE}`;
const held = (over: Partial<InitialSession> = {}): InitialSession => ({ origin: { kind: 'assume-role' }, sessionName: 'at-work', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false, ...over });
const onInstance = (over: Partial<InitialSession> = {}): InitialSession => held({ origin: { kind: 'ec2-instance', instanceArn: INSTANCE_ARN }, sessionName: INSTANCE, ...over });

describe('the contract of the session a history begins in', () => {
  const parses = (session: unknown): boolean => TransitionHistory.safeParse(historyDoc([assumeStep('s1', { identityId: APP, session: INITIAL_SESSION })], APP, { initial: { identityId: APP, session } })).success;
  it('takes a session of a role assumption and one of an instance', () => {
    expect([parses(held()), parses(held({ sourceIdentity: 'alice', transitiveTagKeys: ['team'], sessionPolicy: true })), parses(onInstance())]).toEqual([true, true, true]);
  });
  it.each([
    ['a name that is not the id of the instance', onInstance({ sessionName: 'i-0123456789abcdef1' })],
    ['the end of the id as its name', onInstance({ sessionName: 'cdef0' })],
    ['a source identity on an instance', onInstance({ sourceIdentity: 'alice' })],
    ['tags on an instance', onInstance({ transitiveTagKeys: ['team'] })],
    ['a session policy on an instance', onInstance({ sessionPolicy: true })],
    ['an ARN of something else', onInstance({ origin: { kind: 'ec2-instance', instanceArn: `arn:aws:ec2:eu-west-1:${MEMBER}:volume/${INSTANCE}` } })],
    ['a reserved source identity', held({ sourceIdentity: 'aws:x' })],
    ['an origin that is not known', { ...held(), origin: { kind: 'web-identity' } }],
    ['a field left out', { ...held(), sessionPolicy: undefined }],
  ])('refuses %s', (_name, session) => {
    expect(parses(session)).toBe(false);
  });
});

describe('the check of a history that begins in a session', () => {
  const AT = { identityId: APP, session: INITIAL_SESSION };
  const from = (session: InitialSession | undefined, steps: unknown[], identityId = APP): Record<string, unknown> => historyDoc(steps, identityId, { initial: { identityId, ...(session === undefined ? {} : { session }) } });
  const says = (r: HistoryResult): string => (r.ok ? r.value.outcome : r.issues.map((i) => i.code).join());
  const verified = (h: unknown, record: unknown): string => verifyTransitionHistoryRecord({ record, history: h, context: CTX }).status;
  const reseal = (record: TransitionHistoryRecord, edit: (r: Record<string, unknown>) => void): unknown => {
    const r = structuredClone(record) as unknown as Record<string, unknown>;
    edit(r);
    delete r['recordDigest'];
    const d = canonicalDigest(r);
    return { ...r, recordDigest: d.ok ? d.value : '' };
  };

  it.each<[string, Record<string, unknown>, string]>([
    ['its operations', from(held(), [opStep('o1', AT, opClaim(1)), opStep('o2', AT, opClaim(2))]), 'consistent'],
    ['the operations of an instance', from(onInstance(), [opStep('o1', AT, opClaim(1))]), 'consistent'],
    ['a role it assumes, with its source identity', from(held({ sourceIdentity: 'alice' }), [assumeStep('s1', AT, { sourceIdentity: 'alice' })]), 'consistent'],
    ['another source identity', from(held({ sourceIdentity: 'alice' }), [assumeStep('s1', AT, { sourceIdentity: 'carol' })]), 'constraint-violated'],
    ['a tag whose key it inherits', from(held({ transitiveTagKeys: ['Team'] }), [assumeStep('s1', AT, { sessionTags: ['team'] })]), 'constraint-violated'],
    ['a role assumed under a session policy', from(held({ sessionPolicy: true }), [assumeStep('s1', AT)]), 'unknown'],
    ['a user in a session', from(held(), [opStep('o1', { identityId: BOB, session: INITIAL_SESSION }, opClaim(1))], BOB), 'target-invalid'],
    ['a role without a session', from(undefined, [opStep('o1', { identityId: APP, session: null }, opClaim(1))]), 'target-invalid'],
    ['a step as the role and not the session', from(held(), [opStep('o1', { identityId: APP, session: null }, opClaim(1))]), 'actor-mismatch'],
    ['a step by a session that is not there', from(held(), [opStep('o1', { identityId: APP, session: 'at-work' }, opClaim(1))]), 'actor-mismatch'],
    ['a step that takes the name of the session', from(held(), [assumeStep(INITIAL_SESSION, AT)]), 'duplicate-step'],
    ['a role that is not known to be the current one', from(held(), [opStep('o1', { identityId: ANON, session: INITIAL_SESSION }, opClaim(1))], ANON), 'unknown'],
  ])('%s', (_name, h, expected) => {
    expect(says(checkTransitionHistory(h, CTX))).toBe(expected);
    const record = recordTransitionHistory(h, CTX);
    expect(verified(h, record)).toBe('VERIFIED');
  });

  it('keeps the name of a step free when there is no such session', () => {
    const h = historyDoc([assumeStep(INITIAL_SESSION, { identityId: BOB, session: null })]);
    expect(says(checkTransitionHistory(h, CTX))).toBe('consistent');
    expect(verified(h, recordTransitionHistory(h, CTX))).toBe('VERIFIED');
  });

  it('says who acts at the end, and the first assumption is chained', () => {
    const session = held({ sourceIdentity: 'alice', transitiveTagKeys: ['b', 'a'] });
    const r = checkTransitionHistory(from(session, [opStep('o1', AT, opClaim(1))]), CTX);
    expect(r.ok && r.value.outcome === 'consistent' && r.value.final.principal).toEqual({ identityId: APP, session: INITIAL_SESSION, sourceIdentity: 'alice', transitiveTagKeys: ['a', 'b'], sessionPolicy: false });
    const next = checkTransitionHistory(from(session, [assumeStep('s1', AT)]), CTX);
    expect(next.ok && next.value.steps).toMatchObject([{ kind: 'assume-role', chained: true, principal: { identityId: APP, session: 's1', sourceIdentity: 'alice', transitiveTagKeys: ['a', 'b'] } }]);
  });

  it('fails a record that forgets what the session carries', () => {
    const plain = from(held(), [assumeStep('s1', AT, { sourceIdentity: 'carol' })]);
    const honest = recordTransitionHistory(plain, CTX);
    expect(honest.conclusion.outcome).toBe('consistent');
    const h = from(held({ sourceIdentity: 'alice' }), [assumeStep('s1', AT, { sourceIdentity: 'carol' })]);
    const own = recordTransitionHistory(h, CTX);
    const forged = reseal(own, (r) => { r['conclusion'] = honest.conclusion; });
    expect([own.conclusion.outcome, verified(h, own), verified(h, forged)]).toEqual(['constraint-violated', 'VERIFIED', 'FAILED']);
    const long = recordTransitionHistory(from(held(), [opStep('o1', AT, opClaim(1))]), CTX);
    const asRole = reseal(long, (r) => { ((r['conclusion'] as { final: { principal: Record<string, unknown> } }).final.principal)['session'] = null; });
    expect(verified(from(held(), [opStep('o1', AT, opClaim(1))]), asRole)).toBe('FAILED');
  });
});

const NOT_THE_ACT = 'the request is not the act of the step';
const PROFILE = fragmentProfileDigest(fragmentProfile());
interface Classified { readonly input: HistoryInput; readonly claim: HistoryClassification }
const classify = async (c: HistoryCase): Promise<Classified> => {
  const input = historyCase(c, evaluator);
  const r = await classifyHistory(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return { input, claim: r.value };
};
const verify = (claim: unknown, i: HistoryInput) =>
  verifyHistoryClassification({ ...i, classification: claim, profileDigest: PROFILE, read: async (ref) => {
    const r = await i.store.read(ref);
    return r.ok ? r.value : null;
  } });
const outcome = async (c: HistoryCase): Promise<unknown[]> => {
  const { input, claim } = await classify(c);
  const v = await verify(claim, input);
  return [v.status, v.outcome];
};
const says = (...declaredContext: RequestSpec['declaredContext']): Pick<HistoryCase, 'requests'> => ({ requests: { s2: { declaredContext } } });
const domain = (key: string, over: Partial<DeclaredKeyDomain>): Pick<HistoryCase, 'domains'> => ({ domains: { s2: [{ key, valued: 'single', absent: false, empty: false, values: [], assumptionId: 'd', ...over }] } });

describe('the requests of a history that begins in a session', () => {
  it('are decided without evidence about any user', async () => {
    expect(await outcome({ begins: held() })).toEqual(['VERIFIED', 'VALIDATED']);
    expect(await outcome({ begins: onInstance() })).toEqual(['VERIFIED', 'VALIDATED']);
    expect(await outcome({ begins: held(), inline: { ask: doc(allow(), deny()) } })).toEqual(['VERIFIED', 'REJECTED']);
    // A change of its own policies by the session decides the step after it.
    expect(await outcome({ begins: held(), inline: { ask: doc(allow()) }, changes: [{ op: 'delete', name: 'ask' }] })).toEqual(['VERIFIED', 'REJECTED']);
    expect(await outcome({ begins: held(), inline: { no: doc(deny()), ask: doc(allow()) }, changes: [{ op: 'delete', name: 'no' }] })).toEqual(['VERIFIED', 'VALIDATED']);
  });

  it('see the name of the session, and the policies that name it', async () => {
    const session = `arn:aws:sts::${MEMBER}:assumed-role/app/at-work`;
    expect(await outcome({ begins: held(), trust: doc(trusts({ StringEquals: { 'aws:userid': 'AROAEXAMPLEEXAMPLE01:at-work' } })) })).toEqual(['VERIFIED', 'VALIDATED']);
    expect(await outcome({ begins: held(), trust: doc(trusts({ StringEquals: { 'aws:userid': 'AROAEXAMPLEEXAMPLE01:other' } })) })).toEqual(['VERIFIED', 'REJECTED']);
    expect(await outcome({ begins: held({ sessionName: 'other' }), trust: doc(trusts(), { Effect: 'Deny', Principal: { AWS: session }, Action: 'sts:AssumeRole' }) })).toEqual(['VERIFIED', 'VALIDATED']);
    expect(await outcome({ begins: held(), trust: doc(trusts(), { Effect: 'Deny', Principal: { AWS: session }, Action: 'sts:AssumeRole' }) })).toEqual(['VERIFIED', 'REJECTED']);
    const { input, claim } = await classify({ begins: held(), requests: { s2: { principalArn: CALLER } } });
    expect(claim.positions[0]?.reasons.map((r) => r.code)).toEqual(['request-mismatch']);
    expect((await verify(claim, input)).outcome).toBe('UNKNOWN');
  });

  it('have the source identity and the policy the session is declared with', async () => {
    const own = says(assumed('aws:SourceIdentity', 'alice'));
    expect(await outcome({ begins: held(), ...own })).toEqual(['VERIFIED', 'UNKNOWN']);
    expect(await outcome({ begins: held(), ...says(assumed('aws:SourceIdentity', null)) })).toEqual(['VERIFIED', 'VALIDATED']);
    // A source identity goes along with a role assumption, which then needs a permission of its own.
    const inherits: HistoryCase = { begins: held({ sourceIdentity: 'alice' }) };
    expect((await classify(inherits)).claim.positions.map((p) => [p.stepId, p.reasons.map((r) => r.code)])).toEqual([['s2', []], ['s2.set-source-identity', ['no-request']]]);
    for (const c of [inherits, { ...inherits, ...own }]) {
      const { input, claim } = await classify(c);
      expect((await verify(claim, input)).outcome).toBe('UNKNOWN');
      const f = await verify({ ...structuredClone((await classify({ begins: held() })).claim), binding: claim.binding }, input);
      expect([f.status, f.outcome, f.checks.find((x) => x.status === 'fail')?.id]).toEqual(['FAILED', 'UNKNOWN', 'positions']);
    }
    const policy = await classify({ begins: held({ sessionPolicy: true }), last: null, changes: [{ op: 'delete', name: 'ask' }] });
    expect(policy.claim.positions[0]?.reasons.map((r) => r.code)).toEqual(['request-mismatch']);
    const forged = { ...structuredClone((await classify({ begins: held(), last: null, changes: [{ op: 'delete', name: 'ask' }] })).claim), binding: policy.claim.binding };
    const v = await verify(forged, policy.input);
    expect([v.status, v.outcome, v.positions[0]?.detail]).toEqual(['FAILED', 'UNKNOWN', NOT_THE_ACT]);
  });

  // For each: whether it can be a request with the credentials of the instance.
  it.each<[string, Pick<HistoryCase, 'requests' | 'domains'>, boolean]>([
    ['its ARN', says(assumed('ec2:SourceInstanceArn', INSTANCE_ARN)), true],
    ['another instance', says(assumed('ec2:SourceInstanceArn', INSTANCE_ARN.replace('def0', 'def1'))), false],
    ['no instance', says(assumed('ec2:SourceInstanceArn', null)), false],
    ['an instance that varies', says(environment('ec2:SourceInstanceArn')), false],
    ['a domain of instances', domain('ec2:SourceInstanceArn', { values: [INSTANCE_ARN] }), false],
    ['the network it is in', says(assumed('aws:Ec2InstanceSourceVpc', 'vpc-1')), true],
    ['no network', says(assumed('aws:Ec2InstanceSourceVpc', null)), false],
    ['networks that vary', says(environment('aws:Ec2InstanceSourceVpc')), false],
    ['a network that varies', says({ ...environment('aws:Ec2InstanceSourceVpc'), value: { state: 'present', value: 'vpc-1' } }), false],
    ['a list of addresses', says(assumed('aws:Ec2InstanceSourcePrivateIPv4', ['10.0.0.1'])), false],
    ['two networks', domain('aws:Ec2InstanceSourceVpc', { values: ['vpc-1', 'vpc-2'] }), true],
    ['two networks or none', domain('aws:Ec2InstanceSourceVpc', { values: ['vpc-1', 'vpc-2'], absent: true }), false],
    ['the second metadata service', says(assumed('ec2:RoleDelivery', '2.0')), true],
    ['a third metadata service', says(assumed('ec2:RoleDelivery', '3.0')), false],
    ['either metadata service', domain('ec2:RoleDelivery', { values: ['1.0', '2.0'] }), true],
    ['one metadata service too many', domain('ec2:RoleDelivery', { values: ['1.0', '2.0', '3.0'] }), false],
    ['no second factor', says(assumed('aws:MultiFactorAuthPresent', 'false')), true],
    ['no word of a second factor', says(assumed('aws:MultiFactorAuthPresent', null)), true],
    ['a second factor', says(assumed('aws:MultiFactorAuthPresent', 'true')), false],
    ['perhaps a second factor', domain('aws:MultiFactorAuthPresent', { values: ['true', 'false'] }), false],
    ['the age of a second factor', says(assumed('aws:MultiFactorAuthAge', '10')), false],
    ['ages of a second factor', domain('aws:MultiFactorAuthAge', { values: ['10'], absent: true }), false],
    ['a function', says(assumed('lambda:SourceFunctionArn', 'x')), false],
    ['a source identity', says(assumed('aws:SourceIdentity', 'alice')), false],
  ])('on an instance, %s', async (_name, change, possible) => {
    const { input, claim } = await classify({ begins: onInstance(), ...change });
    expect(claim.positions[0]?.reasons.map((r) => r.code)).toEqual(possible ? [] : ['request-mismatch']);
    const v = await verify(claim, input);
    expect([v.status, v.outcome]).toEqual(['VERIFIED', possible ? 'VALIDATED' : 'UNKNOWN']);
    if (possible) return;
    const plain = await classify({ begins: onInstance() });
    const f = await verify({ ...structuredClone(plain.claim), binding: claim.binding }, input);
    expect([f.status, f.outcome, f.positions[0]?.detail]).toEqual(['FAILED', 'UNKNOWN', NOT_THE_ACT]);
  });

  it('of another session carry nothing of an instance', async () => {
    for (const [key, value] of [['ec2:SourceInstanceArn', INSTANCE_ARN], ['aws:Ec2InstanceSourceVpc', 'vpc-1'], ['ec2:RoleDelivery', '2.0']] as const) {
      const { input, claim } = await classify({ begins: held(), ...says(assumed(key, value)) });
      expect([key, claim.positions[0]?.reasons.map((r) => r.code), (await verify(claim, input)).outcome]).toEqual([key, ['request-mismatch'], 'UNKNOWN']);
      const f = await verify({ ...structuredClone((await classify({ begins: held() })).claim), binding: claim.binding }, input);
      expect([key, f.status, f.outcome, f.positions[0]?.detail]).toEqual([key, 'FAILED', 'UNKNOWN', NOT_THE_ACT]);
      expect([key, await outcome({ begins: held(), ...says(assumed(key, null)) })]).toEqual([key, ['VERIFIED', 'VALIDATED']]);
    }
    // No credentials of a role assumption say that somebody signed in with a second factor.
    for (const [value, expected] of [['false', 'VALIDATED'], ['true', 'UNKNOWN']] as const) expect(await outcome({ begins: held(), ...says(assumed('aws:MultiFactorAuthPresent', value)) })).toEqual(['VERIFIED', expected]);
  });

  it('carry nothing of the instance once it has assumed another role', async () => {
    const after = (key: string, value: string | null): HistoryCase => ({ begins: onInstance(), returns: true, requests: { s3: { declaredContext: [assumed(key, value)] } } });
    const plain = await classify({ begins: onInstance(), returns: true });
    for (const [key, value] of [['ec2:SourceInstanceArn', INSTANCE_ARN], ['aws:Ec2InstanceSourceVpc', 'vpc-1'], ['ec2:RoleDelivery', '2.0']] as const) {
      expect([key, await outcome(after(key, null))]).toEqual([key, ['VERIFIED', 'VALIDATED']]);
      const { input, claim } = await classify(after(key, value));
      expect([key, claim.positions.map((p) => p.reasons.map((r) => r.code))]).toEqual([key, [[], ['request-mismatch']]]);
      const f = await verify({ ...structuredClone(plain.claim), binding: claim.binding }, input);
      expect([key, f.status, f.positions[1]?.detail]).toEqual([key, 'FAILED', NOT_THE_ACT]);
    }
  });

  it('decide a policy that names the instance', async () => {
    const only = (arn: string): HistoryCase => ({ begins: onInstance(), inline: { ask: doc(allow({ ArnEquals: { 'ec2:SourceInstanceArn': arn } })) }, ...says(assumed('ec2:SourceInstanceArn', INSTANCE_ARN)) });
    expect(await outcome(only(INSTANCE_ARN))).toEqual(['VERIFIED', 'VALIDATED']);
    expect(await outcome(only(INSTANCE_ARN.replace('def0', 'def1')))).toEqual(['VERIFIED', 'REJECTED']);
  });
});

describe('a candidate that begins in a session', () => {
  const principal = (arn: string) => ({ kind: 'principal' as const, arn });
  type State = CandidatePath['initialState'];
  const candidate = (initialState: Partial<State>): unknown => ({
    candidateId: 'from-a-session',
    initialState: { foothold: principal(CALLER), capabilities: [SESSION_CAPABILITY], abstractState: [{ name: 'RoleSessionName', value: 'at-work' }], ...initialState },
    goal: { kind: 'action-on-resource', action: 'sts:AssumeRole', resource: principal(TARGET) },
    transitions: [{ step: 1, family: 'assume-role', actor: principal(CALLER), target: principal(TARGET), parameters: [{ name: 'RoleSessionName', value: 'session-s2' }] }],
    controlledParameters: [],
    assumptions: ['no-endpoint', 'no-session-policy'].map((assumptionId) => ({ assumptionId, statement: 'declared by the test' })),
    domain: { accountIds: [MEMBER], regions: [], services: ['sts'] },
    bounds: { maxSteps: 1, maxBranches: 1, maxEvaluations: 1 },
  });
  const ON_INSTANCE = [{ name: 'RoleSessionName', value: INSTANCE }, { name: 'InstanceArn', value: INSTANCE_ARN }];
  it.each<[string, InitialSession | undefined, Partial<State>, readonly string[]]>([
    ['the session it names', held(), {}, []],
    ['the instance it names', onInstance(), { abstractState: ON_INSTANCE }, []],
    ['in any order', onInstance(), { abstractState: [...ON_INSTANCE].reverse() }, []],
    ['its source identity', held({ sourceIdentity: 'alice' }), { abstractState: [{ name: 'RoleSessionName', value: 'at-work' }, { name: 'SourceIdentity', value: 'alice' }] }, []],
    ['another name', held({ sessionName: 'other' }), {}, ['initial-state']],
    ['no word of the instance', onInstance(), { abstractState: ON_INSTANCE.slice(0, 1) }, ['initial-state']],
    ['an instance of a session that has none', held(), { abstractState: [{ name: 'RoleSessionName', value: 'at-work' }, { name: 'InstanceArn', value: INSTANCE_ARN }] }, ['initial-state']],
    ['no word of the source identity', held({ sourceIdentity: 'alice' }), {}, ['initial-state']],
    ['the same thing twice', held(), { abstractState: [{ name: 'RoleSessionName', value: 'at-work' }, { name: 'RoleSessionName', value: 'at-work' }] }, ['initial-state']],
    ['tags that a candidate cannot say', held({ transitiveTagKeys: ['team'] }), {}, ['initial-state']],
    ['a policy that a candidate cannot say', held({ sessionPolicy: true }), {}, ['initial-state']],
    ['long-term credentials', held(), { capabilities: ['long-term-credentials'] }, ['foothold']],
  ])('%s', (_name, begins, state, differences) => {
    const beside = [...(typeof begins?.sourceIdentity === 'string' ? ['s2.set-source-identity'] : []), ...((begins?.transitiveTagKeys.length ?? 0) > 0 ? ['s2.tag-session'] : [])];
    const h = historyCase(begins === undefined ? {} : { begins, requests: Object.fromEntries(beside.map((id) => [id, {}])) }, evaluator);
    const common = { candidate: candidate(state), history: h.history, suppliedHistory: { kind: 'canonical', sha256: 'a'.repeat(64), size: 1 } as const, startOverlay: { overlayDigest: h.m1.overlay.overlayDigest, generation: 0 }, snapshot: h.snapshot, requests: h.requests, documents: [] };
    const bound = bindPath(common);
    if (!bound.ok) throw new Error(bound.issues.join('; '));
    expect([bound.value.bound, [...new Set(bound.value.issues.map((i) => i.code))]]).toEqual([differences.length === 0, differences]);
    const ask = (binding: unknown) => verifyPathBinding({ ...common, binding, seedOverlayDigest: h.m1.overlay.overlayDigest, classified: { outcome: 'VALIDATED', dependsOn: null } });
    const v = ask(bound.value);
    expect([v.verificationStatus, v.outcome]).toEqual(['VERIFIED', differences.length === 0 ? 'VALIDATED' : 'UNKNOWN']);
    if (differences.length > 0) expect(ask({ ...bound.value, bound: true, issues: [] }).verificationStatus).toBe('FAILED');
  });
});
