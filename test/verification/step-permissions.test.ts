// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A role assumption that passes something needs more than one permission.
 * Each has a request and a position of its own, and the step is allowed only
 * where all are. The engine and the verifier are asked alone, and the claims
 * that a careless engine would make have to fail. Synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import type { DeclaredKeyDomain, HistoryClassification, InitialSession, RequestSpec } from '../../src/domain/index.js';
import { classifyHistory, classifyRequest, fragmentProfile, fragmentProfileDigest } from '../../src/validation/index.js';
import { verifyHistoryClassification, verifyRequestClassification } from '../../src/verification/index.js';
import { MEMBER } from '../validation/world.js';
import { BOB, groupsOf, suppliedByUser, type GroupCase } from './group-request-world.js';
import { BOB_ARN, CHANGES_ITSELF, type HistoryCase, type HistoryInput, historyCase } from './history-classification-world.js';
import { CALLER, SESSION, TARGET, allow, asSession, assumed, deny, doc, inOrganization, supplied, type Case } from './request-world.js';

vi.setConfig({ testTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(() => evaluator.dispose());

const PROFILE = fragmentProfileDigest(fragmentProfile());
const [IDENTITY, TAGS] = ['s2.set-source-identity', 's2.tag-session'];
const SET = 'sts:SetSourceIdentity';
const TAG = 'sts:TagSession';
const ROOT = { AWS: `arn:aws:iam::${MEMBER}:root` };
const trusting = (Action: string | string[], Condition?: object, Principal: object = ROOT): object => ({ Effect: 'Allow', Principal, Action, ...(Condition === undefined ? {} : { Condition }) });
const may = (Action: string | string[], Condition?: object): object => allow(Condition, { Action });
const held = (over: Partial<InitialSession> = {}): InitialSession => ({ origin: { kind: 'assume-role' }, sessionName: 'at-work', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false, ...over });
const BOTH = ['sts:AssumeRole', SET, TAG];
/** The session of `app` assumes `target`; both sides allow every permission. */
const base: HistoryCase = { begins: held(), inline: { ask: doc(may(BOTH)) }, trust: doc(trusting(BOTH)) };
const NAMED: HistoryCase = { ...base, last: { sourceIdentity: 'carol' }, requests: { [IDENTITY]: {} } };
const TAGGED: HistoryCase = { ...base, last: { sessionTags: ['team'] }, requests: { [TAGS]: {} } };

const classify = async (c: HistoryCase): Promise<{ readonly input: HistoryInput; readonly claim: HistoryClassification }> => {
  const input = historyCase(c, evaluator);
  const r = await classifyHistory(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return { input, claim: r.value };
};
const reader = (store: Pick<HistoryInput['store'], 'read'>) => async (ref: Parameters<HistoryInput['store']['read']>[0]) => {
  const r = await store.read(ref);
  return r.ok ? r.value : null;
};
const verify = (claim: unknown, i: HistoryInput) => verifyHistoryClassification({ ...i, classification: claim, profileDigest: PROFILE, read: reader(i.store) });
const outcome = async (c: HistoryCase): Promise<unknown[]> => {
  const { input, claim } = await classify(c);
  const v = await verify(claim, input);
  return [v.status, v.outcome, claim.decidedBy];
};
const reasons = (claim: HistoryClassification, id: string): string[] | undefined => {
  const p = claim.positions.find((x) => x.stepId === id);
  return p === undefined ? undefined : [...p.reasons, ...(p.classification?.reasons ?? [])].map((r) => r.code);
};

describe('a role assumption that passes a source identity', () => {
  it('is allowed when both permissions are, on both sides', async () => {
    const { input, claim } = await classify(NAMED);
    expect(claim.positions.map((p) => [p.stepId, p.kind, p.classification?.engineStatus])).toEqual([['s2', 'assume-role', 'allowed-in-every-region'], [IDENTITY, 'part', 'allowed-in-every-region']]);
    expect((await verify(claim, input)).outcome).toBe('VALIDATED');
    const declares = [assumed('sts:SourceIdentity', 'carol')];
    expect(await outcome({ ...NAMED, requests: { s2: { declaredContext: declares }, [IDENTITY]: { declaredContext: declares } } })).toEqual(['VERIFIED', 'VALIDATED', null]);
  });

  it.each<[string, Partial<HistoryCase>, string, string | null]>([
    ['the trust policy leaves it out', { trust: doc(trusting('sts:AssumeRole')) }, 'REJECTED', IDENTITY],
    ['the policy of the caller leaves it out', { inline: { ask: doc(may('sts:AssumeRole')) } }, 'REJECTED', IDENTITY],
    ['it is denied by name', { inline: { ask: doc(may(BOTH), deny(undefined, { Action: SET })) } }, 'REJECTED', IDENTITY],
    ['the role itself is denied', { inline: { ask: doc(may(BOTH), deny()) } }, 'REJECTED', 's2'],
    ['only the trust policy has it, and names the role', { inline: { ask: doc(may('sts:AssumeRole')) }, trust: doc(trusting(BOTH, undefined, { AWS: CALLER })) }, 'UNKNOWN', null],
    ['its request is missing', { requests: {} }, 'UNKNOWN', null],
  ])('when %s', async (_name, change, expected, by) => {
    expect(await outcome({ ...NAMED, ...change })).toEqual(['VERIFIED', expected, by]);
  });

  it('says why the last two are unknown, and a claim that forgets it fails', async () => {
    const one = await classify({ ...NAMED, inline: { ask: doc(may('sts:AssumeRole')) }, trust: doc(trusting(BOTH, undefined, { AWS: CALLER })) });
    expect(reasons(one.claim, IDENTITY)).toEqual(['permission-in-one-policy']);
    // What the organization allows is not a policy of the caller.
    const member = await classify({ ...NAMED, world: inOrganization(), inline: { ask: doc(may('sts:AssumeRole')) }, trust: doc(trusting(BOTH, undefined, { AWS: CALLER })) });
    expect(reasons(member.claim, IDENTITY)).toEqual(['permission-in-one-policy']);
    const none = await classify({ ...NAMED, requests: {} });
    expect(reasons(none.claim, IDENTITY)).toEqual(['no-request']);
    // The Allow of the request, as the classifier of one request gives it.
    const input = one.input;
    const request = input.requests.find((r) => (r as { stepId: string }).stepId === IDENTITY) as { spec: RequestSpec };
    const { claim: donor } = await classify(NAMED);
    const altered = structuredClone(donor) as unknown as { binding: unknown; positions: { classification: { binding: unknown; cells: { decisive: unknown[] }[]; policies: { policyClass: string }[] } }[] };
    altered.binding = one.claim.binding;
    const part = altered.positions[1]?.classification;
    const mine = one.claim.positions[1]?.classification;
    if (part === undefined || !mine) throw new Error('no part');
    Object.assign(part, { binding: mine.binding, policies: mine.policies });
    part.cells = part.cells.map((x) => ({ ...x, decisive: x.decisive.filter((d) => part.policies[(d as { policy: number }).policy]?.policyClass === 'trust') }));
    const v = await verify(altered, input);
    expect([request.spec.action, v.status, v.positions[1]?.detail]).toEqual([SET, 'FAILED', 'both-sides: the permission is in a policy of the caller, within its boundary, and in the trust policy']);
  });

  it('of the acting session, which hands it on, needs the permission again', async () => {
    const chained: HistoryCase = { ...base, begins: held({ sourceIdentity: 'carol' }), requests: { [IDENTITY]: {} } };
    expect(await outcome(chained)).toEqual(['VERIFIED', 'VALIDATED', null]);
    expect(await outcome({ ...chained, trust: doc(trusting('sts:AssumeRole')) })).toEqual(['VERIFIED', 'REJECTED', IDENTITY]);
    const own = (value: string | null): RequestSpec['declaredContext'] => [assumed('sts:SourceIdentity', value), assumed('aws:SourceIdentity', 'carol')];
    const only = doc(trusting(BOTH, { StringLike: { 'aws:SourceIdentity': 'car*' }, StringNotEquals: { 'sts:SourceIdentity': 'dan' } }));
    const both = (value: string | null): HistoryCase => ({ ...chained, trust: only, requests: { s2: { declaredContext: own(value) }, [IDENTITY]: { declaredContext: own(value) } } });
    expect(await outcome(both('carol'))).toEqual(['VERIFIED', 'VALIDATED', null]);
    expect(await outcome(both(null))).toEqual(['VERIFIED', 'UNKNOWN', null]);
  });

  it('is asked with the keys that AWS lists for it, and no others', async () => {
    const conditional = (key: string, value: string): HistoryCase => {
      const declaredContext = [assumed(key, value)];
      return { ...NAMED, trust: doc(trusting(BOTH, { StringEquals: { [key]: value } })), requests: { s2: { declaredContext }, [IDENTITY]: { declaredContext } } };
    };
    expect(await outcome(conditional('sts:SourceIdentity', 'carol'))).toEqual(['VERIFIED', 'VALIDATED', null]);
    for (const key of ['sts:ExternalId', 'sts:RoleSessionName']) {
      const { input, claim } = await classify(conditional(key, key === 'sts:ExternalId' ? 'x-1' : 'session-s2'));
      expect([key, claim.positions.map((p) => p.classification?.engineStatus)]).toEqual([key, ['allowed-in-every-region', 'unknown']]);
      expect((await verify(claim, input)).outcome).toBe('UNKNOWN');
    }
    // Also on another statement: the evaluator does not read a key that is not one of the action, and what it did not read is not taken as harmless.
    const apart = conditional('sts:ExternalId', 'x-1');
    expect(await outcome({ ...apart, trust: doc(trusting('sts:AssumeRole', { StringEquals: { 'sts:ExternalId': 'x-1' } }), trusting(SET)), requests: { ...apart.requests, [IDENTITY]: {} } })).toEqual(['VERIFIED', 'UNKNOWN', null]);
  });
});

describe('a caller with a permissions boundary', () => {
  const LIMIT = `arn:aws:iam::${MEMBER}:policy/limit`;
  const ACTING = `arn:aws:sts::${MEMBER}:assumed-role/app/at-work`;
  /** `app` has every permission in its own policy, and the boundary `limit`; the trust policy of `target` names `who`. */
  const bounded = (c: HistoryCase, who: object, ...limit: object[]): HistoryCase => ({ ...c, world: {
    managedPolicies: [{ arn: LIMIT, doc: doc(...limit) }],
    principals: [
      { arn: CALLER, type: 'role', uniqueId: 'AROAEXAMPLEEXAMPLE01', trust: doc(trusting(BOTH)), inline: { ask: doc(may(BOTH)) }, boundary: LIMIT },
      { arn: TARGET, type: 'role', uniqueId: 'AROAEXAMPLEEXAMPLE02', trust: doc(trusting(BOTH, undefined, who)), boundary: null },
    ],
  } });
  const [SESSION_NAMED, ROLE_NAMED] = [{ AWS: ACTING }, { AWS: CALLER }];
  const other = { Effect: 'Allow', Action: 's3:*', Resource: '*' };
  const STEPS: [string, HistoryCase, string][] = [[SET, NAMED, IDENTITY], [TAG, TAGGED, TAGS]];

  describe.each(STEPS)('that needs %s', (action, step, id) => {
    it.each<[string, object, object[], string, string | null]>([
      ['the boundary allows it', SESSION_NAMED, [may(BOTH)], 'VALIDATED', null],
      ['the boundary allows only the role assumption', SESSION_NAMED, [may('sts:AssumeRole')], 'UNKNOWN', null],
      ['the boundary allows neither', SESSION_NAMED, [other], 'UNKNOWN', null],
      ['the boundary allows it on another role', SESSION_NAMED, [may('sts:AssumeRole'), { ...may(action), Resource: `${TARGET}-2` }], 'UNKNOWN', null],
      ['the boundary denies it', SESSION_NAMED, [may(BOTH), deny(undefined, { Action: action })], 'REJECTED', id],
      ['the trust policy names the role, and the boundary allows it', ROLE_NAMED, [may(BOTH)], 'VALIDATED', null],
      ['the trust policy names the role, and the boundary leaves it out', ROLE_NAMED, [may('sts:AssumeRole')], 'REJECTED', id],
      ['the trust policy names the account, and the boundary allows it', ROOT, [may(BOTH)], 'VALIDATED', null],
      ['the trust policy names the account, and the boundary leaves it out', ROOT, [may('sts:AssumeRole')], 'REJECTED', id],
      ['the trust policy names both, and the boundary leaves it out', { AWS: [ACTING, ROOT.AWS] }, [may('sts:AssumeRole')], 'UNKNOWN', null],
    ])('when %s', async (_name, who, limit, expected, by) => {
      expect(await outcome(bounded(step, who, ...limit))).toEqual(['VERIFIED', expected, by]);
    });

    it('a claim that takes the grant of the session as enough fails', async () => {
      const one = await classify(bounded(step, SESSION_NAMED, may('sts:AssumeRole')));
      expect(reasons(one.claim, id)).toEqual(['permission-in-one-policy']);
      const { claim: donor } = await classify(bounded(step, SESSION_NAMED, may(BOTH)));
      type Part = { cells: { decisive: { policy: number }[] }[]; policies: { policyClass: string }[] };
      const altered = structuredClone(donor) as unknown as { binding: unknown; positions: { classification: Part }[] };
      altered.binding = one.claim.binding;
      const part = altered.positions[1]?.classification as Part;
      const mine = one.claim.positions[1]?.classification;
      Object.assign(part, { binding: mine?.binding, policies: mine?.policies });
      part.cells = part.cells.map((x) => ({ ...x, decisive: x.decisive.filter((d) => part.policies[d.policy]?.policyClass !== 'permissions-boundary') }));
      const v = await verify(altered, one.input);
      expect([v.status, v.positions[1]?.detail]).toEqual(['FAILED', 'both-sides: the permission is in a policy of the caller, within its boundary, and in the trust policy']);
    });
  });

  it('is the same for a user that the trust policy names', async () => {
    const user = (...limit: object[]): HistoryCase => ({ groups: groupsOf({}, 'AIDAEXAMPLEEXAMPLE01'), first: { sourceIdentity: 'carol' }, last: null, changes: [{ op: 'delete', name: 'ask' }], requests: { 's1.set-source-identity': {} }, world: {
      managedPolicies: [{ arn: LIMIT, doc: doc(...limit) }],
      principals: [
        { arn: BOB_ARN, type: 'user', uniqueId: 'AIDAEXAMPLEEXAMPLE01', inline: { go: doc(allow(undefined, { Action: BOTH, Resource: CALLER })) }, boundary: LIMIT },
        { arn: CALLER, type: 'role', uniqueId: 'AROAEXAMPLEEXAMPLE01', trust: doc(trusting(BOTH, undefined, { AWS: BOB_ARN })), inline: { ask: doc(may(BOTH)), itself: doc(CHANGES_ITSELF) }, boundary: null },
        { arn: TARGET, type: 'role', uniqueId: 'AROAEXAMPLEEXAMPLE02', trust: doc(trusting(BOTH)), boundary: null },
      ],
    } });
    expect(await outcome(user({ ...may(BOTH), Resource: CALLER }))).toEqual(['VERIFIED', 'VALIDATED', null]);
    const left = await classify(user({ ...may('sts:AssumeRole'), Resource: CALLER }));
    expect(reasons(left.claim, 's1.set-source-identity')).toEqual(['permission-in-one-policy']);
    expect((await verify(left.claim, left.input)).outcome).toBe('UNKNOWN');
  });

  it('assumes the role alone past a boundary that does not name it, as AWS says of a grant to a session', async () => {
    expect(await outcome(bounded(base, SESSION_NAMED, other))).toEqual(['VERIFIED', 'VALIDATED', null]);
    expect(await outcome(bounded(base, ROLE_NAMED, other))).toEqual(['VERIFIED', 'REJECTED', 's2']);
  });
});

describe('a claim that takes the decision on the role for the one on the other permission', () => {
  it.each<[string, HistoryCase, string, string]>([
    ['with an external id, for a source identity', NAMED, 'sts:ExternalId', 'x-1'],
    ['with the name of the session, for tags', TAGGED, 'sts:RoleSessionName', 'session-s2'],
  ])('is not confirmed %s', async (_name, c, key, value) => {
    const declaredContext = [assumed(key, value)];
    const part = Object.keys(c.requests ?? {})[0] as string;
    const { input, claim } = await classify({ ...c, trust: doc(trusting(BOTH, { StringEquals: { [key]: value } })), requests: { s2: { declaredContext }, [part]: { declaredContext } } });
    const [role, other] = claim.positions;
    const forged = { ...claim, cells: 2, engineStatus: 'allowed-at-every-position', reasons: [], positions: [role, { ...other, reasons: [], classification: { ...role?.classification, binding: other?.classification?.binding } }] };
    const v = await verify(forged, input);
    expect([v.status, v.outcome, v.positions[1]?.detail]).toEqual(['INCONCLUSIVE', 'UNKNOWN', `states: the declaration of ${key} contradicts the request`]);
  });
});

describe('a role assumption that passes tags', () => {
  it('needs sts:TagSession, on both sides', async () => {
    expect(await outcome(TAGGED)).toEqual(['VERIFIED', 'VALIDATED', null]);
    expect(await outcome({ ...TAGGED, trust: doc(trusting(['sts:AssumeRole', SET])) })).toEqual(['VERIFIED', 'REJECTED', TAGS]);
    expect(await outcome({ ...TAGGED, last: { sessionTags: ['team'], sourceIdentity: 'carol' } })).toEqual(['VERIFIED', 'UNKNOWN', null]);
    const all = { ...TAGGED, last: { sessionTags: ['team'], sourceIdentity: 'carol' }, requests: { [IDENTITY]: {}, [TAGS]: {} } };
    expect((await classify(all)).claim.positions.map((p) => p.stepId)).toEqual(['s2', IDENTITY, TAGS]);
    expect(await outcome(all)).toEqual(['VERIFIED', 'VALIDATED', null]);
    expect(await outcome({ ...all, trust: doc(trusting(['sts:AssumeRole', TAG])) })).toEqual(['VERIFIED', 'REJECTED', IDENTITY]);
  });

  it('may state the tags of the step in both requests', async () => {
    const declaredContext = [assumed('aws:TagKeys', ['team']), assumed('aws:RequestTag/team', 'red'), assumed('sts:TransitiveTagKeys', [])];
    const red = { ...TAGGED, trust: doc(trusting(BOTH, { StringEquals: { 'aws:RequestTag/team': 'red' } })), requests: { s2: { declaredContext }, [TAGS]: { declaredContext } } };
    expect(await outcome(red)).toEqual(['VERIFIED', 'VALIDATED', null]);
    // The source identity is not among the keys of this permission.
    const { claim } = await classify({ ...red, trust: doc(trusting(BOTH, { Null: { 'sts:SourceIdentity': 'true' } })), requests: { s2: { declaredContext: [assumed('sts:SourceIdentity', null)] }, [TAGS]: { declaredContext: [assumed('sts:SourceIdentity', null)] } } });
    expect(claim.positions.map((p) => p.classification?.engineStatus)).toEqual(['allowed-in-every-region', 'unknown']);
  });

  it('that are only handed on may need it: an Allow settles both readings and a denial none', async () => {
    const chained: HistoryCase = { ...base, begins: held({ transitiveTagKeys: ['team'] }), requests: { [TAGS]: {} } };
    expect(await outcome(chained)).toEqual(['VERIFIED', 'VALIDATED', null]);
    const without = { ...chained, trust: doc(trusting('sts:AssumeRole')) };
    const { input, claim } = await classify(without);
    expect(reasons(claim, TAGS)).toEqual(['permission-not-documented']);
    expect(await outcome(without)).toEqual(['VERIFIED', 'UNKNOWN', null]);
    // The denial that a step with tags of its own has.
    const passing = await classify({ ...without, begins: held(), last: { sessionTags: ['team'] } });
    const v = await verify({ ...structuredClone(passing.claim), binding: claim.binding }, input);
    expect([v.status, v.outcome, v.positions[1]?.detail]).toEqual(['FAILED', 'UNKNOWN', 'AWS does not say that the call needs this permission']);
  });
});

describe('the two requests of one step', () => {
  const said = (key: string, a: string | null, b: string | null): HistoryCase => ({ ...NAMED, requests: { s2: { declaredContext: [assumed(key, a)] }, [IDENTITY]: { declaredContext: [assumed(key, b)] } } });
  const domain = (over: Partial<DeclaredKeyDomain>): DeclaredKeyDomain => ({ key: 'aws:SourceIp', valued: 'single', absent: false, empty: false, values: ['203.0.113.1'], assumptionId: 'd', ...over });
  it.each<[string, HistoryCase, boolean]>([
    ['the same address', said('aws:SourceIp', '203.0.113.1', '203.0.113.1'), true],
    ['two addresses', said('aws:SourceIp', '203.0.113.1', '203.0.113.2'), false],
    ['no second factor in one and nothing about it in the other', said('aws:MultiFactorAuthPresent', 'false', null), false],
    ['no service that calls', said('aws:ViaAWSService', 'false', 'false'), true],
    ['a service that calls', said('aws:ViaAWSService', 'true', 'true'), false],
    ['the same service before', said('aws:CalledViaFirst', 'athena.amazonaws.com', 'athena.amazonaws.com'), false],
    ['one tag of the role', said('aws:ResourceTag/team', 'red', 'red'), true],
    ['two values of a tag of the role', said('aws:ResourceTag/team', 'red', 'blue'), false],
    ['a tag of the role and none', said('aws:ResourceTag/team', 'red', null), false],
    ['two values of a tag under its two names', { ...NAMED, requests: { s2: { declaredContext: [assumed('aws:ResourceTag/team', 'red')] }, [IDENTITY]: { declaredContext: [assumed('iam:ResourceTag/team', 'blue')] } } }, false],
    ['one value of a tag under its two names', { ...NAMED, requests: { s2: { declaredContext: [assumed('aws:ResourceTag/team', 'red')] }, [IDENTITY]: { declaredContext: [assumed('iam:ResourceTag/team', 'red')] } } }, true],
    ['one key said once', { ...NAMED, requests: { s2: { declaredContext: [assumed('aws:SourceIp', '203.0.113.1')] }, [IDENTITY]: {} } }, true],
    ['the same domain', { ...NAMED, domains: { s2: [domain({})], [IDENTITY]: [domain({ key: 'AWS:sourceip' })] } }, true],
    ['a wider domain', { ...NAMED, domains: { s2: [domain({})], [IDENTITY]: [domain({ values: ['203.0.113.1', '203.0.113.2'] })] } }, false],
    ['the same times', { ...NAMED, domains: { s2: [domain({ key: 'aws:CurrentTime', values: ['2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z'] })], [IDENTITY]: [domain({ key: 'aws:CurrentTime', values: ['2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z'] })] } }, true],
    ['two times', said('aws:CurrentTime', '2026-12-02T00:00:00Z', '2026-12-01T00:00:00Z'), false],
    ['a value and a domain', { ...NAMED, requests: { s2: { declaredContext: [assumed('aws:SourceIp', '203.0.113.1')] }, [IDENTITY]: {} }, domains: { [IDENTITY]: [domain({})] } }, false],
    ['another network', { ...NAMED, requests: { [IDENTITY]: { network: { state: 'not-via-vpc-endpoint', assumptionId: 'other' } } } }, false],
    ['another session policy', { ...NAMED, requests: { [IDENTITY]: { sessionPolicy: { state: 'none', assumptionId: 'other' } } } }, false],
    ['another role', { ...NAMED, requests: { [IDENTITY]: { resourceArn: CALLER } } }, false],
    ['the action of the step again', { ...NAMED, requests: { [IDENTITY]: { action: 'sts:AssumeRole' } } }, false],
  ])('%s', async (_name, c, one) => {
    const { input, claim } = await classify(c);
    expect(reasons(claim, IDENTITY)).toEqual(one ? [] : ['request-mismatch']);
    expect((await verify(claim, input)).outcome).toBe(one ? 'VALIDATED' : 'UNKNOWN');
    if (one) return;
    const plain = await classify(NAMED);
    const f = await verify({ ...structuredClone(plain.claim), binding: claim.binding }, input);
    expect(f.status).toBe('FAILED');
    expect(['the requests of the step are not about one call', 'the request is not the act of the step']).toContain(f.positions[1]?.detail);
  });

  it('are named after the step, and a name that is taken or not needed is refused', async () => {
    const plain = historyCase({ ...base, requests: { [IDENTITY]: {} } }, evaluator);
    expect(await classifyHistory(plain)).toEqual({ ok: false, issues: [`requests: ${IDENTITY} is a permission that its step does not need`] });
    const h = historyCase({ ...base, returns: true }, evaluator);
    const renamed = JSON.parse(JSON.stringify(h.history).replaceAll('"stepId":"s3"', `"stepId":"${IDENTITY}"`)) as HistoryInput['history'];
    expect(await classifyHistory({ ...h, history: renamed })).toEqual({ ok: false, issues: ['history: a step has the name of a part of another'] });
  });
});

describe('a request of one of these permissions alone', () => {
  const alone = async (action: string, c: Case): Promise<unknown[]> => {
    const input = supplied({ ...c, spec: { action, ...c.spec } }, evaluator);
    const r = await classifyRequest(input);
    if (!r.ok) throw new Error(r.issues.join('; '));
    const v = await verifyRequestClassification({ classification: r.value, spec: input.spec, domains: input.domains, snapshot: input.snapshot, evaluator, profileDigest: PROFILE, read: reader(input.store) });
    return [r.value.engineStatus, v.status, v.outcome];
  };
  it('is decided like the assumption, and is not the assumption', async () => {
    const c: Case = { ...asSession(), inline: { ask: doc(may(SET)) }, trust: doc(trusting(SET)) };
    expect(await alone(SET, c)).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
    expect(await alone(TAG, c)).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    expect(await alone('sts:AssumeRole', c)).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    expect((await alone('sts:SetContext', c))[2]).toBe('UNKNOWN');
  });
  const LIMIT = `arn:aws:iam::${MEMBER}:policy/limit`;
  const other = { Effect: 'Allow', Action: 's3:*', Resource: '*' };
  describe.each([SET, TAG])('%s', (action) => {
    /** What the caller has in its own policy and in its boundary, and whom the trust policy names. */
    const asked = (who: object | string, own: object, limit: object | null): Case => ({ ...asSession(), world: {
      ...asSession().world,
      managedPolicies: limit === null ? [] : [{ arn: LIMIT, doc: doc(limit) }],
      principals: [
        { arn: CALLER, type: 'role', trust: doc(trusting(BOTH)), inline: { ask: doc(own) }, boundary: limit === null ? null : LIMIT },
        { arn: TARGET, type: 'role', trust: doc({ Effect: 'Allow', Principal: who, Action: BOTH }), boundary: null },
      ],
    } });
    const [YES, NO, OPEN] = [['allowed-in-every-region', 'VERIFIED', 'VALIDATED'], ['denied-in-every-region', 'VERIFIED', 'REJECTED'], ['unknown', 'VERIFIED', 'UNKNOWN']];
    it.each<[string, object | string, unknown[], unknown[]]>([
      ['the role', { AWS: CALLER }, OPEN, NO],
      ['the session', { AWS: SESSION }, OPEN, OPEN],
      ['everyone', '*', OPEN, OPEN],
      ['the account', ROOT, NO, NO],
    ])('needs both sides when the trust policy names %s', async (_name, who, withoutOwn, pastBoundary) => {
      expect(await alone(action, asked(who, may(BOTH), null))).toEqual(YES);
      expect(await alone(action, asked(who, may(BOTH), may(BOTH)))).toEqual(YES);
      expect(await alone(action, asked(who, other, null))).toEqual(withoutOwn);
      expect(await alone(action, asked(who, may(BOTH), other))).toEqual(pastBoundary);
      expect(await alone(action, asked(who, deny(undefined, { Action: action }), null))).toEqual(NO);
    });

    it('may be in a policy of a group of the user', async () => {
      const user = async (c: GroupCase): Promise<unknown[]> => {
        const r = await classifySuppliedRequest(suppliedByUser({ spec: { action }, trust: doc(trusting(BOTH)), ...c }, evaluator));
        if (!r.ok) throw new Error(r.issues.join('; '));
        return [r.value.classification.engineStatus, r.value.verification.verificationStatus, r.value.outcome];
      };
      const named = doc(trusting(BOTH, undefined, { AWS: BOB }));
      expect(await user({ ops: { ask: doc(may(BOTH)) } })).toEqual(YES);
      expect(await user({ ops: { ask: doc(may(BOTH)) }, trust: named })).toEqual(YES);
      expect(await user({ ops: { ask: doc(other) }, trust: named })).toEqual(OPEN);
      expect(await user({ ops: { ask: doc(other) } })).toEqual(NO);
    });

    it('is not concluded when the evaluator names no statement of the trust policy', async () => {
      const input = supplied({ ...asked(ROOT, may(BOTH), null), spec: { action, ...asSession().spec } }, evaluator);
      const silent: typeof input.evaluator = { dispose: () => Promise.resolve(), evaluate: async (call) => {
        const run = await evaluator.evaluate(call);
        const { observation } = run;
        return observation.kind === 'evaluated' ? { ...run, observation: { ...observation, grants: observation.grants.filter((g) => g.policyClass !== 'trust') } } : run;
      } };
      const r = await classifyRequest({ ...input, evaluator: silent });
      expect(r.ok && [r.value.engineStatus, r.value.reasons.map((x) => x.code)]).toEqual(['unknown', ['permission-in-one-policy']]);
    });

    it('does not take a grant of the trust policy alone from a claim', async () => {
      const given = async (c: Case) => {
        const input = supplied({ ...c, spec: { action, ...c.spec } }, evaluator);
        const r = await classifyRequest(input);
        if (!r.ok) throw new Error(r.issues.join('; '));
        return { input, claim: r.value };
      };
      const check = async (own: object, limit: object | null, kept: (policyClass: string | undefined) => boolean): Promise<unknown[]> => {
        const { input, claim } = await given(asked({ AWS: SESSION }, own, limit));
        const { claim: donor } = await given(asked({ AWS: SESSION }, may(BOTH), limit === null ? null : may(BOTH)));
        const forged = { ...donor, binding: claim.binding, policies: claim.policies, cells: donor.cells.map((x) => ({ ...x, decisive: x.decisive.filter((d) => kept(donor.policies[d.policy]?.policyClass)) })) };
        const v = await verifyRequestClassification({ classification: forged, spec: input.spec, domains: input.domains, snapshot: input.snapshot, evaluator, profileDigest: PROFILE, read: reader(input.store) });
        return [claim.reasons.map((r) => r.code), v.status, v.outcome, v.checks.filter((x) => x.status !== 'pass').map((x) => x.id)];
      };
      expect(await check(other, null, (p) => p === 'trust')).toEqual([['permission-in-one-policy'], 'FAILED', 'UNKNOWN', ['both-sides']]);
      expect(await check(may(BOTH), other, (p) => p !== 'permissions-boundary')).toEqual([['permission-in-one-policy'], 'FAILED', 'UNKNOWN', ['both-sides']]);
      expect(await check(may(BOTH), null, (p) => p !== 'trust')).toEqual([[], 'FAILED', 'UNKNOWN', ['both-sides']]);
    });
  });

  it('leaves the role assumption alone as AWS says: one grant is enough in one account', async () => {
    const c: Case = { ...asSession(), inline: { ask: doc(other) }, trust: doc(trusting(BOTH, undefined, { AWS: SESSION })) };
    expect(await alone('sts:AssumeRole', c)).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
  });

  it('that the assumption needs is not taken for granted', async () => {
    const input = supplied({ spec: { declaredContext: [assumed('sts:SourceIdentity', 'carol')] } }, evaluator);
    const r = await classifyRequest({ ...input, apart: [SET] });
    if (!r.ok) throw new Error(r.issues.join('; '));
    expect(r.value.engineStatus).toBe('allowed-in-every-region');
    const ask = (apart?: ReadonlySet<string>) => verifyRequestClassification({ classification: r.value, spec: input.spec, domains: input.domains, snapshot: input.snapshot, evaluator, profileDigest: PROFILE, read: reader(input.store), ...(apart === undefined ? {} : { apart }) });
    expect((await ask()).outcome).toBe('UNKNOWN');
    expect((await ask(new Set([TAG]))).outcome).toBe('UNKNOWN');
    expect((await ask(new Set([SET]))).outcome).toBe('VALIDATED');
  });
});
