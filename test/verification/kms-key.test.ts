// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `kms:Decrypt` with one key: the policy of the key, which always takes part,
 * the policies of the caller, the declared absence of grants, and the call
 * that Amazon S3 makes for the caller. By the engine and by the verifier;
 * synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification, type SuppliedRequestInput } from '../../src/application/request-exposure.js';
import type { DeclaredKeyDomain, RequestSpec, ScopedIdentity } from '../../src/domain/index.js';
import { EvidenceView } from '../../src/verification/evidence-view.js';
import { policySet } from '../../src/verification/reconstruct.js';
import { MEMBER, MEMBER2, ORG_ID, type PrincipalSpec, type ResourceSpec } from '../validation/world.js';
import { CALLER, SESSION, asSession, assumed, doc, environment, inOrganization, supplied, type Case } from './request-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(async () => {
  await evaluator.dispose();
});

const DECRYPT = 'kms:Decrypt';
const KEY = `arn:aws:kms:eu-west-1:${MEMBER}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
const LIMIT = `arn:aws:iam::${MEMBER}:policy/limit`;
const OBJECT = 'arn:aws:s3:::data-1/reports/a.txt';
const NO_GRANTS = { state: 'none', assumptionId: 'no-grants' } as const;
const BY_S3 = { state: 'by-amazon-s3', assumptionId: 'read-from-s3' } as const;
const ROOT = { AWS: `arn:aws:iam::${MEMBER}:root` };
const on = (Effect: 'Allow' | 'Deny', Condition?: object, extra: object = {}): object => ({ Effect, Action: DECRYPT, Resource: KEY, ...(Condition === undefined ? {} : { Condition }), ...extra });
const says = (Effect: 'Allow' | 'Deny', Principal: unknown, Condition?: object, extra: object = {}): object => ({ Effect, Principal, Action: DECRYPT, Resource: '*', ...(Condition === undefined ? {} : { Condition }), ...extra });
/** What AWS writes for a new key: the account decides with its own policies. */
const ACCOUNT = { Effect: 'Allow', Principal: ROOT, Action: 'kms:*', Resource: '*' };
const NOTHING = doc({ Effect: 'Allow', Action: 'iam:GetRole', Resource: '*' });

interface Setting {
  readonly own?: object;
  readonly key?: object | null | 'unknown';
  readonly manager?: string | null;
  readonly grants?: RequestSpec['keyGrants'] | null;
  readonly boundary?: object;
  readonly session?: boolean;
  readonly spec?: Case['spec'];
  readonly domains?: readonly DeclaredKeyDomain[];
  readonly world?: Case['world'];
  readonly account?: string;
}
function setting(s: Setting): Case {
  const asked = s.session === true ? asSession() : {};
  const account = s.account ?? MEMBER;
  const arn = KEY.replace(MEMBER, account);
  const principals: PrincipalSpec[] = [{ arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: ROOT, Action: 'sts:AssumeRole' }), inline: { own: s.own ?? doc(on('Allow')) }, boundary: s.boundary === undefined ? null : LIMIT }];
  const manager = s.manager === undefined ? 'CUSTOMER' : s.manager;
  const resources = [{ arn, type: 'key', account, policy: s.key === undefined ? doc(ACCOUNT) : s.key, ...(manager === null ? {} : { attributes: [{ name: 'KeyManager', value: manager }] }) }] as unknown as ResourceSpec[];
  return {
    ...(s.domains === undefined ? {} : { domains: s.domains }),
    spec: { ...asked.spec, action: DECRYPT, resourceArn: arn, resourceAccountId: account, ...(s.grants === null ? {} : { keyGrants: s.grants ?? NO_GRANTS }), ...s.spec },
    world: { ...asked.world, principals, resources, managedPolicies: s.boundary === undefined ? [] : [{ arn: LIMIT, doc: s.boundary }], ...s.world },
  };
}
async function classified(input: SuppliedRequestInput) {
  const r = await classifySuppliedRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  const { outcome, dependsOn, classification: claim, verification } = r.value;
  return { outcome, verification: verification.verificationStatus, dependsOn, reasons: claim.reasons.map((x) => x.code), claim, checks: verification.checks.filter((c) => c.status !== 'pass').map((c) => c.detail) };
}
const outcome = (s: Setting) => classified(supplied(setting(s), evaluator));
const short = async (s: Setting): Promise<unknown[]> => {
  const r = await outcome(s);
  return [r.outcome, r.verification, r.reasons];
};
/** What the verifier says of the claim of one setting, given as the claim of another. */
async function borrowed(from: Setting, to: Setting) {
  const { claim } = await outcome(from);
  const input = supplied(setting(to), evaluator);
  const own = (await classified(input)).claim;
  const e = await exposeClassification({ ...claim, binding: own.binding }, input);
  if (!e.ok) throw new Error(e.issues.join('; '));
  return [e.value.outcome, e.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => c.detail)];
}
const VALIDATED = ['VALIDATED', 'VERIFIED', []];
const REJECTED = ['REJECTED', 'VERIFIED', []];
const by = (...declaredContext: RequestSpec['declaredContext']): NonNullable<Case['spec']> => ({ network: BY_S3, declaredContext });

describe('a key of the account of the caller', () => {
  it('is used when its policy allows the caller, or allows the account and a policy of the caller allows', async () => {
    for (const session of [false, true]) {
      expect(await short({ session })).toEqual(VALIDATED);
      expect(await short({ session, own: NOTHING, key: doc(says('Allow', { AWS: CALLER })) })).toEqual(VALIDATED);
      expect(await short({ session, own: NOTHING })).toEqual(REJECTED);
      // The policies of the caller grant nothing when the policy of the key does not name the account.
      expect(await short({ session, key: doc(says('Allow', { AWS: `arn:aws:iam::${MEMBER}:role/other` })) })).toEqual(REJECTED);
      expect(await short({ session, key: doc({ ...ACCOUNT, Action: 'kms:Describe*' }) })).toEqual(REJECTED);
    }
  });

  it('says on what the denial rests', async () => {
    const basis = async (s: Setting) => (await outcome(s)).claim.cells.map((c) => c.basis);
    expect(await basis({ own: NOTHING })).toEqual(['complete-grant-sources']);
    expect(await basis({ key: doc(says('Allow', { AWS: `arn:aws:iam::${MEMBER}:role/other` })) })).toEqual(['required-resource-grant']);
  });

  it('is denied by a Deny of either, by the boundary and by what the organization allows', async () => {
    for (const session of [false, true]) {
      expect(await short({ session, own: doc(on('Allow'), on('Deny')) })).toEqual(REJECTED);
      for (const who of ['*', { AWS: CALLER }]) expect(await short({ session, key: doc(ACCOUNT, says('Deny', who)) }), JSON.stringify(who)).toEqual(REJECTED);
      // The evaluator denies this too, but does not say which statement does.
      expect(await short({ session, key: doc(ACCOUNT, says('Deny', ROOT)) })).toEqual(['UNKNOWN', 'VERIFIED', ['deny-not-robust']]);
      expect(await short({ session, boundary: NOTHING })).toEqual(REJECTED);
      expect(await short({ session, boundary: doc(on('Allow')) })).toEqual(VALIDATED);
      expect(await short({ session, world: inOrganization({ 'p-nodecrypt1': doc({ Effect: 'Deny', Action: 'kms:*', Resource: '*' }) }) })).toEqual(REJECTED);
      expect(await short({ session, world: inOrganization({}, { 'p-nodecrypt2': doc({ Effect: 'Deny', Principal: '*', Action: 'kms:*', Resource: '*' }) }) })).toEqual(REJECTED);
      expect(await short({ session, world: inOrganization() })).toEqual(VALIDATED);
    }
  });

  it('is not limited by the organization when AWS manages it', async () => {
    const world = inOrganization({}, { 'p-nodecrypt2': doc({ Effect: 'Deny', Principal: '*', Action: 'kms:*', Resource: '*' }) });
    expect(await short({ manager: 'AWS', world })).toEqual(VALIDATED);
    expect((await outcome({ manager: null, world })).outcome).toBe('UNKNOWN');
    expect((await borrowed({ world }, { manager: null, world }))).toEqual(['UNKNOWN', ['who manages the key is not established']]);
    // Outside an organization, who manages the key changes nothing.
    expect(await short({ manager: null })).toEqual(VALIDATED);
  });

  it('is open to a grant until the request says that there is none', async () => {
    expect(await short({ grants: null })).toEqual(VALIDATED);
    expect((await outcome({ grants: null, own: NOTHING })).reasons).toContain('unmodelled-grant-source');
    expect((await outcome({ grants: null, key: doc(says('Allow', { AWS: `arn:aws:iam::${MEMBER}:role/other` })) })).reasons).toContain('unmodelled-grant-source');
    // A grant only allows: a Deny, and what limits everyone, hold without the declaration.
    expect(await short({ grants: null, own: doc(on('Allow'), on('Deny')) })).toEqual(REJECTED);
    const listed = (await outcome({ own: NOTHING })).claim.assumptions;
    expect(listed).toContainEqual({ assumptionId: 'no-grants', subject: 'the key has no grants' });
    for (const from of [{ own: NOTHING }, { key: doc(says('Allow', { AWS: `arn:aws:iam::${MEMBER}:role/other` })) }]) expect((await borrowed(from, { ...from, grants: null }))[1]).toContain('the evaluator names a missing policy that is there, or an ACL or a grant of the key may allow');
  });

  it('stays open when its policy, its account or its evidence does', async () => {
    for (const s of [{ key: null }, { key: 'unknown' }, { account: MEMBER2, world: inOrganization() }] as const) expect((await outcome(s)).outcome, JSON.stringify(s)).toBe('UNKNOWN');
    expect((await outcome({ spec: { resourceArn: KEY.replace('1234abcd', 'ffffabcd') } })).outcome).toBe('UNKNOWN');
    expect((await outcome({ spec: { resourceArn: `arn:aws:kms:eu-west-1:${MEMBER}:alias/data` } })).outcome).toBe('UNKNOWN');
    expect((await outcome({ spec: { action: 'kms:Encrypt' } })).outcome).toBe('UNKNOWN');
    expect((await outcome({ spec: { network: { state: 'unknown' } } })).outcome).toBe('UNKNOWN');
  });

  it('always has a policy: the verifier does not take its absence for one that says nothing', async () => {
    const { snapshot, store } = supplied(setting({ key: null }), evaluator);
    const [caller, key] = [CALLER, KEY].map((arn) => snapshot.identities.find((i) => i.arn === arn)) as [ScopedIdentity, ScopedIdentity];
    const read = async (ref: Parameters<typeof store.read>[0]) => {
      const got = await store.read(ref);
      return got.ok ? got.value : null;
    };
    const of = (resource: 'bucket' | 'key') => policySet(new EvidenceView(snapshot), read, caller, key, MEMBER, MEMBER, 'read', { trust: false, resource, rcp: true });
    expect(await of('key')).toEqual({ ok: false, reason: 'the policy of the key is not established' });
    expect((await of('bucket')).ok).toBe(true);
    expect(await borrowed({ own: NOTHING }, { own: NOTHING, key: null })).toEqual(['UNKNOWN', ['the policy of the key is not established']]);
  });

  it('has the account of the caller as a key of its context', async () => {
    const limited = (account: string): Setting => ({ own: NOTHING, key: doc(says('Allow', { AWS: '*' }, { StringEquals: { 'kms:CallerAccount': account } })) });
    expect(await short(limited(MEMBER))).toEqual(VALIDATED);
    expect(await short(limited(MEMBER2))).toEqual(REJECTED);
    expect((await outcome({ ...limited(MEMBER2), spec: { declaredContext: [assumed('kms:CallerAccount', MEMBER2)] } })).outcome).toBe('UNKNOWN');
  });

  it('is what the declarations are about, and nothing else is', async () => {
    const role = { action: 'sts:AssumeRole', resourceArn: `arn:aws:iam::${MEMBER}:role/target` };
    const refused = await classifySuppliedRequest(supplied({ spec: { ...role, keyGrants: NO_GRANTS } }, evaluator));
    expect(refused.ok ? refused.value.outcome : 'refused').not.toBe('VALIDATED');
    expect(refused.ok ? refused.value.classification.reasons.map((r) => r.code) : []).toContain('input:key-grants-not-applicable');
    const made = await classified(supplied({ spec: { ...role, network: BY_S3 } }, evaluator));
    expect([made.claim.engineStatus, made.claim.coverage.find((c) => c.policyClass === 'vpc-endpoint')?.applicability]).toEqual(['unknown', 'unknown']);
    const plain = supplied({ spec: role }, evaluator);
    const { claim } = await classified(plain);
    for (const [change, why] of [[{ keyGrants: NO_GRANTS }, 'the grants of a key are declared for what is not a key'], [{ network: BY_S3 }, 'Amazon S3 is said to make a call that is not one with a key']] as const) {
      const input = supplied({ spec: { ...role, ...change } }, evaluator);
      const own = (await classified(input)).claim;
      const e = await exposeClassification({ ...claim, binding: own.binding }, input);
      expect(e.ok ? e.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => c.detail) : [], why).toEqual([why]);
    }
  });
});

describe('a call that Amazon S3 makes for the caller', () => {
  const only = (Condition: object): object => doc(says('Allow', { AWS: CALLER }, Condition));

  it('says which service makes it, in the region of the key', async () => {
    for (const Condition of [{ StringEquals: { 'kms:ViaService': 's3.eu-west-1.amazonaws.com' } }, { Bool: { 'aws:ViaAWSService': 'true' } }]) {
      expect(await short({ key: only(Condition), own: NOTHING, spec: by() })).toEqual(VALIDATED);
      // Of a call that the caller makes itself nobody says it.
      const direct = await outcome({ key: only(Condition), own: NOTHING });
      expect([direct.outcome, direct.claim.keys.map((k) => k.classification)]).toEqual(['UNKNOWN', ['U']]);
    }
    for (const Condition of [{ StringEquals: { 'kms:ViaService': 's3.us-east-1.amazonaws.com' } }, { StringEquals: { 'kms:ViaService': 'ec2.eu-west-1.amazonaws.com' } }, { Bool: { 'aws:ViaAWSService': 'false' } }]) expect(await short({ key: only(Condition), own: NOTHING, spec: by() }), JSON.stringify(Condition)).toEqual(REJECTED);
    for (const other of [assumed('kms:ViaService', 'ec2.eu-west-1.amazonaws.com'), assumed('aws:ViaAWSService', 'false')]) expect((await outcome({ spec: by(other) })).outcome).toBe('UNKNOWN');
  });

  it('works with the policy that AWS gives to its own key for Amazon S3', async () => {
    const managed = doc(says('Allow', { AWS: '*' }, { StringEquals: { 'kms:CallerAccount': MEMBER, 'kms:ViaService': 's3.eu-west-1.amazonaws.com' } }, { Action: ['kms:Decrypt', 'kms:GenerateDataKey*'] }));
    expect(await short({ manager: 'AWS', key: managed, own: NOTHING, spec: by() })).toEqual(VALIDATED);
    expect((await outcome({ manager: 'AWS', key: managed, own: NOTHING })).outcome).toBe('UNKNOWN');
  });

  it('lists its declaration', async () => {
    expect((await outcome({ spec: by() })).claim.assumptions).toContainEqual({ assumptionId: 'read-from-s3', subject: 'policy class vpc-endpoint' });
  });

  it('leaves open what is not declared of the network and of the services that called', async () => {
    for (const Condition of [{ IpAddress: { 'aws:SourceIp': '10.0.0.0/8' } }, { StringEquals: { 'aws:SourceVpce': 'vpce-0a1b' } }, { StringEquals: { 'aws:SourceVpc': 'vpc-0a1b' } }, { 'ForAnyValue:StringEquals': { 'aws:CalledVia': 's3.amazonaws.com' } }, { StringEquals: { 'aws:CalledViaLast': 's3.amazonaws.com' } }]) {
      expect((await outcome({ own: doc(on('Allow'), on('Deny', Condition)), spec: by() })).outcome, JSON.stringify(Condition)).toBe('UNKNOWN');
      expect((await outcome({ own: doc(on('Allow', Condition)), spec: by() })).outcome, JSON.stringify(Condition)).toBe('UNKNOWN');
    }
    // Alone, the request can have any address, or none.
    const from = await outcome({ own: doc(on('Allow', { Null: { 'aws:SourceIp': 'true' } })), spec: by(environment('aws:SourceIp')) });
    expect([from.outcome, from.dependsOn]).toEqual(['CONDITIONAL', 'aws:sourceip']);
  });

  const [ONE, ALL] = ['kms:EncryptionContext:aws:s3:arn', 'kms:EncryptionContextKeys'];
  const VIA = ['aws:CalledVia', 'aws:CalledViaFirst', 'aws:CalledViaLast'];
  const domain = (key: string, values: string[], over: Partial<DeclaredKeyDomain> = {}): DeclaredKeyDomain => ({ key, valued: 'single', values, absent: false, empty: false, assumptionId: 'one-of-these', ...over });
  /** A policy that denies whatever the key holds, and reads it. */
  const reads = (key: string): object => doc(on('Deny'), on('Allow', { Null: { [key]: 'false' } }));
  /** A declaration that the request itself contradicts: the engine says so, and the verifier does not accept a claim that hides it. */
  const refused = async (key: string, said: Setting): Promise<void> => {
    const s: Setting = { own: reads(key), ...said };
    const r = await outcome(s);
    expect([r.outcome, r.verification, [...new Set(r.reasons)]], JSON.stringify(said)).toEqual(['UNKNOWN', 'VERIFIED', [said.domains === undefined ? 'context-inconsistent-with-evidence' : 'domain-against-evidence']]);
    const [outcomeOf, checks] = await borrowed({ own: reads(key), spec: { ...s.spec, declaredContext: [] } }, s);
    expect(outcomeOf).toBe('UNKNOWN');
    expect(JSON.stringify(checks), JSON.stringify(said)).toMatch(/(?:declaration|domain) of [^"]* contradicts the request/u);
  };

  it('names Amazon S3 as the service that calls, and has no endpoint of the request before it', async () => {
    for (const key of VIA) {
      const value = key === 'aws:CalledVia' ? ['s3.amazonaws.com'] : 's3.amazonaws.com';
      const wants = doc(on('Allow', { [key === 'aws:CalledVia' ? 'ForAnyValue:StringEquals' : 'StringEquals']: { [key]: 's3.amazonaws.com' } }));
      expect(await short({ own: wants, spec: by(assumed(key, value)) }), key).toEqual(VALIDATED);
      for (const other of [null, 'athena.amazonaws.com', ['athena.amazonaws.com', 's3.amazonaws.com']]) await refused(key, { spec: by(assumed(key, other)) });
      await refused(key, { spec: by(), domains: [domain(key, ['s3.amazonaws.com'], { absent: true })] });
      // It does not vary either: no outcome depends on it.
      expect((await outcome({ own: wants, spec: by(environment(key)) })).outcome, key).toBe('UNKNOWN');
    }
    for (const key of ['aws:SourceVpce', 'aws:SourceVpc', 'aws:VpcSourceIp', 'aws:VpceAccount']) {
      expect(await short({ own: doc(on('Allow', { Null: { [key]: 'true' } })), spec: by(assumed(key, null)) }), key).toEqual(VALIDATED);
      await refused(key, { spec: by(assumed(key, 'x-0a1b')) });
      await refused(key, { spec: by(), domains: [domain(key, ['x-0a1b'], { absent: true })] });
      expect((await outcome({ own: doc(on('Allow', { StringEquals: { [key]: 'x-0a1b' } })), spec: by(environment(key)) })).outcome, key).toBe('UNKNOWN');
    }
  });

  it('is sent to the region of the key, as every request with one', async () => {
    const wants = doc(on('Allow', { StringEquals: { 'aws:RequestedRegion': 'eu-west-1' } }));
    for (const spec of [(...d: RequestSpec['declaredContext']) => by(...d), (...declaredContext: RequestSpec['declaredContext']) => ({ declaredContext })]) {
      expect(await short({ own: wants, spec: spec(assumed('aws:RequestedRegion', 'eu-west-1')) })).toEqual(VALIDATED);
      for (const other of ['us-east-1', null]) await refused('aws:RequestedRegion', { spec: spec(assumed('aws:RequestedRegion', other)) });
      await refused('aws:RequestedRegion', { spec: spec(), domains: [domain('aws:RequestedRegion', ['eu-west-1', 'us-east-1'])] });
      expect((await outcome({ own: wants, spec: spec(environment('aws:RequestedRegion')) })).outcome).toBe('UNKNOWN');
    }
  });

  it('has the ARN of the object or of its bucket in the encryption context', async () => {
    for (const other of [null, 'arn:aws:sns:::data-1', 'arn:aws-cn:s3:::data-1']) await refused(ONE, { spec: by(assumed(ONE, other)) });
    await refused(ONE, { spec: by(), domains: [domain(ONE, [OBJECT], { absent: true })] });
    expect((await outcome({ own: doc(on('Allow', { StringEquals: { [ONE]: OBJECT } })), spec: by(environment(ONE)) })).outcome).toBe('UNKNOWN');
    const wants = doc(on('Allow', { 'ForAnyValue:StringEquals': { [ALL]: 'aws:s3:arn' } }));
    for (const names of [['aws:s3:arn'], ['department', 'aws:s3:arn']]) expect(await short({ own: wants, spec: by(assumed(ALL, names)) })).toEqual(VALIDATED);
    for (const names of [null, [], ['department']]) await refused(ALL, { spec: by(assumed(ALL, names)) });
    expect(await short({ own: wants, spec: by(), domains: [domain(ALL, ['aws:s3:arn'], { valued: 'multi' })] })).toEqual(VALIDATED);
    for (const d of [domain(ALL, ['aws:s3:arn', 'department'], { valued: 'multi' }), domain(ALL, ['aws:s3:arn'], { valued: 'multi', empty: true })]) await refused(ALL, { spec: by(), domains: [d] });
    expect((await outcome({ own: wants, spec: by(environment(ALL)) })).outcome).toBe('UNKNOWN');
  });

  it('lists the keys of the encryption context as it says them one by one, whoever calls', async () => {
    const [part, other] = ['kms:EncryptionContext:Department', 'kms:EncryptionContext:project'];
    const spec = (...declaredContext: RequestSpec['declaredContext']): NonNullable<Case['spec']> => ({ declaredContext });
    const wants = doc(on('Allow', { StringEquals: { [part]: 'hr' }, 'ForAllValues:StringEquals': { [ALL]: ['Department'] }, Null: { [ALL]: 'false', [other]: 'true' } }));
    expect(await short({ own: wants, spec: spec(assumed(part, 'hr'), assumed(other, null), assumed(ALL, ['Department'])) })).toEqual(VALIDATED);
    // Nothing is known of either alone.
    for (const said of [assumed(ALL, null), assumed(ALL, ['project'])]) expect((await outcome({ own: doc(on('Allow')), spec: spec(said) })).outcome).toBe('VALIDATED');
    for (const names of [null, ['project']]) await refused(ALL, { spec: spec(assumed(part, 'hr'), assumed(ALL, names)) });
    await refused(ALL, { spec: spec(assumed(other, null), assumed(ALL, ['project'])) });
    await refused(part, { spec: spec(assumed(ALL, ['Department'])), domains: [domain(part, ['hr'], { absent: true })] });
    await refused(part, { spec: spec(assumed(ALL, ['project'])), domains: [domain(part, ['hr'])] });
    await refused(ALL, { spec: spec(assumed(part, 'hr')), domains: [domain(ALL, ['Department', 'project'], { valued: 'multi' })] });
    // The list and one of its keys cannot each go through a domain.
    const both = doc(on('Allow', { StringEquals: { [part]: 'hr' }, 'ForAllValues:StringEquals': { [ALL]: ['project'] } }));
    for (const domains of [[domain(part, ['hr']), domain(ALL, ['project'], { valued: 'multi' })], [domain(part, ['hr'])], [domain(ALL, ['project'], { valued: 'multi' })]]) {
      const open = [environment(part), environment(ALL)].filter((d) => !domains.some((x) => x.key === d.key));
      const r = await outcome({ own: both, spec: spec(...open), domains });
      expect([r.outcome, r.verification, r.reasons], JSON.stringify(domains)).toEqual(['UNKNOWN', 'VERIFIED', ['domain-against-evidence']]);
      expect((await borrowed({ own: both, spec: spec(assumed(part, 'hr'), assumed(ALL, ['Department'])) }, { own: both, spec: spec(...open), domains }))[1], JSON.stringify(domains)).toEqual([expect.stringContaining('another key about the same thing varies')]);
    }
    expect((await outcome({ own: doc(on('Allow', { StringEquals: { [part]: 'hr', [other]: 'x' } })), spec: spec(), domains: [domain(part, ['hr']), domain(other, ['x'])] })).outcome).toBe('VALIDATED');
    await refused(ALL, { spec: spec(assumed(other, null)), domains: [domain(ALL, ['project'], { valued: 'multi' })] });
    const varies = async (own: object, ...d: RequestSpec['declaredContext']) => {
      const r = await outcome({ own, spec: spec(...d) });
      return [r.outcome, r.verification, r.dependsOn];
    };
    const one = doc(on('Allow', { StringEquals: { [part]: 'hr' } }));
    expect(await varies(one, assumed(ALL, ['Department']), environment(part))).toEqual(['CONDITIONAL', 'VERIFIED', part.toLowerCase()]);
    expect(await varies(one, assumed(ALL, ['project']), environment(part))).toEqual(['UNKNOWN', 'VERIFIED', null]);
    expect(await varies(doc(on('Allow', { 'ForAnyValue:StringEquals': { [ALL]: 'x' } })), assumed(part, 'hr'), environment(ALL))).toEqual(['UNKNOWN', 'VERIFIED', null]);
    expect(await varies(doc(on('Allow', { 'ForAnyValue:StringEquals': { [ALL]: 'x' } })), environment(ALL))).toEqual(['CONDITIONAL', 'VERIFIED', ALL.toLowerCase()]);
    // The claim that depends on a key which the request fixes is not accepted.
    const any = doc(on('Allow', { 'ForAnyValue:StringEquals': { [ALL]: 'x' } }));
    const last = doc(on('Allow', { StringEquals: { 'aws:CalledViaLast': 's3.amazonaws.com' } }));
    for (const [own, varying, from, to] of [
      [any, environment(ALL), {}, spec(assumed(part, 'hr'))],
      [one, environment(part), {}, spec(assumed(ALL, ['project']))],
      [last, environment('aws:CalledViaLast'), {}, by()],
    ] as const) {
      const given = (s: NonNullable<Case['spec']>): Setting => ({ own, spec: { ...s, declaredContext: [...(s.declaredContext ?? []), varying] } });
      expect((await outcome(given(from))).outcome).toBe('CONDITIONAL');
      expect((await borrowed(given(from), given(to)))[0], varying.key).toBe('UNKNOWN');
    }
  });

  it('has the encryption context that the request declares', async () => {
    const context = 'kms:EncryptionContext:aws:s3:arn';
    const key = only({ StringEquals: { [context]: OBJECT } });
    expect((await outcome({ key, own: NOTHING, spec: by() })).outcome).toBe('UNKNOWN');
    expect(await short({ key, own: NOTHING, spec: by(assumed(context, OBJECT)) })).toEqual(VALIDATED);
    expect(await short({ key, own: NOTHING, spec: by(assumed(context, 'arn:aws:s3:::data-1')) })).toEqual(REJECTED);
  });

  it('is not another one', async () => {
    const via = { StringEquals: { 'kms:ViaService': 's3.eu-west-1.amazonaws.com' } };
    const claim: Setting = { key: only(via), own: NOTHING, spec: by() };
    for (const [key, Condition] of [['kms:viaservice', via], ['aws:viaawsservice', { Bool: { 'aws:ViaAWSService': 'true' } }]] as const) {
      expect(await borrowed({ ...claim, key: only(Condition) }, { ...claim, key: only(Condition), spec: {} })).toEqual(['UNKNOWN', [`key:0:states: ${key}: the possible states are not those established for the verification`]]);
    }
    expect((await borrowed(claim, { ...claim, session: true }))[0]).toBe('UNKNOWN');
    expect(SESSION).toContain(':assumed-role/');
    expect(ORG_ID.startsWith('o-')).toBe(true);
  });
});
