// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `s3:GetObject` on an object of a bucket: the policies of the caller, the
 * policy of the bucket and the declaration of who owns the object. By the
 * engine and by the verifier; synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification, type SuppliedRequestInput } from '../../src/application/request-exposure.js';
import { RequestSpec, type ScopedIdentity } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { keyApplicability } from '../../src/transitions/index.js';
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

const GET = 's3:GetObject';
const BUCKET = 'arn:aws:s3:::data-1';
const OBJECT = `${BUCKET}/reports/a.txt`;
const LIMIT = `arn:aws:iam::${MEMBER}:policy/limit`;
const OWNED = { state: 'bucket-owner', assumptionId: 'owned' } as const;
const ENFORCED = { state: 'bucket-owner-enforced', assumptionId: 'no-acls' } as const;
const on = (Effect: 'Allow' | 'Deny', Condition?: object, extra: object = {}): object => ({ Effect, Action: GET, Resource: `${BUCKET}/*`, ...(Condition === undefined ? {} : { Condition }), ...extra });
const says = (Effect: 'Allow' | 'Deny', Principal: unknown, Condition?: object): object => on(Effect, Condition, { Principal });
const ROOT = { AWS: `arn:aws:iam::${MEMBER}:root` };
const NOTHING = doc({ Effect: 'Allow', Action: 'iam:GetRole', Resource: '*' });

interface Setting {
  readonly own?: object;
  readonly bucket?: object | null | 'unknown';
  readonly owner?: RequestSpec['objectOwner'] | null;
  readonly boundary?: object;
  readonly session?: boolean;
  readonly spec?: Case['spec'];
  readonly domains?: Case['domains'];
  readonly world?: Case['world'];
  readonly account?: string;
}
function setting(s: Setting): Case {
  const asked = s.session === true ? asSession() : {};
  const account = s.account ?? MEMBER;
  const principals: PrincipalSpec[] = [{ arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: ROOT, Action: 'sts:AssumeRole' }), inline: { own: s.own ?? doc(on('Allow')) }, boundary: s.boundary === undefined ? null : LIMIT }];
  const resources: ResourceSpec[] = [{ arn: BUCKET, type: 'bucket', account, region: null, policy: s.bucket ?? null }];
  return {
    ...(s.domains === undefined ? {} : { domains: s.domains }),
    spec: { ...asked.spec, action: GET, resourceArn: OBJECT, resourceAccountId: account, ...(s.owner === null ? {} : { objectOwner: s.owner ?? OWNED }), ...s.spec },
    world: { ...asked.world, principals, resources, managedPolicies: s.boundary === undefined ? [] : [{ arn: LIMIT, doc: s.boundary }], ...s.world },
  };
}
async function classified(input: SuppliedRequestInput) {
  const r = await classifySuppliedRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  const { outcome, dependsOn, classification: claim, verification } = r.value;
  return { outcome, verification: verification.verificationStatus, dependsOn, reasons: claim.reasons.map((x) => x.code), claim };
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
const open = (...reasons: string[]): unknown[] => ['UNKNOWN', 'VERIFIED', reasons];

describe('an object of a bucket of the account of the caller', () => {
  it('is granted by the policies of the caller or by the policy of the bucket', async () => {
    for (const session of [false, true]) {
      expect(await short({ session })).toEqual(VALIDATED);
      expect(await short({ session, own: NOTHING, bucket: doc(says('Allow', { AWS: CALLER })) })).toEqual(VALIDATED);
      expect(await short({ session, own: NOTHING, bucket: doc(says('Allow', '*')) })).toEqual(VALIDATED);
      expect(await short({ session, own: NOTHING, bucket: doc(says('Allow', { AWS: `arn:aws:iam::${MEMBER}:role/other` })), owner: ENFORCED })).toEqual(REJECTED);
    }
  });

  it('is denied by a Deny of either, by the boundary and by what the organization allows', async () => {
    for (const session of [false, true]) {
      expect(await short({ session, own: doc(on('Allow'), on('Deny')) })).toEqual(REJECTED);
      for (const who of ['*', { AWS: CALLER }]) expect(await short({ session, bucket: doc(says('Deny', who)) }), JSON.stringify(who)).toEqual(REJECTED);
      // The evaluator denies this too, but does not say which statement does.
      expect(await short({ session, bucket: doc(says('Deny', ROOT)) })).toEqual(open('deny-not-robust'));
      expect(await short({ session, bucket: doc(says('Deny', { Service: 'ec2.amazonaws.com' })) })).toEqual(VALIDATED);
      expect(await short({ session, boundary: NOTHING, owner: ENFORCED })).toEqual(REJECTED);
      expect(await short({ session, boundary: doc(on('Allow')) })).toEqual(VALIDATED);
      expect(await short({ session, world: inOrganization({ 'p-noreading1': doc({ Effect: 'Deny', Action: 's3:*', Resource: '*' }) }) })).toEqual(REJECTED);
      const rcp = (Resource: string): Case['world'] => inOrganization({}, { 'p-noreading2': doc({ Effect: 'Deny', Principal: '*', Action: 's3:*', Resource }) });
      expect(await short({ session, world: rcp('*') })).toEqual(REJECTED);
      expect(await short({ session, world: rcp('arn:aws:s3:::other/*') })).toEqual(VALIDATED);
    }
  });

  it('can be granted to a session past its boundary only by a policy that names the session', async () => {
    const past = (AWS: string): Setting => ({ session: true, own: NOTHING, boundary: NOTHING, bucket: doc(says('Allow', { AWS })), owner: ENFORCED });
    expect(await short(past(SESSION))).toEqual(VALIDATED);
    expect(await short(past(CALLER))).toEqual(REJECTED);
  });

  it('is read through a key that a policy names', async () => {
    const other = { StringNotEquals: { 'aws:SourceVpce': 'vpce-1' } };
    expect(await short({ bucket: doc(says('Deny', '*', other)) })).toEqual(REJECTED);
    expect(await short({ bucket: doc(says('Deny', '*', { IpAddress: { 'aws:SourceIp': '198.51.100.0/24' } })), spec: { declaredContext: [assumed('aws:SourceIp', '198.51.100.7')] } })).toEqual(REJECTED);
    const varies = await outcome({ bucket: doc(says('Deny', '*', { IpAddress: { 'aws:SourceIp': '198.51.100.0/24' } })), spec: { declaredContext: [environment('aws:SourceIp')] } });
    expect([varies.outcome, varies.dependsOn]).toEqual(['CONDITIONAL', 'aws:sourceip']);
    const tls = { Bool: { 'aws:SecureTransport': 'false' } };
    expect(await short({ bucket: doc(says('Deny', '*', tls)), spec: { declaredContext: [assumed('aws:SecureTransport', 'true')] } })).toEqual(VALIDATED);
    const tag = doc(on('Allow', { StringEquals: { 's3:ExistingObjectTag/kind': 'open' } }));
    expect((await outcome({ own: tag })).outcome).toBe('UNKNOWN');
    expect(['s3:ExistingObjectTag/kind', 's3:prefix'].map((key) => keyApplicability(key, 's3', GET).kind)).toEqual(['may-be-present', 'not-established']);
    expect(await short({ own: tag, spec: { declaredContext: [assumed('s3:ExistingObjectTag/kind', 'open')] } })).toEqual(VALIDATED);
  });

  it('is of the account that the evidence has for its bucket', async () => {
    const world = inOrganization();
    for (const [key, right] of [['aws:ResourceAccount', MEMBER], ['s3:ResourceAccount', MEMBER], ['aws:ResourceOrgID', ORG_ID]] as const) {
      expect(await short({ world, own: doc(on('Allow', { StringEquals: { [key]: right } })) }), key).toEqual(VALIDATED);
      const own = doc(on('Allow', { StringEquals: { [key]: 'another' } }));
      expect(await short({ world, own, owner: ENFORCED }), key).toEqual(REJECTED);
      const said = { world, own, owner: ENFORCED, spec: { declaredContext: [assumed(key, 'another')] } };
      expect((await outcome(said)).reasons, key).toContain('context-inconsistent-with-evidence');
      expect(await borrowed({ world, own: doc(on('Allow')), owner: ENFORCED }, { ...said, own: doc(on('Allow')) }), key).toEqual(['UNKNOWN', [`the declaration of ${key} contradicts the evidence`]]);
    }
  });
});

describe('who owns the object', () => {
  it('has to be declared for an Allow, and not for a Deny', async () => {
    expect(await short({ owner: null })).toEqual(open('object-owner-not-declared'));
    expect(await short({ owner: null, bucket: doc(says('Deny', '*')) })).toEqual(REJECTED);
    expect(await borrowed({}, { owner: null })).toEqual(['UNKNOWN', ['nobody says who owns the object', expect.any(String)]]);
  });

  it('is an assumption of the outcome', async () => {
    const assumptions = async (owner: Setting['owner']) => (await outcome({ owner: owner ?? OWNED })).claim.assumptions;
    expect(await assumptions(OWNED)).toContainEqual({ assumptionId: 'owned', subject: 'the account of the bucket owns the object' });
    expect(await assumptions(ENFORCED)).toContainEqual({ assumptionId: 'no-acls', subject: 'the account of the bucket owns the object, and the bucket has ACLs disabled' });
    expect(await borrowed({ owner: OWNED }, { owner: ENFORCED })).toEqual(['UNKNOWN', ['the listed assumptions, and what each is about, are those the conclusion rests on']]);
  });

  it('without ACLs, what no policy allows is denied; with them it is not known', async () => {
    expect(await short({ own: NOTHING, owner: ENFORCED })).toEqual(REJECTED);
    for (const owner of [OWNED, null]) expect(await short({ own: NOTHING, owner })).toEqual(open('unmodelled-grant-source'));
    const [outcomeOf, details] = await borrowed({ own: NOTHING, owner: ENFORCED }, { own: NOTHING, owner: OWNED });
    expect([outcomeOf, details]).toEqual(['UNKNOWN', ['the evaluator names a missing policy that is there, or an ACL or a grant of the key may allow', expect.any(String)]]);
    // A filter of the organization that allows nothing denies whatever an ACL grants.
    const closed = inOrganization({}, {});
    expect((await outcome({ own: NOTHING, owner: OWNED, world: closed })).outcome).toBe('UNKNOWN');
  });

  it('is not a declaration for anything else', async () => {
    const r = await outcome({ spec: { action: 'iam:PassRole', resourceArn: CALLER } });
    expect([r.outcome, r.reasons]).toEqual(['UNKNOWN', ['input:object-owner-not-applicable']]);
    const pass = { own: doc({ Effect: 'Allow', Action: '*', Resource: '*' }), owner: null, spec: { action: 'iam:PassRole', resourceArn: CALLER } } as const;
    expect(await short(pass)).toEqual(VALIDATED);
    expect(await borrowed(pass, { ...pass, owner: OWNED })).toEqual(['UNKNOWN', ['an owner is declared for what is not an object']]);
  });

  it.each([[{ state: 'unknown' }], [{ state: 'bucket-owner' }], [{ ...OWNED, more: 1 }], [null]])('has one form: %j is refused', (objectOwner) => {
    const { spec } = supplied(setting({}), evaluator);
    expect(RequestSpec.safeParse(spec).success).toBe(true);
    expect(RequestSpec.safeParse({ ...(spec as object), objectOwner }).success).toBe(false);
  });
});

describe('what stays open', () => {
  const OUTSIDE = { accounts: [{ id: MEMBER, membership: 'not-member' }, { id: MEMBER2, membership: 'not-member' }] } as const;

  it('a bucket of another account: Block Public Access may deny', async () => {
    const granted = { account: MEMBER2, world: OUTSIDE, bucket: doc(says('Allow', { AWS: CALLER })) };
    expect(await short(granted)).toEqual(open('unmodelled-deny-source'));
    expect(await borrowed({ bucket: granted.bucket }, granted)).toEqual(['UNKNOWN', ['the resource is of another account than the caller']]);
  });

  it('a bucket whose account or policy is not known, or that is not there', async () => {
    const same = { bucket: null };
    for (const [to, code, detail] of [
      [{ bucket: 'unknown' }, 'source-not-complete', 'the policy of the bucket is not evidenced'],
      [{ account: MEMBER2, spec: { resourceAccountId: MEMBER }, world: OUTSIDE }, 'resource-account-not-evidenced', 'the bucket is not evidenced in the account of the request'],
      [{ spec: { resourceArn: 'arn:aws:s3:::data-2/a.txt' } }, 'resource-account-not-evidenced', 'the caller or the target is not current'],
    ] as const) {
      expect((await outcome(to)).reasons, code).toContain(code);
      expect((await outcome(to)).outcome, code).toBe('UNKNOWN');
      expect(await borrowed(same, to), code).toEqual(['UNKNOWN', [detail]]);
    }
  });

  it.each<[string, string, string]>([
    ['the bucket', BUCKET, GET],
    ['every object', `${BUCKET}/*`, GET],
    ['objects by a pattern', `${BUCKET}/a?`, GET],
    ['another call', OBJECT, 's3:PutObject'],
    ['a version', OBJECT, 's3:GetObjectVersion'],
    ['an access point', `arn:aws:s3:eu-west-1:${MEMBER}:accesspoint/ap/object/a.txt`, GET],
  ])('a request for %s', async (_name, resourceArn, action) => {
    const to: Setting = { own: doc({ Effect: 'Allow', Action: '*', Resource: '*' }), spec: { resourceArn, action } };
    expect((await outcome(to)).outcome).toBe('UNKNOWN');
    const [shown, details] = await borrowed({ own: doc({ Effect: 'Allow', Action: '*', Resource: '*' }) }, to);
    expect([shown, (details as string[]).length]).toEqual(['UNKNOWN', 1]);
    expect((details as string[])[0]).toContain('are in the fragment');
  });

  it('a policy of the bucket that names its principal in another way', async () => {
    const other = `arn:aws:iam::${MEMBER}:role/other`;
    for (const statement of [
      { Effect: 'Deny', NotPrincipal: { AWS: other }, Action: GET, Resource: `${BUCKET}/*` },
      { Effect: 'Deny', NotPrincipal: { AWS: CALLER }, Action: GET, Resource: `${BUCKET}/*` },
      says('Allow', { CanonicalUser: 'a'.repeat(64) }),
      says('Deny', { Federated: 'cognito-identity.amazonaws.com' }),
      says('Deny', { AWS: `arn:aws:iam::${MEMBER}:role/deep/${CALLER.slice(CALLER.lastIndexOf('/') + 1)}` }),
    ]) {
      const input = supplied(setting({ bucket: doc(statement) }), evaluator);
      const r = await classified(input);
      expect(r.outcome, JSON.stringify(statement)).toBe('UNKNOWN');
      const [caller, bucket] = [CALLER, BUCKET].map((arn) => input.snapshot.identities.find((i) => i.arn === arn)) as [ScopedIdentity, ScopedIdentity];
      const read = async (ref: Parameters<typeof input.store.read>[0]) => {
        const got = await input.store.read(ref);
        return got.ok ? got.value : null;
      };
      expect((await policySet(new EvidenceView(input.snapshot), read, caller, bucket, MEMBER, MEMBER, 'read', { trust: false, resource: 'bucket', rcp: true })).ok, JSON.stringify(statement)).toBe(false);
    }
  });

  it('a policy of the bucket whose state in the evidence is open', async () => {
    const { snapshot, store } = supplied(setting({ bucket: doc(says('Deny', '*')) }), evaluator);
    const [caller, bucket] = [CALLER, BUCKET].map((arn) => snapshot.identities.find((i) => i.arn === arn)) as [ScopedIdentity, ScopedIdentity];
    const read = async (ref: Parameters<typeof store.read>[0]) => {
      const got = await store.read(ref);
      return got.ok ? got.value : null;
    };
    const from = (slots: typeof snapshot.policySlots) => policySet(new EvidenceView({ ...snapshot, policySlots: slots }), read, caller, bucket, MEMBER, MEMBER, 'read', { trust: false, resource: 'bucket', rcp: true });
    expect((await from(snapshot.policySlots)).ok).toBe(true);
    const twice = snapshot.policySlots.filter((x) => x.owner === bucket.identityId);
    expect(twice.length).toBe(1);
    expect(await from([...snapshot.policySlots, ...twice])).toEqual({ ok: false, reason: 'the policy of the bucket is not evidenced' });
    expect(await from(snapshot.policySlots.map((x) => (x.owner === bucket.identityId ? { ...x, status: 'present-content-unknown' as const } : x)))).toEqual({ ok: false, reason: 'the policy of the bucket is not established' });
  });

  it('a request through an endpoint', async () => {
    expect((await outcome({ spec: { network: { state: 'unknown' } } })).outcome).toBe('UNKNOWN');
  });

  it('a claim about another object', async () => {
    const digest = canonicalDigest(supplied(setting({}), evaluator).spec);
    expect(digest.ok).toBe(true);
    expect((await borrowed({ own: doc(on('Allow', undefined, { Resource: OBJECT })) }, { own: doc(on('Allow', undefined, { Resource: OBJECT })), owner: ENFORCED, spec: { resourceArn: `${BUCKET}/other` } }))[0]).toBe('UNKNOWN');
  });
});

const ENDPOINT = 'vpce-0a1b';
const EVERYTHING = { Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' };
/** A request through an endpoint with this policy; a text is given as it is. */
const through = (policy: object | string = doc(EVERYTHING), endpointId = ENDPOINT): NonNullable<Case['spec']> => ({ network: { state: 'via-vpc-endpoint', assumptionId: 'our-endpoint', endpointId, policy: typeof policy === 'string' ? policy : JSON.stringify(policy) } });
const UNLESS = (id: string): object => doc(says('Deny', '*', { StringNotEquals: { 'aws:SourceVpce': id } }));

describe('an object read through a VPC endpoint', () => {
  it('needs the policy of the endpoint too, which grants nothing itself', async () => {
    for (const session of [false, true]) {
      expect(await short({ session, spec: through() })).toEqual(VALIDATED);
      expect(await short({ session, spec: through(doc({ ...EVERYTHING, Action: GET, Resource: `${BUCKET}/*` })) })).toEqual(VALIDATED);
      expect(await short({ session, own: NOTHING, owner: ENFORCED, spec: through() })).toEqual(REJECTED);
      // A grant of the bucket policy to the caller itself passes a boundary, and not the endpoint.
      expect(await short({ session, bucket: doc(says('Allow', '*')), spec: through(doc({ ...EVERYTHING, Resource: 'arn:aws:s3:::other/*' })) })).toEqual(REJECTED);
    }
    for (const policy of [doc(EVERYTHING, { ...EVERYTHING, Effect: 'Deny', Action: 's3:Get*' }), doc({ ...EVERYTHING, Action: 's3:PutObject' }), doc({ ...EVERYTHING, Condition: { StringEquals: { 'aws:PrincipalArn': `${CALLER}-2` } } })]) expect(await short({ spec: through(policy) }), JSON.stringify(policy)).toEqual(REJECTED);
    expect(await short({ spec: through(doc({ ...EVERYTHING, Condition: { StringEquals: { 'aws:PrincipalArn': CALLER } } })) })).toEqual(VALIDATED);
    // Both the endpoint and the caller lack an Allow: the endpoint alone is enough, whoever owns the object.
    expect(await short({ own: NOTHING, spec: through(doc({ ...EVERYTHING, Action: 's3:PutObject' })) })).toEqual(REJECTED);
  });

  it('lists the endpoint and its policy as one assumption', async () => {
    const { claim } = await outcome({ spec: through() });
    expect(claim.assumptions).toContainEqual({ assumptionId: 'our-endpoint', subject: 'policy class vpc-endpoint' });
    expect(claim.policies.filter((p) => p.policyClass === 'vpc-endpoint')).toMatchObject([{ entryId: 'vpc-endpoint', level: null }]);
    expect(claim.coverage).toContainEqual({ policyClass: 'vpc-endpoint', applicability: 'applicable', completeness: 'complete' });
  });

  it('is asked by the caller itself: a call that a service makes for it uses no endpoint of the caller', async () => {
    const asks = (condition: object): object => doc(on('Allow', condition));
    const byService = { Bool: { 'aws:ViaAWSService': 'true' } };
    const named = { 'ForAnyValue:StringEquals': { 'aws:CalledVia': 'athena.amazonaws.com' } };
    const first = { StringEquals: { 'aws:CalledViaFirst': 'athena.amazonaws.com' } };
    const last = { StringEquals: { 'aws:CalledViaLast': 'athena.amazonaws.com' } };
    // A set operator is not read on a key that has no list here.
    expect((await outcome({ own: asks(named), owner: ENFORCED, spec: through() })).outcome).toBe('UNKNOWN');
    for (const condition of [byService, first, last]) expect(await short({ own: asks(condition), owner: ENFORCED, spec: through() }), JSON.stringify(condition)).toEqual(REJECTED);
    expect(await short({ own: asks({ Bool: { 'aws:ViaAWSService': 'false' }, Null: { 'aws:CalledVia': 'true', 'aws:CalledViaFirst': 'true', 'aws:CalledViaLast': 'true' } }), spec: through() })).toEqual(VALIDATED);
    for (const [condition, said] of [[byService, assumed('aws:ViaAWSService', 'true')], [named, assumed('aws:CalledVia', ['athena.amazonaws.com'])], [first, assumed('aws:CalledViaFirst', 'athena.amazonaws.com')], [last, assumed('aws:CalledViaLast', 'athena.amazonaws.com')]] as const) {
      expect((await outcome({ own: asks(condition), spec: { ...through(), declaredContext: [said] } })).outcome, said.key).toBe('UNKNOWN');
    }
  });

  it('has the keys of such a request', async () => {
    expect(await short({ bucket: UNLESS(ENDPOINT), spec: through() })).toEqual(VALIDATED);
    expect(await short({ bucket: UNLESS('vpce-0c'), spec: through() })).toEqual(REJECTED);
    // No public source address: a condition that requires one does not hold, and one that excludes some does.
    const address = (operator: string): object => doc(says('Deny', '*', { [operator]: { 'aws:SourceIp': '198.51.100.0/24' } }));
    expect(await short({ bucket: address('IpAddress'), spec: through() })).toEqual(VALIDATED);
    for (const operator of ['NotIpAddress', 'NotIpAddressIfExists', 'IpAddressIfExists']) expect(await short({ bucket: address(operator), spec: through() }), operator).toEqual(REJECTED);
    // The VPC and the address in it are there, and nobody says which.
    for (const key of ['aws:SourceVpc', 'aws:VpcSourceIp', 'aws:SourceVpcArn']) {
      const set = await outcome({ bucket: doc(says('Deny', '*', { Null: { [key]: 'true' } })), spec: { ...through(), declaredContext: [environment(key)] } });
      expect([set.outcome, set.verification, set.dependsOn], key).toEqual(key === 'aws:SourceVpcArn' ? ['CONDITIONAL', 'VERIFIED', 'aws:sourcevpcarn'] : ['VALIDATED', 'VERIFIED', null]);
    }
    const inVpc = doc(on('Allow', { StringEquals: { 'aws:SourceVpc': 'vpc-1' } }));
    expect((await outcome({ own: inVpc, spec: through() })).outcome).toBe('UNKNOWN');
    expect(await short({ own: inVpc, spec: { ...through(), declaredContext: [assumed('aws:SourceVpc', 'vpc-1')] } })).toEqual(VALIDATED);
    expect((await outcome({ own: inVpc, owner: ENFORCED, spec: { ...through(), declaredContext: [environment('aws:SourceVpc')] } })).dependsOn).toBe('aws:sourcevpc');
    // An address is never written as a block of them: the key does not decide this one, and both sides say so.
    for (const [operator, dependsOn] of [['StringEquals', null], ['IpAddress', 'aws:vpcsourceip']] as const) {
      const r = await outcome({ own: doc(on('Allow', { [operator]: { 'aws:VpcSourceIp': '10.0.0.0/8' } })), owner: ENFORCED, spec: { ...through(), declaredContext: [environment('aws:VpcSourceIp')] } });
      expect([r.verification, r.dependsOn], operator).toEqual(['VERIFIED', dependsOn]);
    }
  });

  it('comes from one VPC, which its id and its ARN name', async () => {
    const arn = (vpc: string): string => `arn:aws:ec2:eu-west-1:${MEMBER}:vpc/${vpc}`;
    const [ID, ARN] = ['aws:SourceVpc', 'aws:SourceVpcArn'];
    const own = doc(on('Allow', { StringEquals: { [ID]: 'vpc-1' }, StringLike: { [ARN]: '*' } }));
    const said = (...declaredContext: RequestSpec['declaredContext']) => outcome({ own, owner: ENFORCED, spec: { ...through(), declaredContext } });
    const good = await said(assumed(ID, 'vpc-1'), assumed(ARN, arn('vpc-1')));
    expect([good.outcome, good.verification]).toEqual(['VALIDATED', 'VERIFIED']);
    // Some services do not give the ARN.
    expect((await said(assumed(ID, 'vpc-1'), assumed(ARN, null))).outcome).toBe('REJECTED');
    /** The engine refuses the request by itself, and the verifier the claim about the one that agrees. */
    const refused = async (domains: Case['domains'], declaredContext: RequestSpec['declaredContext'], from: Setting, reason: string): Promise<void> => {
      const asked = supplied(setting({ own, owner: ENFORCED, spec: { ...through(), declaredContext }, domains }), evaluator);
      const why = JSON.stringify([domains, declaredContext]);
      const mine = await classified(asked);
      expect([mine.outcome, mine.reasons], why).toEqual(['UNKNOWN', expect.arrayContaining([reason])]);
      const { claim } = await outcome({ own, owner: ENFORCED, ...from });
      const e = await exposeClassification({ ...claim, binding: mine.claim.binding }, asked);
      expect(e.ok && [e.value.outcome, JSON.stringify(e.value.verification.checks)], why).toEqual(['UNKNOWN', expect.stringMatching(/contradicts the request/u)]);
    };
    const among = (key: string, ...values: string[]) => ({ key, valued: 'single' as const, values, absent: false, empty: false, assumptionId: 'one-of-these' });
    const plain = { spec: { ...through(), declaredContext: [assumed(ID, 'vpc-1'), assumed(ARN, arn('vpc-1'))] } };
    for (const other of [arn('vpc-2'), arn('vpc-10'), 'vpc-1', `arn:aws:ec2:eu-west-1:${MEMBER}:subnet/vpc-1`, `arn:aws:s3:eu-west-1:${MEMBER}:vpc/vpc-1`, [arn('vpc-1'), arn('vpc-1')]]) await refused([], [assumed(ID, 'vpc-1'), assumed(ARN, other)], plain, 'context-inconsistent-with-evidence');
    const [byId, byArn] = [[among(ID, 'vpc-1', 'vpc-2')], [among(ARN, arn('vpc-1'), arn('vpc-2'))]];
    await refused(byId, [assumed(ARN, arn('vpc-1'))], plain, 'domain-against-evidence');
    await refused(byArn, [assumed(ID, 'vpc-1')], plain, 'domain-against-evidence');
    await refused([among(ID, 'vpc-1'), among(ARN, arn('vpc-1'))], [], plain, 'domain-against-evidence');
    // Fixed by the other one, neither decides, also in the claim about a request that says only that it varies.
    for (const [fixed, free, value] of [[assumed(ID, 'vpc-1'), ARN, arn('vpc-1')], [assumed(ARN, arn('vpc-1')), ID, 'vpc-1']] as const) {
      const about = (...declaredContext: RequestSpec['declaredContext']): SuppliedRequestInput => supplied(setting({ own: doc(on('Allow', { StringEquals: { [free]: value } })), owner: ENFORCED, spec: { ...through(), declaredContext } }), evaluator);
      const open = await classified(about(environment(free)));
      expect([open.outcome, open.dependsOn]).toEqual(['CONDITIONAL', free.toLowerCase()]);
      const both = about(environment(free), fixed);
      const mine = await classified(both);
      expect([mine.outcome, mine.verification]).toEqual(['UNKNOWN', 'VERIFIED']);
      const e = await exposeClassification({ ...open.claim, binding: mine.claim.binding }, both);
      expect(e.ok && e.value.outcome).toBe('UNKNOWN');
    }
    expect((await outcome({ own, owner: ENFORCED, spec: { ...through(), declaredContext: [assumed(ARN, arn('vpc-1'))] }, domains: [among(ID, 'vpc-1')] })).outcome).toBe('VALIDATED');
  });

  it('is not declared with keys that contradict it', async () => {
    const all = doc(on('Allow'), on('Deny', { StringEquals: { 'aws:SourceVpce': 'x', 'aws:SourceVpc': 'x', 'aws:SourceIp': 'x' } }));
    for (const [key, value] of [['aws:SourceVpce', 'vpce-0c'], ['aws:SourceVpce', null], ['aws:SourceVpc', null], ['aws:VpcSourceIp', null], ['aws:SourceIp', '198.51.100.7']] as const) expect(await short({ own: all, spec: { ...through(), declaredContext: [assumed(key, value)] } }), key).toEqual(open('context-inconsistent-with-evidence'));
    for (const key of ['aws:SourceVpce', 'aws:SourceVpc', 'aws:VpcSourceIp']) expect(await short({ own: all, spec: { declaredContext: [assumed(key, 'x')] } }), key).toEqual(open('context-inconsistent-with-evidence'));
    expect(await short({ spec: { ...through(), declaredContext: [assumed('aws:SourceVpce', ENDPOINT), assumed('aws:SourceIp', null)] } })).toEqual(VALIDATED);
  });

  it('is unknown with a policy that is not one, or that names somebody', async () => {
    const duplicate = '{"Statement":[],"Statement":[]}';
    expect((await outcome({ spec: through(duplicate) })).outcome).toBe('UNKNOWN');
    expect((await outcome({ spec: through('{') })).outcome).toBe('UNKNOWN');
    for (const Principal of [{ AWS: CALLER }, { AWS: MEMBER }, { AWS: '*' }, { Service: '*' }]) for (const effect of ['Allow', 'Deny']) expect(await short({ spec: through(doc(EVERYTHING, { ...EVERYTHING, Effect: effect, Principal })) }), JSON.stringify(Principal)).toEqual(open('source-not-complete', 'deny-sources-incomplete'));
    expect((await outcome({ spec: through(doc(EVERYTHING, { Effect: 'Deny', NotPrincipal: { AWS: CALLER }, Action: '*', Resource: '*' })) })).outcome).toBe('UNKNOWN');
  });

  it('is modelled for objects of Amazon S3 only', async () => {
    const input = supplied({ spec: through() }, evaluator);
    const r = await classified(input);
    expect([r.outcome, r.reasons]).toEqual(['UNKNOWN', ['source-not-complete', 'deny-sources-incomplete']]);
    // The verifier has a rule of its own for it, also for a claim that decides.
    const direct = await classified(supplied({}, evaluator));
    const e = await exposeClassification({ ...direct.claim, binding: r.claim.binding }, input);
    if (!e.ok) throw new Error(e.issues.join('; '));
    expect([direct.outcome, e.value.outcome, e.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => c.detail)]).toEqual(['VALIDATED', 'UNKNOWN', ['a VPC endpoint policy may take part']]);
  });

  it('is rebuilt by the verifier from the request', async () => {
    const none = doc({ ...EVERYTHING, Action: 's3:PutObject' });
    expect(await borrowed({ spec: through() }, { spec: through(none) })).toEqual(['UNKNOWN', ['the participating policies, and their names, are those the evidence establishes']]);
    expect((await borrowed({}, { spec: through() }))[0]).toBe('UNKNOWN');
    expect((await borrowed({ spec: through() }, {}))[0]).toBe('UNKNOWN');
    for (const bucket of [UNLESS(ENDPOINT)]) expect((await borrowed({ bucket, spec: through() }, { bucket, spec: through(undefined, 'vpce-0c') }))[1]).not.toEqual([]);
    for (const own of [{ AWS: CALLER }, { AWS: MEMBER }]) expect(await borrowed({ spec: through() }, { spec: through(doc({ ...EVERYTHING, Principal: own })) })).toEqual(['UNKNOWN', ['a statement of the policy of the endpoint is not about every caller']]);
  });
});
