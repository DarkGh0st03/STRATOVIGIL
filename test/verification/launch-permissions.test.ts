// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The requests that a launch of an instance needs: the permission to pass the
 * role, and `ec2:RunInstances` on each resource. By the engine and by the
 * verifier; synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification, type SuppliedRequestInput } from '../../src/application/request-exposure.js';
import type { DeclaredKeyDomain } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { LAUNCH_RESOURCES } from '../../src/transitions/index.js';
import { MEMBER, MEMBER2, ORG_ID, type PrincipalSpec } from '../validation/world.js';
import { CALLER, asSession, assumed, doc, environment, inOrganization, supplied, type Case } from './request-world.js';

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

const PASS = 'iam:PassRole';
const RUN = 'ec2:RunInstances';
const ROLE = `arn:aws:iam::${MEMBER}:role/passed`;
const LIMIT = `arn:aws:iam::${MEMBER}:policy/limit`;
const CREATED = new Set(['instance', 'network-interface', 'spot-instances-request', 'volume']);
const OWNERLESS = new Set(['image', 'snapshot']);
const arn = (type: string, id = CREATED.has(type) ? '*' : `${type}-1`, account = OWNERLESS.has(type) ? '' : MEMBER): string => `arn:aws:ec2:eu-west-1:${account}:${type}/${id}`;
const on = (Effect: 'Allow' | 'Deny', Action: string, Resource = '*', Condition?: object): object => ({ Effect, Action, Resource, ...(Condition === undefined ? {} : { Condition }) });
const SERVICE = doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' });

const among = (key: string, values: string[]): DeclaredKeyDomain => ({ key, valued: 'single', absent: false, empty: false, values, assumptionId: 'said' });

interface Setting {
  readonly target: string;
  readonly own: object;
  readonly boundary?: object;
  readonly role?: Partial<PrincipalSpec>;
  readonly session?: boolean;
  readonly spec?: Case['spec'];
  readonly domains?: Case['domains'];
  readonly world?: Case['world'];
}
function setting(s: Setting): Case {
  const asked = s.session === true ? asSession() : {};
  const principals: PrincipalSpec[] = [
    { arn: CALLER, type: 'role', trust: SERVICE, inline: { own: s.own }, boundary: s.boundary === undefined ? null : LIMIT },
    { arn: ROLE, type: 'role', trust: SERVICE, boundary: null, ...s.role },
  ];
  return {
    ...(s.domains === undefined ? {} : { domains: s.domains }),
    spec: { ...asked.spec, action: s.target.includes(':ec2:') ? RUN : PASS, resourceArn: s.target, ...s.spec },
    world: { ...asked.world, principals, managedPolicies: s.boundary === undefined ? [] : [{ arn: LIMIT, doc: s.boundary }], ...s.world },
  };
}
async function classified(input: SuppliedRequestInput) {
  const r = await classifySuppliedRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  const { outcome, dependsOn, classification: claim, verification } = r.value;
  return { outcome, verification: verification.verificationStatus, dependsOn, reasons: claim.reasons.map((x) => x.code), assumptions: claim.assumptions.map((a) => a.assumptionId), claim };
}
const outcome = (s: Setting) => classified(supplied(setting(s), evaluator));
const short = async (s: Setting) => {
  const r = await outcome(s);
  return [r.outcome, r.verification];
};
const TARGETS = [ROLE, ...LAUNCH_RESOURCES.map((type) => arn(type))];
const ACT = (target: string): string => (target === ROLE ? PASS : RUN);
const VALIDATED = ['VALIDATED', 'VERIFIED'];
const REJECTED = ['REJECTED', 'VERIFIED'];
const OPEN = ['UNKNOWN', 'VERIFIED'];

describe('the permission to pass a role and the launch on each type of resource', () => {
  it.each(TARGETS)('%s: granted by the policies of the caller, and denied without them', async (target) => {
    const action = ACT(target);
    expect(await outcome({ target, own: doc(on('Allow', action, target)) })).toMatchObject({ outcome: 'VALIDATED', verification: 'VERIFIED', reasons: [], assumptions: [...(target.endsWith('/*') ? ['model-created-resource-name'] : []), 'no-endpoint'] });
    expect(await short({ target, own: doc(on('Allow', 'iam:GetRole')) })).toEqual(REJECTED);
    expect(await short({ target, own: doc(on('Allow', action, `${target.replace('*', '')}x-other`)) })).toEqual(REJECTED);
    expect(await short({ target, own: doc(on('Allow', '*'), on('Deny', action, target)) })).toEqual(REJECTED);
  });

  it('the boundary and the SCPs limit, for a role and for its session; no RCP and no trust policy takes part', async () => {
    for (const target of [ROLE, arn('subnet'), arn('instance')])
      for (const session of [false, true]) {
        const own = doc(on('Allow', '*'));
        expect(await short({ target, own, session, boundary: doc(on('Allow', ACT(target))) })).toEqual(VALIDATED);
        expect(await short({ target, own, session, boundary: doc(on('Allow', 's3:*')) })).toEqual(REJECTED);
        expect(await short({ target, own, session, world: inOrganization({ 'p-owned0001': doc(on('Deny', ACT(target))) }) })).toEqual(REJECTED);
        expect(await short({ target, own, session, role: { trust: 'unknown' }, world: inOrganization({}, { 'p-owned0002': doc({ Effect: 'Deny', Principal: '*', Action: '*', Resource: '*' }) }) })).toEqual(VALIDATED);
      }
  });
});

describe('the keys', () => {
  const when = (action: string, test: object): object => doc(on('Allow', action, '*', test));

  it('the service a role is passed to has to be declared', async () => {
    const own = when(PASS, { StringEquals: { 'iam:PassedToService': 'ec2.amazonaws.com' } });
    expect(await short({ target: ROLE, own })).toEqual(OPEN);
    expect(await short({ target: ROLE, own, spec: { declaredContext: [assumed('iam:PassedToService', 'ec2.amazonaws.com')] } })).toEqual(VALIDATED);
    expect(await short({ target: ROLE, own, spec: { declaredContext: [assumed('iam:PassedToService', 'lambda.amazonaws.com')] } })).toEqual(REJECTED);
  });

  it('nothing said about a tag of the passed role is used', async () => {
    for (const key of ['aws:ResourceTag/team', 'iam:ResourceTag/team'])
      for (const own of [when(PASS, { StringEquals: { [key]: 'red' } }), doc(on('Allow', PASS), on('Deny', PASS, '*', { StringEquals: { [key]: 'red' } }))]) {
        for (const said of ['red', 'blue', null]) expect((await outcome({ target: ROLE, own, spec: { declaredContext: [assumed(key, said)] } })).reasons, JSON.stringify([own, said])).toContain('context-inconsistent-with-evidence');
        for (const spec of [{ declaredContext: [environment(key)] }, {}]) expect(await short({ target: ROLE, own, spec }), JSON.stringify([own, spec])).toEqual(OPEN);
        const r = await outcome({ target: ROLE, own, domains: [among(key, ['red', 'blue'])] });
        expect([r.outcome, r.reasons]).toEqual(['UNKNOWN', ['domain-against-evidence']]);
      }
    // The same key on a resource of a launch, which AWS does not call unreliable.
    expect(await short({ target: arn('subnet'), own: when(RUN, { StringEquals: { 'aws:ResourceTag/team': 'red' } }), spec: { declaredContext: [assumed('aws:ResourceTag/team', 'red')] } })).toEqual(VALIDATED);
  });

  it('the region and the id of a resource are those of its ARN', async () => {
    for (const [target, key, right, wrong] of [
      [arn('subnet'), 'ec2:SubnetID', 'subnet-1', 'subnet-2'],
      [arn('image'), 'ec2:ImageID', 'image-1', 'image-2'],
      [arn('security-group'), 'ec2:SecurityGroupID', 'security-group-1', 'sg-2'],
      [arn('snapshot'), 'ec2:SnapshotID', 'snapshot-1', 'snap-2'],
      [arn('key-pair'), 'ec2:KeyPairName', 'key-pair-1', 'other'],
      [arn('placement-group'), 'ec2:PlacementGroupName', 'placement-group-1', 'other'],
      [arn('network-interface', 'eni-1'), 'ec2:NetworkInterfaceID', 'eni-1', 'eni-2'],
      [arn('instance'), 'ec2:Region', 'eu-west-1', 'us-east-1'],
    ] as const) {
      const own = when(RUN, { StringEquals: { [key]: wrong } });
      expect(await short({ target, own, spec: { declaredContext: [assumed(key, right)] } }), key).toEqual(REJECTED);
      const said = await outcome({ target, own, spec: { declaredContext: [assumed(key, wrong)] } });
      expect([said.outcome, said.reasons.includes('context-inconsistent-with-evidence')], key).toEqual(['UNKNOWN', true]);
      expect((await outcome({ target, own, domains: [among(key, [right, wrong])] })).reasons, key).toEqual(['domain-against-evidence']);
      expect(await short({ target, own, spec: { declaredContext: [environment(key)] } }), key).toEqual(OPEN);
      expect(await short({ target, own }), key).toEqual(OPEN);
    }
    const asked = (region: string) => ({ target: arn('volume'), own: when(RUN, { StringEquals: { 'aws:RequestedRegion': region } }) });
    expect(await short(asked('eu-west-1'))).toEqual(VALIDATED);
    expect(await short(asked('us-east-1'))).toEqual(REJECTED);
    expect((await outcome({ ...asked('us-east-1'), spec: { declaredContext: [assumed('aws:RequestedRegion', 'us-east-1')] } })).outcome).toBe('UNKNOWN');
    // Which region the permission to pass a role has is not known, whatever the request says.
    const region = 'aws:RequestedRegion';
    const any = doc({ Effect: 'Allow', Action: PASS, Resource: '*' });
    for (const value of ['us-east-1', 'eu-west-1']) {
      const passes = { target: ROLE, own: when(PASS, { StringEquals: { [region]: value } }) };
      expect(await short(passes)).toEqual(OPEN);
      for (const said of [assumed(region, value), environment(region)]) expect(await short({ ...passes, spec: { declaredContext: [said] } })).toEqual(OPEN);
      expect(await short({ ...passes, domains: [among(region, [value])] })).toEqual(OPEN);
      // Neither for the verifier, which gets the claim of a request that says nothing of it.
      const input = supplied(setting({ target: ROLE, own: any, spec: { declaredContext: [assumed(region, value)] } }), evaluator);
      const [own, free] = [await classified(input), await outcome({ target: ROLE, own: any })];
      const e = await exposeClassification({ ...free.claim, binding: own.claim.binding }, input);
      expect([own.outcome, own.verification, free.outcome, e.ok && e.value.outcome]).toEqual(['UNKNOWN', 'VERIFIED', 'VALIDATED', 'UNKNOWN']);
    }
    // The id of a network interface that the launch creates is not known.
    expect(await short({ target: arn('network-interface'), own: when(RUN, { StringEquals: { 'ec2:NetworkInterfaceID': 'eni-1' } }), spec: { declaredContext: [environment('ec2:NetworkInterfaceID')] } })).toEqual(['CONDITIONAL', 'VERIFIED']);
  });

  it('who owns an image or a snapshot is not known; who owns the rest is', async () => {
    for (const [key, own, other] of [['aws:ResourceAccount', MEMBER, MEMBER2], ['aws:ResourceOrgID', ORG_ID, 'o-other12345']] as const) {
      const policy = when(RUN, { StringEquals: { [key]: own } });
      const world = inOrganization({});
      expect(await short({ target: arn('subnet'), own: policy, world }), key).toEqual(VALIDATED);
      for (const target of [arn('image'), arn('snapshot')]) {
        expect(await short({ target, own: policy, world }), key).toEqual(OPEN);
        expect(await short({ target, own: policy, world, spec: { declaredContext: [assumed(key, other)] } }), key).toEqual(REJECTED);
        expect(await short({ target, own: policy, world, spec: { declaredContext: [assumed(key, own)] } }), key).toEqual(VALIDATED);
        expect(await outcome({ target, own: policy, world, spec: { declaredContext: [environment(key)] } }), key).toMatchObject({ outcome: 'CONDITIONAL', dependsOn: key.toLowerCase() });
      }
    }
    const paths = 'aws:ResourceOrgPaths';
    const asked = { own: doc(on('Allow', RUN, '*', { 'ForAnyValue:StringLike': { [paths]: 'o-elsewhere/*' } })), world: inOrganization({}) };
    const elsewhere = { declaredContext: [assumed(paths, ['o-elsewhere/r-1/'])] };
    expect(await short({ target: arn('image'), ...asked, spec: elsewhere })).toEqual(VALIDATED);
    expect((await outcome({ target: arn('subnet'), ...asked, spec: elsewhere })).reasons).toContain('context-inconsistent-with-evidence');
    expect(await outcome({ target: arn('image'), ...asked, spec: { declaredContext: [environment(paths)] } })).toMatchObject({ outcome: 'CONDITIONAL', dependsOn: paths.toLowerCase() });
    expect(await short({ target: arn('subnet'), ...asked, spec: { declaredContext: [environment(paths)] } })).toEqual(OPEN);
  });
});

describe('the verifier of a declaration', () => {
  /** What it says of the claim for the request that declares nothing, given as the claim of this one. */
  async function verified(target: string, key: string, value: string | null) {
    const own = doc(on('Allow', '*'));
    const input = supplied(setting({ target, own, spec: { declaredContext: [assumed(key, value)] } }), evaluator);
    const { claim } = await classified({ ...input, spec: supplied(setting({ target, own }), evaluator).spec });
    const spec = canonicalDigest(input.spec);
    if (!spec.ok) throw new Error('no canonical form');
    const e = await exposeClassification({ ...claim, binding: { ...claim.binding, specDigest: spec.value } }, input);
    if (!e.ok) throw new Error(e.issues.join('; '));
    return [e.value.outcome, e.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => c.detail)];
  }

  it('compares it with the ARN, and uses none about a tag of a passed role', async () => {
    const against = (key: string) => ['UNKNOWN', [`the declaration of ${key} contradicts the request`]];
    for (const [target, key, value, agrees] of [
      [ROLE, 'aws:ResourceTag/team', 'red', false],
      [ROLE, 'iam:ResourceTag/team', null, false],
      [arn('subnet'), 'aws:ResourceTag/team', 'red', true],
      [arn('subnet'), 'ec2:Region', 'eu-west-1', true],
      [arn('subnet'), 'ec2:Region', 'us-east-1', false],
      [arn('subnet'), 'ec2:SubnetID', 'subnet-1', true],
      [arn('subnet'), 'ec2:SubnetID', 'subnet-2', false],
      [arn('image'), 'ec2:ImageID', 'image-2', false],
      [arn('image'), 'ec2:SubnetID', 'subnet-2', true],
      [arn('snapshot'), 'ec2:SnapshotID', 'snapshot-2', false],
      [arn('security-group'), 'ec2:SecurityGroupID', 'sg-2', false],
      [arn('key-pair'), 'ec2:KeyPairName', 'other', false],
      [arn('placement-group'), 'ec2:PlacementGroupName', 'other', false],
      [arn('network-interface', 'eni-1'), 'ec2:NetworkInterfaceID', 'eni-2', false],
      [arn('network-interface'), 'ec2:NetworkInterfaceID', 'eni-2', true],
    ] as const) expect(await verified(target, key, value), `${target} ${key} ${String(value)}`).toEqual(agrees ? ['VALIDATED', []] : against(key));
  });
});

describe('what stays open', () => {
  const all = doc(on('Allow', '*'));

  it('a resource or a role of another account, a role that is not there, and a name that is not one resource', async () => {
    const { claim } = await outcome({ target: arn('subnet'), own: all });
    for (const [target, code, spec] of [
      [`arn:aws:iam::${MEMBER2}:role/passed`, 'target-in-another-account', { resourceAccountId: MEMBER2 }],
      [arn('subnet', 'subnet-1', MEMBER2), 'target-in-another-account', { resourceAccountId: MEMBER2 }],
      [arn('image'), 'target-in-another-account', { resourceAccountId: MEMBER2 }],
      [arn('subnet', 'subnet-1', MEMBER2), 'input:resource-account-mismatch', {}],
      [`arn:aws:iam::${MEMBER}:role/ghost`, 'target-not-current', {}],
      [arn('instance', 'i-1'), 'launch-resource-name', {}],
      [arn('volume', 'vol-1'), 'launch-resource-name', {}],
      [arn('subnet', '*'), 'launch-resource-name', {}],
      [arn('subnet', 'subnet-*'), 'evaluator:evaluator-error', {}],
      [arn('network-interface', 'eni-?'), 'launch-resource-name', {}],
      [arn('subnet', 'a/b'), 'launch-resource-name', {}],
      [`arn:aws:ec2::${MEMBER}:subnet/subnet-1`, 'policy-validation:evaluator-rejected', {}],
      [arn('elastic-gpu'), 'no-registry-entry', {}],
    ] as const) {
      const input = supplied(setting({ target, own: all, spec }), evaluator);
      const r = await classified(input);
      expect([r.outcome, r.claim.engineStatus, r.reasons.includes(code)], target).toEqual(['UNKNOWN', 'unknown', true]);
      // The verifier reads the ARN itself: the claim about another resource, said to be of this request, gives nothing.
      const e = await exposeClassification({ ...claim, binding: r.claim.binding }, input);
      if (!e.ok) throw new Error(e.issues.join('; '));
      expect([e.value.outcome, e.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => [c.id, c.status])], target).toEqual(['UNKNOWN', [['fragment', 'inconclusive']]]);
    }
  });

  it('a policy that names a new resource by the pattern of an id does not reach it, and one that names a stand-in is not decided', async () => {
    for (const [pattern, expected] of [['*', VALIDATED], ['?', VALIDATED], ['i-*', REJECTED], ['i-0a1b', REJECTED]] as const) expect(await short({ target: arn('instance'), own: doc(on('Allow', RUN, arn('instance', pattern))) }), pattern).toEqual(expected);
    expect(await short({ target: arn('instance'), own: doc(on('Allow', RUN), { Effect: 'Deny', Action: RUN, NotResource: arn('instance') }) })).toEqual(VALIDATED);
    const own = (id: string) => ({ target: arn('instance'), own: doc(on('Allow', RUN), on('Deny', RUN, arn('instance', id))) });
    expect(await outcome(own('~'))).toMatchObject({ outcome: 'UNKNOWN', verification: 'VERIFIED' });
    expect(await outcome(own('!'))).toMatchObject({ outcome: 'UNKNOWN', verification: 'INCONCLUSIVE' });
  });

  it('a role of a service can be passed: only the authorization is decided', async () => {
    const target = `arn:aws:iam::${MEMBER}:role/aws-service-role/x.amazonaws.com/AWSServiceRoleForX`;
    expect(await short({ target, own: all, role: { arn: target } })).toEqual(VALIDATED);
  });
});
