// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A request for an object that declares its subnet, and nothing else of the
 * network: the evidence gives the endpoint, its policy and the keys, or the
 * outcome stays open. By the engine and by the verifier; synthetic only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification } from '../../src/application/request-exposure.js';
import type { RequestSpec } from '../../src/domain/index.js';
import { MEMBER, ORG_ID, type PrincipalSpec, type ResourceSpec, type WorldSpec } from '../validation/world.js';
import { BUCKET, EC2, FROM_SUBNET, GATEWAY, INTERFACE, NO_ROUTE, OBJECT, REGION, SUBNET, network, resource, type Network } from './network-world.js';
import { CALLER, asSession, assumed, doc, environment, inOrganization, supplied } from './request-world.js';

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
const EVERYTHING = { Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' };
const on = (Effect: 'Allow' | 'Deny', Condition?: object, extra: object = {}): object => ({ Effect, Action: GET, Resource: `${BUCKET}/*`, ...(Condition === undefined ? {} : { Condition }), ...extra });
const denies = (Condition: object): object => doc(on('Deny', Condition, { Principal: '*' }));

interface Setting {
  readonly own?: object;
  readonly bucket?: object;
  readonly session?: boolean;
  readonly net?: Network;
  readonly context?: RequestSpec['declaredContext'];
  readonly network?: RequestSpec['network'];
  readonly world?: Partial<WorldSpec>;
  readonly spec?: Partial<RequestSpec>;
  /** The resource is no object. */
  readonly noObject?: true;
}
function input(s: Setting) {
  const asked = s.session === true ? asSession() : {};
  const principals: PrincipalSpec[] = [{ arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:root` }, Action: 'sts:AssumeRole' }), inline: { own: s.own ?? doc(on('Allow')) }, boundary: null }];
  const resources: ResourceSpec[] = [{ arn: BUCKET, type: 'bucket', account: MEMBER, region: REGION, policy: s.bucket ?? null }, ...network({ policy: doc(EVERYTHING), ...s.net })];
  return supplied(
    {
      spec: { ...asked.spec, action: GET, resourceArn: OBJECT, ...(s.noObject === true ? {} : { objectOwner: { state: 'bucket-owner-enforced', assumptionId: 'no-acls' } as const }), network: s.network ?? FROM_SUBNET, declaredContext: s.context ?? [], ...s.spec },
      world: { ...asked.world, ...s.world, principals, resources },
    },
    evaluator,
  );
}
async function classified(given: ReturnType<typeof input>) {
  const r = await classifySuppliedRequest(given);
  if (!r.ok) throw new Error(r.issues.join('; '));
  const { outcome: shown, dependsOn, classification: claim, verification } = r.value;
  return { shown, status: verification.verificationStatus, dependsOn, reasons: claim.reasons.map((x) => x.code), claim };
}
const outcome = (s: Setting) => classified(input(s));
const short = async (s: Setting): Promise<unknown[]> => {
  const r = await outcome(s);
  return [r.shown, r.status, r.reasons];
};
/** What the verifier says of the claim of one setting, given as the claim of another. */
async function borrowed(from: Setting, to: Setting, change: (snapshot: ReturnType<typeof input>['snapshot']) => ReturnType<typeof input>['snapshot'] = (s) => s) {
  const { claim } = await outcome(from);
  const plain = input(to);
  const given = { ...plain, snapshot: change(plain.snapshot) };
  const own = await classified(given);
  const e = await exposeClassification({ ...claim, binding: own.claim.binding }, given);
  if (!e.ok) throw new Error(e.issues.join('; '));
  return [e.value.outcome, e.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => c.detail)];
}
const VALIDATED = ['VALIDATED', 'VERIFIED', []];
const REJECTED = ['REJECTED', 'VERIFIED', []];
const DIRECT: Network = { table: NO_ROUTE };
const TAKES_THE_NAME: Network = { vpc: { 's3-endpoint:vpce-2': true }, more: [resource('vpc-endpoint', 'vpce-2', { ...INTERFACE, 'private-dns': true, 'private-dns-inbound-only': false })] };
const OPEN = 'network-not-derived';
const AGAINST = 'network-evidence-contradicted';

describe('a request from a subnet whose way the evidence gives', () => {
  it('needs the policy that the evidence has for the endpoint', async () => {
    for (const session of [false, true]) {
      expect(await short({ session })).toEqual(VALIDATED);
      expect(await short({ session, net: { policy: doc({ ...EVERYTHING, Action: 's3:PutObject' }) } })).toEqual(REJECTED);
      expect(await short({ session, net: { policy: doc(EVERYTHING, { ...EVERYTHING, Effect: 'Deny', Resource: `${BUCKET}/reports/*` }) } })).toEqual(REJECTED);
      // Directly the policy of the endpoint has no part.
      expect(await short({ session, net: { ...DIRECT, policy: doc({ ...EVERYTHING, Action: 's3:PutObject' }) } })).toEqual(VALIDATED);
    }
    expect(await short({ own: doc({ Effect: 'Allow', Action: 'iam:GetRole', Resource: '*' }) })).toEqual(REJECTED);
  });

  it('has the endpoint and its VPC as keys, and no public address', async () => {
    const own = (key: string, value: string): object => doc(on('Allow', { StringEquals: { [key]: value } }));
    for (const [key, right] of [['aws:SourceVpce', GATEWAY], ['aws:SourceVpc', 'vpc-1']] as const) {
      expect(await short({ own: own(key, right) }), key).toEqual(VALIDATED);
      expect(await short({ own: own(key, 'other') }), key).toEqual(REJECTED);
      expect(await short({ own: own(key, right), net: DIRECT }), key).toEqual(REJECTED);
      expect(await short({ bucket: denies({ StringNotEquals: { [key]: right } }) }), key).toEqual(VALIDATED);
      expect(await short({ bucket: denies({ StringNotEquals: { [key]: right } }), net: DIRECT }), key).toEqual(REJECTED);
    }
    expect(await short({ bucket: denies({ IpAddress: { 'aws:SourceIp': '0.0.0.0/0' } }) })).toEqual(VALIDATED);
    expect(await short({ bucket: denies({ Null: { 'aws:SourceIp': 'true' } }) })).toEqual(REJECTED);
    // The address in the VPC is there, and is one of its blocks; which one is not in the evidence.
    expect(await short({ bucket: denies({ Null: { 'aws:VpcSourceIp': 'true' } }), context: [assumed('aws:VpcSourceIp', '10.0.0.5')] })).toEqual(VALIDATED);
    expect((await outcome({ own: doc(on('Allow', { IpAddress: { 'aws:VpcSourceIp': '10.0.0.0/8' } })) })).shown).toBe('UNKNOWN');
    const { claim } = await outcome({ own: own('aws:SourceVpce', GATEWAY) });
    expect(JSON.stringify(claim.coverage)).toContain('vpc-endpoint');
  });

  it('has a value of the other keys of an endpoint only as the evidence has it', async () => {
    const arn = `${EC2}vpc/vpc-1`;
    const path = `${ORG_ID}/r-root/`;
    const member = inOrganization();
    const cases = [
      ['aws:SourceVpcArn', arn, [`${EC2}vpc/vpc-2`, 'vpc-1'], undefined],
      ['aws:VpceAccount', MEMBER, ['999999999999'], undefined],
      ['aws:VpceOrgID', ORG_ID, ['o-other', path], member],
      ['aws:VpceOrgID', null, [ORG_ID], undefined],
      ['aws:VpceOrgPaths', [path], [['o-other/r-root/'], [path, 'o-other/r-root/'], [ORG_ID]], member],
      ['aws:VpcSourceIp', '10.0.0.5', ['8.8.8.8', '10.1.0.1', null], undefined],
    ] as const;
    for (const [key, right, wrong, world] of cases) {
      const bucket = denies(key === 'aws:VpceOrgPaths' ? { 'ForAnyValue:StringEquals': { [key]: 'never' } } : { StringEquals: { [key]: 'never' } });
      const to = (value: string | readonly string[] | null): Setting => ({ bucket, context: [assumed(key, typeof value === 'object' && value !== null ? [...value] : value)], ...(world === undefined ? {} : { world }) });
      expect(await short(to(right)), `${key} ${String(right)}`).toEqual(VALIDATED);
      for (const value of wrong) {
        expect(await short(to(value)), `${key} ${String(value)}`).toEqual(['UNKNOWN', 'VERIFIED', ['context-inconsistent-with-evidence']]);
        expect(await borrowed(to(right), to(value)), `${key} ${String(value)}`).toEqual(['UNKNOWN', [`the declaration of ${key} contradicts the request`]]);
      }
      // AWS sends it for some services only, and its absence is possible.
      if (key === 'aws:VpceOrgPaths') expect((await outcome(to(null))).reasons).not.toContain('context-inconsistent-with-evidence');
      else if (key !== 'aws:VpcSourceIp') expect(await short(to(null)), key).toEqual(VALIDATED);
      // Said to vary, it would take values that it cannot have.
      const varies: Setting = { ...to(null), context: [environment(key)] };
      expect((await outcome(varies)).shown, key).toBe('UNKNOWN');
      expect((await borrowed({ ...varies, network: { state: 'via-vpc-endpoint', assumptionId: 'own-address', endpointId: GATEWAY, policy: JSON.stringify(doc(EVERYTHING)) } }, varies))[0], key).toBe('UNKNOWN');
    }
    // Without the organisation of the account in the evidence, its keys are as they are said to be.
    const unknown = { accounts: [{ id: MEMBER, membership: 'unknown' }] } as const;
    expect((await outcome({ world: unknown, bucket: denies({ StringEquals: { 'aws:VpceOrgID': 'never' } }), context: [assumed('aws:VpceOrgID', 'o-any')] })).reasons).not.toContain('context-inconsistent-with-evidence');
  });

  it('has a public address of its own when it leaves by the internet gateway', async () => {
    const address = (block: string): object => denies({ IpAddress: { 'aws:SourceIp': block } });
    expect(await short({ net: DIRECT, bucket: denies({ Null: { 'aws:SourceIp': 'true' } }), context: [assumed('aws:SourceIp', '198.51.100.7')] })).toEqual(VALIDATED);
    expect(await short({ net: DIRECT, bucket: address('198.51.100.0/24'), context: [assumed('aws:SourceIp', '198.51.100.7')] })).toEqual(REJECTED);
    for (const value of ['10.0.0.7', '127.0.0.1', '100.64.0.1', '198.18.0.1', '192.0.0.1', '2600::1', null]) expect(await short({ net: DIRECT, bucket: address('198.51.100.0/24'), context: [assumed('aws:SourceIp', value)] }), String(value)).toEqual(['UNKNOWN', 'VERIFIED', ['context-inconsistent-with-evidence']]);
    for (const key of ['aws:SourceVpce', 'aws:SourceVpc', 'aws:VpcSourceIp']) expect(await short({ net: DIRECT, bucket: address('198.51.100.0/24'), context: [assumed(key, 'x')] }), key).toEqual(['UNKNOWN', 'VERIFIED', ['context-inconsistent-with-evidence']]);
    expect((await outcome({ net: DIRECT, bucket: address('198.51.100.0/24') })).shown).toBe('UNKNOWN');
    // Nothing says that no launched instance has these: they stay open.
    expect((await outcome({ net: DIRECT, bucket: denies({ StringEquals: { 'aws:Ec2InstanceSourceVpc': 'vpc-1' } }) })).shown).toBe('UNKNOWN');
  });

  it('takes a declared value of a derived key only when it is the same', async () => {
    const own = doc(on('Allow'), on('Deny', { StringEquals: { 'aws:SourceVpce': 'x', 'aws:SourceVpc': 'x', 'aws:SourceIp': 'x' } }));
    for (const [key, value] of [['aws:SourceVpce', 'vpce-2'], ['aws:SourceVpc', 'vpc-2'], ['aws:SourceVpce', null], ['aws:SourceIp', '198.51.100.7'], ['aws:VpcSourceIp', null]] as const) {
      expect(await short({ own, context: [assumed(key, value)] }), key).toEqual(['UNKNOWN', 'VERIFIED', ['context-inconsistent-with-evidence']]);
    }
    expect(await short({ own, context: [assumed('aws:SourceVpce', GATEWAY), assumed('aws:SourceVpc', 'vpc-1'), assumed('aws:SourceIp', null)] })).toEqual(VALIDATED);
  });

  it('is sent by the caller itself, to the region of the subnet', async () => {
    const service = `arn:aws:sns:${REGION}:${MEMBER}:topic`;
    const keys: readonly (readonly [string, string | null, readonly (string | null)[]])[] = [
      ['aws:RequestedRegion', REGION, ['us-east-1', null]],
      ['aws:ViaAWSService', 'false', ['true', null]],
      ['aws:CalledViaFirst', null, ['athena.amazonaws.com']],
      ['aws:CalledViaLast', null, ['athena.amazonaws.com']],
      ['aws:SourceArn', null, [service]],
      ['aws:SourceAccount', null, [MEMBER]],
      ['aws:SourceOrgID', null, [ORG_ID]],
    ];
    const declared = { state: 'not-via-vpc-endpoint', assumptionId: 'own-address' } as const;
    for (const net of [{}, DIRECT]) {
      for (const [key, right, wrong] of keys) {
        const has = (value: string | null): object => doc(on('Allow', value === null ? { Null: { [key]: 'true' } } : { StringEquals: { [key]: value } }));
        expect(await short({ net, own: has(right) }), key).toEqual(VALIDATED);
        expect(await short({ net, own: has(right), context: [assumed(key, right)] }), key).toEqual(VALIDATED);
        for (const value of wrong) {
          const name = `${key} ${String(value)}`;
          expect(await short({ net, own: has(value) }), name).toEqual(REJECTED);
          // The value that the policy asks for is declared, and it is not one of this request.
          const to: Setting = { net, own: has(value), context: [assumed(key, value)] };
          expect(await short(to), name).toEqual(['UNKNOWN', 'VERIFIED', ['context-inconsistent-with-evidence']]);
          expect(await borrowed({ net, own: has(value) }, to), name).toEqual(['UNKNOWN', [`the declaration of ${key} contradicts the evidence`]]);
          if (value !== null) expect((await borrowed({ ...to, network: declared }, to))[0], name).toBe('UNKNOWN');
        }
        // Said to vary, it would take values that it cannot have, also where its declared state is the right one.
        const varies: Setting = { net, own: has(right), context: [{ ...environment(key), value: right === null ? { state: 'known-absent' } : { state: 'present', value: right } }] };
        expect(await short(varies), key).toEqual(['UNKNOWN', 'VERIFIED', ['context-inconsistent-with-evidence']]);
        expect(await borrowed({ net, own: has(right) }, varies), key).toEqual(['UNKNOWN', [`the declaration of ${key} contradicts the evidence`]]);
        const over = { ...input({ net, own: has(wrong[0] ?? null) }), domains: [{ key, valued: 'single' as const, absent: false, empty: false, values: [wrong[0] ?? '', right ?? 'x'], assumptionId: 'one-of-these' }] };
        expect((await classified(over)).shown, key).toBe('UNKNOWN');
      }
      for (const [key, values] of [['aws:CalledVia', ['athena.amazonaws.com']], ['aws:SourceOrgPaths', [`${ORG_ID}/r-root/`]]] as const) {
        const own = doc(on('Allow', { 'ForAnyValue:StringEquals': { [key]: [...values] } }));
        // A key with many values that no declaration gives stays open.
        expect((await outcome({ net, own })).shown, key).toBe('UNKNOWN');
        const to: Setting = { net, own, context: [assumed(key, [...values])] };
        expect((await outcome(to)).reasons, key).toContain('context-inconsistent-with-evidence');
        expect(await short({ ...to, network: declared, context: [...(to.context ?? []), ...(key === 'aws:CalledVia' ? [assumed('aws:ViaAWSService', 'true')] : [])] }), key).toEqual(VALIDATED);
        expect((await borrowed({ ...to, network: declared }, to))[0], key).toBe('UNKNOWN');
        // Also where no policy reads the key.
        for (const said of [assumed(key, [...values]), environment(key)]) expect(await borrowed({ net }, { net, context: [said] }), key).toEqual(['UNKNOWN', [`the declaration of ${key} contradicts the evidence`]]);
      }
    }
    // A request that only says that it uses no endpoint does not say who sends it, nor by which name.
    expect(await short({ network: declared, own: doc(on('Allow', { StringEquals: { 'aws:RequestedRegion': 'us-east-1' } })), context: [assumed('aws:RequestedRegion', 'us-east-1')] })).toEqual(VALIDATED);
    // The absence that the way gives does not vary either.
    for (const [net, key] of [[{}, 'aws:SourceIp'], [DIRECT, 'aws:SourceVpce'], [DIRECT, 'aws:VpceAccount']] as const) {
      const absent = doc(on('Allow', { Null: { [key]: 'true' } }));
      const varies: Setting = { net, own: absent, context: [environment(key)] };
      expect(await short({ net, own: absent }), key).toEqual(VALIDATED);
      expect(await short(varies), key).toEqual(['UNKNOWN', 'VERIFIED', ['context-inconsistent-with-evidence']]);
      expect(await borrowed({ net, own: absent }, varies), key).toEqual(['UNKNOWN', [`the declaration of ${key} contradicts the evidence`]]);
    }
  });

  it('rests on one declaration, about the subnet', async () => {
    for (const net of [{}, DIRECT]) {
      const given = input({ net });
      const { claim } = await classified(given);
      const mine = claim.assumptions.filter((a) => a.assumptionId === 'own-address');
      expect(mine).toHaveLength(1);
      expect(mine[0]?.subject).toContain(SUBNET);
      const changed = { ...claim, assumptions: claim.assumptions.map((a) => (a.assumptionId === 'own-address' ? { ...a, subject: 'policy class vpc-endpoint' } : a)) };
      const e = await exposeClassification(changed, given);
      expect(e.ok && [e.value.outcome, e.value.verification.checks.filter((c) => c.status !== 'pass').length]).toEqual(['UNKNOWN', 1]);
    }
  });
});

describe('a request from a subnet stays UNKNOWN', () => {
  it('when an interface endpoint may take the name of Amazon S3', async () => {
    const r = await outcome({ net: TAKES_THE_NAME });
    expect([r.shown, r.reasons]).toEqual(['UNKNOWN', expect.arrayContaining([OPEN])]);
    expect(await borrowed({}, { net: TAKES_THE_NAME })).toEqual(['UNKNOWN', ['the way of the request: the interface endpoint vpce-2 may take the name of Amazon S3']]);
  });

  it('when the evidence is missing or contradicts itself, also for a claim that decides', async () => {
    const all: Readonly<Record<string, readonly [Network, string]>> = {
      'no route table': [{ without: ['rtb-main'] }, OPEN],
      'no list of the endpoints': [{ vpc: { 's3-endpoints': undefined } }, OPEN],
      'an endpoint of another VPC': [{ endpoint: { vpc: 'vpc-2' } }, AGAINST],
    };
    for (const [name, [net, code]] of Object.entries(all)) {
      const r = await outcome({ net });
      expect([r.shown, r.reasons], name).toEqual(['UNKNOWN', expect.arrayContaining([code])]);
      expect(r.reasons, name).not.toContain(code === OPEN ? AGAINST : OPEN);
      const [shown, details] = await borrowed({}, { net });
      expect([shown, (details as string[])[0]], name).toEqual(['UNKNOWN', expect.stringContaining('the way of the request: ')]);
      expect((await borrowed({ net: DIRECT }, { net }))[0], name).toBe('UNKNOWN');
    }
  });

  it('when the policy of the endpoint is not in the evidence, or is about somebody', async () => {
    for (const policy of ['unknown', null, doc({ ...EVERYTHING, Principal: { AWS: CALLER } }), doc(EVERYTHING, { ...EVERYTHING, Effect: 'Deny', Principal: { AWS: '*' } })] as const) {
      expect((await outcome({ net: { policy } })).shown, JSON.stringify(policy)).toBe('UNKNOWN');
      expect((await borrowed({}, { net: { policy } }))[0], JSON.stringify(policy)).toBe('UNKNOWN');
    }
    expect((await outcome({ net: { policy: doc({ ...EVERYTHING, Principal: { AWS: CALLER } }) } })).reasons).toEqual(['endpoint-principal-not-read']);
  });

  it('when the slot of the policy is there twice, or its state is open', async () => {
    const isIts = (x: { readonly slotClass: string; readonly owner: string }): boolean => x.slotClass === 'resource-policy' && x.owner.includes(GATEWAY);
    const why = ['UNKNOWN', ['the policy of the endpoint is not established']];
    expect(await borrowed({}, {}, (s) => ({ ...s, policySlots: [...s.policySlots, ...s.policySlots.filter(isIts)] }))).toEqual(why);
    expect(await borrowed({}, {}, (s) => ({ ...s, policySlots: s.policySlots.map((x) => (isIts(x) ? { ...x, status: 'present-content-unknown' as const } : x)) }))).toEqual(why);
    expect(await borrowed({}, {}, (s) => ({ ...s, policySlots: s.policySlots.map((x) => ({ ...x })) }))).toEqual(['VALIDATED', []]);
  });

  it('for a source address that a request from an internet gateway cannot have', async () => {
    const at = (value: string | null): Setting => ({ net: DIRECT, own: doc(on('Allow'), on('Deny', { IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } })), context: [assumed('aws:SourceIp', value)] });
    expect((await outcome(at('198.51.100.7'))).shown).toBe('VALIDATED');
    // An address for tests between networks, one for protocols, and IPv6: the assumption is about IPv4.
    for (const value of ['10.0.0.7', '198.18.0.1', '192.0.0.1', '2600::1', null]) expect(await borrowed(at('198.51.100.7'), at(value)), String(value)).toEqual(['UNKNOWN', ['the declaration of aws:SourceIp contradicts the request']]);
    const varies: Setting = { ...at(null), context: [environment('aws:SourceIp')] };
    expect((await outcome(varies)).shown).toBe('UNKNOWN');
    // It is known in part: public. A claim in which it can be anything is not one about this request.
    const declared: Setting = { ...varies, network: { state: 'not-via-vpc-endpoint', assumptionId: 'own-address' } };
    expect((await outcome(declared)).shown).toBe('CONDITIONAL');
    expect(await borrowed(declared, varies)).toEqual(['UNKNOWN', ['key:0:states: aws:sourceip: the possible states are not those established for the verification']]);
  });

  it('for another action than reading an object', async () => {
    const { claim, shown } = await classified(supplied({}, evaluator));
    const given = supplied({ spec: { network: FROM_SUBNET } }, evaluator);
    const own = await classified(given);
    expect([shown, own.shown]).toEqual(['VALIDATED', 'UNKNOWN']);
    const e = await exposeClassification({ ...claim, binding: own.claim.binding }, given);
    if (!e.ok) throw new Error(e.issues.join('; '));
    expect([e.value.outcome, e.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => c.detail)]).toEqual(['UNKNOWN', ['a VPC endpoint policy may take part']]);
    const to: Setting = { own: doc({ Effect: 'Allow', Action: '*', Resource: '*' }), spec: { action: 's3:PutObject' } };
    expect((await outcome(to)).shown).toBe('UNKNOWN');
    expect((await outcome({ own: doc({ Effect: 'Allow', Action: '*', Resource: '*' }), noObject: true, spec: { action: 'iam:GetRole', resourceArn: CALLER } })).shown).toBe('UNKNOWN');
  });
});

describe('the verifier has its own reading of the way', () => {
  it('and takes no claim made for another one', async () => {
    const none: Network = { policy: doc({ ...EVERYTHING, Action: 's3:PutObject' }) };
    const pairs: Readonly<Record<string, readonly [Setting, Setting]>> = {
      'another policy': [{}, { net: none }],
      'direct for a gateway': [{ net: DIRECT }, {}],
      'a gateway for direct': [{}, { net: DIRECT }],
      'declared for derived': [{ network: { state: 'not-via-vpc-endpoint', assumptionId: 'own-address' } }, { net: DIRECT }],
      'derived for declared': [{ net: DIRECT }, { network: { state: 'not-via-vpc-endpoint', assumptionId: 'own-address' } }],
    };
    for (const [name, [from, to]] of Object.entries(pairs)) {
      const [shown, details] = await borrowed(from, to);
      expect([shown, details], name).toEqual(['UNKNOWN', expect.arrayContaining([expect.any(String)])]);
      expect(details, name).not.toContain('the classification is of this snapshot');
    }
  });
});
