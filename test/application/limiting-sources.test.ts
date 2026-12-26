// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A class of policies that never grants can only deny, or limit what others
 * grant: a boundary, a session policy, an SCP, an RCP, the policy of a VPC
 * endpoint. A denial that the known policies give stands whatever such a
 * class holds, and nothing else does while it is not known. An explicit Deny
 * in any policy overrides every Allow, and without an Allow a request is
 * denied (AWS, Policy evaluation logic).
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import type { ExposedClassification } from '../../src/application/request-exposure.js';
import type { RequestSpec } from '../../src/domain/index.js';
import { MemoryStore } from '../validation/memory-store.js';
import { MEMBER, standardOrg, type WorldSpec } from '../validation/world.js';
import { CALLER, SESSION, TARGET, allow, asSession, assumed, deny, doc, environment, inOrganization, supplied, trusts, type Case } from '../verification/request-world.js';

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
async function run(c: Case): Promise<ExposedClassification> {
  const r = await classifySuppliedRequest(supplied(c, evaluator));
  if (!r.ok) throw new Error(r.issues.join('; '));
  return r.value;
}
const said = (e: ExposedClassification): unknown[] => [e.classification.engineStatus, e.verification.verificationStatus, e.outcome];
const open = (e: ExposedClassification): string[] => e.classification.reasons.filter((r) => r.code === 'source-not-complete').map((r) => r.subject);

type Setting = (inline: Record<string, object>, trust?: object) => Case;
const organized = (org: Parameters<typeof standardOrg>[0]): Partial<WorldSpec> => ({ ...inOrganization(), org: standardOrg(org) });
const settings: readonly (readonly [string, readonly string[], Setting])[] = [
  ['the way through the network', ['vpc-endpoint'], (inline) => ({ inline, spec: { network: { state: 'unknown' } } })],
  ['the session policy', ['session'], (inline) => ({ inline, ...asSession({ sessionPolicy: { state: 'unknown' } }) })],
  ['whether the organisation uses RCPs', ['rcp'], (inline) => ({ inline, world: organized({ rcp: 'unknown' }) })],
  ['whether the organisation uses SCPs', ['scp'], (inline) => ({ inline, world: organized({ scp: 'unknown' }) })],
  ['whether the account is in an organisation', ['scp', 'rcp'], (inline) => ({ inline, world: { accounts: [{ id: MEMBER, membership: 'unknown' }] } })],
  ['the policy that is the boundary', ['permissions-boundary'], (inline) => ({ inline, world: { principals: [{ arn: CALLER, type: 'role', inline, boundary: `arn:aws:iam::${MEMBER}:policy/limit` }, { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null }] } })],
];

describe.each(settings)('nothing says %s', (_name, classes, setting) => {
  it('an explicit denial stands, and what is not known is said', async () => {
    const e = await run(setting({ a: doc(allow(), deny()) }));
    expect(said(e)).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    expect(e.classification.cells.map((c) => c.basis)).toEqual(['explicit-deny']);
    expect(open(e)).toEqual(classes);
  });

  it('a request that nothing allows is denied', async () => {
    const e = await run(setting({}));
    expect(said(e)).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    expect(e.classification.cells.map((c) => c.basis)).toEqual(['complete-grant-sources']);
  });

  it('an Allow is not enough, nor a denial on some values of a key only', async () => {
    expect((await run(setting({ a: doc(allow()) }))).outcome).toBe('UNKNOWN');
    const some = await run(setting({ a: doc(allow(), deny({ StringEquals: { 'aws:PrincipalTag/team': 'red' } })) }));
    expect([some.classification.engineStatus, some.outcome]).toEqual(['unknown', 'UNKNOWN']);
  });
});

it('more than one can be unknown at a time', async () => {
  const e = await run({ inline: { a: doc(allow(), deny()) }, world: { ...asSession().world, ...organized({ scp: 'unknown', rcp: 'unknown' }) }, spec: { principalArn: SESSION, sessionPolicy: { state: 'unknown' }, network: { state: 'unknown' } } });
  expect(said(e)).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
  expect(open(e).sort()).toEqual(['rcp', 'scp', 'session', 'vpc-endpoint']);
});

describe('a request that does not say how it is sent', () => {
  const sent = async (declared: RequestSpec['declaredContext'], domains: Case['domains'] = [], conditions: object[] = [{}]): Promise<unknown[]> =>
    said(await run({ inline: { a: doc(allow(), ...conditions.map((c) => deny(c))) }, spec: { network: { state: 'unknown' }, declaredContext: declared }, domains }));

  it('cannot declare a key that depends on it: some of these keys never are there together', async () => {
    const stands = ['denied-in-every-region', 'VERIFIED', 'REJECTED'];
    const stops = ['denied-in-every-region', 'INCONCLUSIVE', 'UNKNOWN'];
    for (const key of ['aws:SourceIp', 'aws:SourceVpc', 'aws:SourceVpce', 'aws:SourceVpcArn', 'aws:VpcSourceIp', 'aws:VpceAccount', 'aws:VpceOrgID', 'aws:VpceOrgPaths']) {
      expect(await sent([assumed(key, null)]), key).toEqual(stops);
      expect(await sent([environment(key)]), key).toEqual(stops);
    }
    expect(await sent([], [{ key: 'aws:SourceIp', valued: 'single', absent: false, empty: false, values: ['203.0.113.9', '198.51.100.1'], assumptionId: 'office' }], [{ IpAddress: { 'aws:SourceIp': '0.0.0.0/1' } }, { NotIpAddress: { 'aws:SourceIp': '0.0.0.0/1' } }])).toEqual(['denied-in-every-region', 'INCONCLUSIVE', 'UNKNOWN']);
    for (const other of [assumed('aws:RequestedRegion', 'eu-west-1'), assumed('aws:ViaAWSService', 'true')]) expect(await sent([other]), other.key).toEqual(stands);
  });

  it('is denied when every state of such a key is, and not when one is not', async () => {
    const [is, isNot] = [{ StringEquals: { 'aws:SourceVpce': 'vpce-0a' } }, { StringNotEquals: { 'aws:SourceVpce': 'vpce-0a' } }];
    expect((await sent([], [], [isNot]))[2]).toBe('UNKNOWN');
    expect((await sent([], [], [is, isNot]))[2]).toBe('REJECTED');
  });
});

it('a session policy that is declared is read by the engine only, and no denial is confirmed', async () => {
  const input = supplied({ inline: { a: doc(allow(), deny()) }, ...asSession() }, evaluator);
  const { store } = input;
  if (!(store instanceof MemoryStore)) throw new Error('unreachable');
  const refs = store.add(JSON.stringify(doc(allow())));
  if (refs.canonical === null) throw new Error('unreachable');
  const e = await classifySuppliedRequest({ ...input, spec: { ...(input.spec as RequestSpec), sessionPolicy: { state: 'declared', assumptionId: 'session', document: { raw: refs.raw, canonical: refs.canonical } } } });
  if (!e.ok) throw new Error(e.issues.join('; '));
  expect(said(e.value)).toEqual(['denied-in-every-region', 'INCONCLUSIVE', 'UNKNOWN']);
  expect(e.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => c.detail)).toEqual(['the session policy is not declared absent']);
});

it('the policy of a declared session, and the groups of a user, are still needed', async () => {
  const user = `arn:aws:iam::${MEMBER}:user/alice`;
  const e = await run({ spec: { principalArn: user, network: { state: 'unknown' } }, world: { principals: [{ arn: user, type: 'user', inline: { a: doc(allow(), deny()) }, boundary: null }, { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null }] } });
  expect(said(e)).toEqual(['denied-in-every-region', 'INCONCLUSIVE', 'UNKNOWN']);
});
