// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A whole run for a request that declares only its subnet: classified from
 * stored evidence, verified, and shown. Synthetic only.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { classify } from '../../src/application/classify.js';
import { resultView } from '../../src/application/result-view.js';
import { verifyRun } from '../../src/application/verify-run.js';
import { NETWORK_CONDITION_KEYS, ResultView } from '../../src/domain/index.js';
import { MEMBER, type WorldSpec } from '../validation/world.js';
import { BUCKET, FROM_SUBNET, GATEWAY, NO_ROUTE, OBJECT, REGION, network, type Network } from '../verification/network-world.js';
import { CALLER, doc } from '../verification/request-world.js';
import { SCRATCH, options, printed, request, saved, worldRun, type Json } from './classify-world.js';
import { requireBuild, workerFactory } from './m3-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 60_000 });
beforeAll(requireBuild);
afterAll(() => {
  SCRATCH.dispose();
});

const ANY = doc({ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' });
const reads = (Condition?: object): object => doc({ Effect: 'Allow', Action: 's3:GetObject', Resource: `${BUCKET}/*`, ...(Condition === undefined ? {} : { Condition }) });
/** The outcome of the request, and its network as the view shows it, by status. */
async function shown(own: object, net: Network, over: Json = {}): Promise<readonly unknown[]> {
  const world: Partial<WorldSpec> = {
    principals: [{ arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }), inline: { own }, boundary: null }],
    resources: [{ arn: BUCKET, type: 'bucket', account: MEMBER, region: REGION, policy: null }, ...network({ policy: ANY, ...net })],
  };
  const at = await worldRun(world);
  const asked = saved('request.json', request({ action: 's3:GetObject', resourceArn: OBJECT, objectOwner: { state: 'bucket-owner-enforced', assumptionId: 'no-acls' }, network: FROM_SUBNET, ...over }));
  const run = printed(await classify(options(at, { output: 'run', request: asked })))['runId'] as string;
  const verification = printed(await verifyRun({ workspace: at.workspace, run, evaluatorFactory: workerFactory }))['runId'] as string;
  const store = await FsArtifactStore.open(at.workspace);
  const view = ResultView.parse(await resultView({ store, run, verification }).finally(() => store.dispose()));
  const [found] = view.coverage.network;
  const by: Record<string, string[]> = {};
  for (const k of found?.keys ?? []) (by[k.status] ??= []).push(k.key);
  return [view.outcome.verificationStatus, view.outcome.exposed.label, view.uncertainty.filter((u) => u.bearing === 'blocks').map((u) => u.code), found?.state, by];
}

describe('a run of a request that declares its subnet', () => {
  const byEndpoint = reads({ StringEquals: { 'aws:SourceVpce': GATEWAY } });
  const rest = NETWORK_CONDITION_KEYS.filter((k) => k !== 'aws:SourceVpce');

  it('shows the keys that the evidence gives, and that nobody else declared', async () => {
    expect(await shown(byEndpoint, {})).toEqual(['VERIFIED', 'VALIDATED', [], 'from-vpc-subnet', { 'not-referenced': rest, derived: ['aws:SourceVpce'] }]);
    // Without a route to the endpoint the key is known to be absent, from the same evidence.
    expect(await shown(byEndpoint, { table: NO_ROUTE })).toEqual(['VERIFIED', 'REJECTED', [], 'from-vpc-subnet', { 'not-referenced': rest, derived: ['aws:SourceVpce'] }]);
    expect(await shown(reads(), {})).toEqual(['VERIFIED', 'VALIDATED', [], 'from-vpc-subnet', { 'not-referenced': [...NETWORK_CONDITION_KEYS] }]);
  });

  it('shows a key that the request declares too as declared by it', async () => {
    const declaredContext = [{ key: 'aws:SourceVpce', value: { state: 'present', value: GATEWAY }, justification: { kind: 'declared-assumption', assumptionId: 'no-acls' } }];
    expect(await shown(byEndpoint, {}, { declaredContext })).toEqual(['VERIFIED', 'VALIDATED', [], 'from-vpc-subnet', { 'not-referenced': rest, present: ['aws:SourceVpce'] }]);
  });

  it('knows no key when the evidence does not give the way', async () => {
    const [status, label, reasons, state, keys] = await shown(byEndpoint, { without: ['rtb-main'] });
    expect([status, label, state, keys]).toEqual(['VERIFIED', 'UNKNOWN', 'from-vpc-subnet', { unknown: [...NETWORK_CONDITION_KEYS] }]);
    expect(reasons).toContain('network-not-derived');
  });
});
