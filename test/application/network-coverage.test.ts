// SPDX-License-Identifier: AGPL-3.0-or-later
/** What a view says of the network at each request: the declared path, and the state of every network key. */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { networkOfClassification, networkOfEvaluation } from '../../src/application/network-coverage.js';
import { NETWORK_CONDITION_KEYS, RequestSpec, ResultView, type NetworkKeyStatus, type RequestClassification, type EvaluationRecord } from '../../src/domain/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { NETWORK_KEYS } from '../../src/validation/index.js';
import { MEMBER } from '../validation/world.js';
import { allow, deny, doc, environment, supplied, trusts, type Case } from '../verification/request-world.js';
import { workerFactory } from './m3-world.js';

vi.setConfig({ testTimeout: 60_000 });
let evaluator: Evaluator;
beforeAll(() => {
  evaluator = workerFactory(10_000);
});
afterAll(async () => {
  await evaluator.dispose();
});

const DIRECT = { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' } as const;
type Supplied = NonNullable<Parameters<typeof networkOfClassification>[1]>;
const asked = (network: Supplied['network'], declaredContext: readonly object[] = []): Supplied => ({ network, declaredContext: declaredContext as never });
type Network = ReturnType<typeof networkOfClassification>;
/** The keys with another status than `usual`. */
const but = (usual: NetworkKeyStatus, { keys }: Network): Record<string, string> => Object.fromEntries(keys.filter((k) => k.status !== usual).map((k) => [k.key, k.status]));

async function claimed(c: Case): Promise<RequestClassification> {
  const r = await classifySuppliedRequest(supplied(c, evaluator));
  if (!r.ok) throw new Error(JSON.stringify(r));
  return r.value.classification;
}
const asks = (Condition: object, more: Partial<Case> = {}): Case => ({ inline: { ask: doc(allow(Condition)) }, ...more });
const said = (key: string, value: string | null): object => ({ key, value: value === null ? { state: 'known-absent' } : { state: 'present', value }, justification: { kind: 'declared-assumption', assumptionId: 'said' } });
const IP = { IpAddress: { 'aws:sourceIP': '203.0.113.0/24' } };

describe('the list of network keys', () => {
  it('has every key that the engine treats as one, each once', () => {
    const own = NETWORK_CONDITION_KEYS.map((k) => k.toLowerCase());
    expect(new Set(own).size).toBe(own.length);
    expect([...NETWORK_KEYS].filter((k) => !own.includes(k))).toEqual([]);
  });
});

/** An account of which nothing says whether an organisation has it: its policies may be missing. */
const UNPLACED: Partial<Case> = { world: { accounts: [{ id: MEMBER, membership: 'unknown' }] } as never };

it('a view takes every network path that a request can declare', () => {
  const states = RequestSpec.shape.network.options.map((o) => o.shape.state.value);
  const { element } = ResultView.shape.coverage.shape.network;
  for (const state of states) expect([state, element.shape.state.safeParse(state).success]).toEqual([state, true]);
  expect(element.shape.state.safeParse('other').success).toBe(false);
});

describe('a classified request', () => {
  it.each<[string, Case, Record<string, string>]>([
    ['compares none', {}, {}],
    ['has one with a declared value', asks(IP, { spec: { declaredContext: [said('aws:SourceIp', '203.0.113.9')] as never } }), { 'aws:SourceIp': 'present' }],
    ['is declared to have none', asks({ Null: { 'aws:SourceVpce': 'true' } }, { spec: { declaredContext: [said('aws:SourceVpce', null)] as never } }), { 'aws:SourceVpce': 'absent' }],
    ['has one that varies', asks(IP, { spec: { declaredContext: [environment('aws:SourceIp', 'office')] as never } }), { 'aws:SourceIp': 'declared' }],
    ['has one with a declared domain', asks(IP, { domains: [{ key: 'aws:SourceIp', valued: 'single', absent: false, empty: false, values: ['203.0.113.9', '198.51.100.1'], assumptionId: 'office' }] }), { 'aws:SourceIp': 'declared' }],
  ])('%s', async (_name, c, expected) => {
    const claim = await claimed(c);
    expect(claim.engineStatus).not.toBe('unknown');
    const network = networkOfClassification('s1', asked(DIRECT), claim, true);
    expect(but('not-referenced', network)).toEqual(expected);
    expect({ ...network, keys: network.keys.map((k) => k.key) }).toEqual({ stepId: 's1', ...DIRECT, keys: [...NETWORK_CONDITION_KEYS] });
    expect(JSON.stringify(network)).not.toMatch(/10\.11|192\.0/u);
    // Without a verification nothing is known of its keys; what the input declares stays.
    const open = networkOfClassification('s1', asked(DIRECT), claim, false);
    expect([open.state, open.assumptionId, but('unknown', open)]).toEqual([DIRECT.state, DIRECT.assumptionId, {}]);
  });

  const present = { spec: { declaredContext: [said('aws:SourceIp', '203.0.113.9')] as never } };
  it.each<[string, Case, object?]>([
    // The request goes through no endpoint, so that key is absent whatever the condition says.
    ['a condition was not read', asks({ StringEqualsIgnoreCase: { 'aws:SourceVpce': 'vpce-1' } }, { trust: doc(trusts(IP)), ...present }), { 'aws:SourceVpce': 'absent' }],
    ['a resource holds a policy variable', { inline: { ask: doc(allow(IP)), other: doc({ ...allow(), Resource: `arn:aws:iam::${MEMBER}:role/\${aws:SourceVpc}` }) }, ...present }],
    ['a denied resource holds a policy variable', { inline: { ask: doc(allow(IP)), other: doc(deny(undefined, { Resource: `arn:aws:iam::${MEMBER}:role/\${aws:SourceVpc}` })) }, ...present }],
    ['a class of policies may be missing', { inline: { ask: doc(allow(IP)) }, ...present, ...UNPLACED }],
  ])('is not said to compare no other key when %s', async (_name, c, more = {}) => {
    expect(but('unknown', networkOfClassification(null, asked(DIRECT), await claimed(c), true))).toEqual({ 'aws:SourceIp': 'present', ...more });
  });

  it('is not said to compare no other key by any one of the signs that something was not read', async () => {
    const claim = await claimed(asks(IP, present));
    const regions = claim.regions;
    if (regions === null) throw new Error('no regions');
    const [first] = claim.coverage;
    if (first === undefined) throw new Error('no coverage');
    const others = (c: RequestClassification): string[] => [...new Set(Object.values(but('present', networkOfClassification(null, asked(DIRECT), c, true))))];
    expect(others(claim)).toEqual(['not-referenced']);
    expect(others({ ...claim, engineStatus: 'unknown' })).toEqual(['unknown']);
    expect(others({ ...claim, regions: { ...regions, unread: [{ policy: 0, pointer: '' }] } })).toEqual(['unknown']);
    expect(others({ ...claim, regions: null })).toEqual(['unknown']);
    expect(others({ ...claim, coverage: [{ ...first, applicability: 'unknown', completeness: 'complete' }] })).toEqual(['unknown']);
    expect(others({ ...claim, coverage: [{ ...first, applicability: 'applicable', completeness: 'incomplete' }] })).toEqual(['unknown']);
    expect(others({ ...claim, coverage: [{ ...first, applicability: 'not-applicable', completeness: 'unknown' }] })).toEqual(['not-referenced']);
  });

  it('that compares a key nobody speaks of has it unknown, and a step without request or claim has nothing', async () => {
    const compared = await claimed(asks(IP));
    expect(compared.regions?.keys.map((k) => [k.key, k.states.classification])).toEqual([['aws:sourceip', 'U']]);
    expect(but('not-referenced', networkOfClassification(null, asked({ state: 'unknown' }), compared, true))).toEqual({ 'aws:SourceIp': 'unknown' });
    const none = networkOfClassification('s2', null, null, true);
    expect([none.stepId, none.state, none.assumptionId, but('unknown', none)]).toEqual(['s2', null, null, {}]);
  });
});

describe('a request from a subnet', () => {
  const FROM = { state: 'from-vpc-subnet', assumptionId: 'origin', subnetArn: `arn:aws:ec2:eu-west-1:${MEMBER}:subnet/subnet-1` } as const;
  const fixed = (key: string, absent: boolean): RequestClassification['fixed'][number] => ({ key, states: { valued: 'single', classification: 'D', absent, empty: false, values: absent ? [] : ['v'] } });

  it('has as derived each key with one state that it does not declare, and only then', async () => {
    const claim = { ...(await claimed({})), fixed: [fixed('aws:sourcevpce', false), fixed('aws:sourcevpc', false), fixed('aws:sourceip', true), fixed('aws:vpcsourceip', false)] };
    const declared = [said('AWS:VpcSourceIp', '10.11.0.9')];
    const network = networkOfClassification(null, asked(FROM, declared), claim, true);
    expect(network).toMatchObject({ state: 'from-vpc-subnet', assumptionId: 'origin' });
    expect(JSON.stringify(network)).not.toContain('subnet-1');
    expect(but('not-referenced', network)).toEqual({ 'aws:SourceIp': 'derived', 'aws:SourceVpc': 'derived', 'aws:SourceVpce': 'derived', 'aws:VpcSourceIp': 'present' });
    expect(but('not-referenced', networkOfClassification(null, asked(DIRECT, declared), claim, true))).toEqual({ 'aws:SourceIp': 'absent', 'aws:SourceVpc': 'present', 'aws:SourceVpce': 'present', 'aws:VpcSourceIp': 'present' });
    expect(but('unknown', networkOfClassification(null, asked(FROM), claim, false))).toEqual({});
  });
});

describe('the request of a path of one step', () => {
  const entry = (key: string, value: object, classification = 'D'): object => ({ key, value, classification, justification: { kind: 'evidence', refs: ['x'], rule: 'r' } });
  const record = (entries: readonly object[], over: { conclusion?: string; kind?: string; completeness?: string } = {}): EvaluationRecord =>
    ({ resolved: { context: { entries }, coverage: [{ applicability: 'applicable', completeness: over.completeness ?? 'complete' }] }, conclusion: { result: { kind: over.kind ?? 'conclusion', conclusion: over.conclusion ?? 'ALLOW' } } }) as unknown as EvaluationRecord;
  const some = [
    entry('AWS:sourceip', { state: 'present', value: '10.11.0.9' }),
    entry('aws:SourceVpc', { state: 'known-absent' }),
    entry('aws:SourceVpce', { state: 'present-unknown-value' }, 'U'),
    entry('aws:SourceVpcArn', { state: 'unknown-presence' }, 'U'),
    entry('aws:VpcSourceIp', { state: 'present-unknown-value' }),
  ];

  it('has the state that its context gives each key', () => {
    const network = networkOfEvaluation(DIRECT, record(some), true);
    expect(network).toMatchObject({ stepId: null, ...DIRECT });
    expect(but('not-referenced', network)).toEqual({ 'aws:SourceIp': 'present', 'aws:SourceVpc': 'absent', 'aws:SourceVpce': 'unknown', 'aws:SourceVpcArn': 'unknown', 'aws:VpcSourceIp': 'unknown' });
    expect(networkOfEvaluation({ state: 'unknown' }, record([]), true)).toMatchObject({ state: 'unknown', assumptionId: null });
    expect(but('unknown', networkOfEvaluation(DIRECT, record(some), false))).toEqual({});
  });

  it('is not said to compare no other key without a conclusion over complete sources', () => {
    expect(but('unknown', networkOfEvaluation(DIRECT, null, true))).toEqual({});
    for (const over of [{ conclusion: 'UNKNOWN' }, { kind: 'error' }, { completeness: 'unknown' }]) expect(but('unknown', networkOfEvaluation(DIRECT, record(some, over), true))).toEqual({ 'aws:SourceIp': 'present', 'aws:SourceVpc': 'absent' });
  });
});
