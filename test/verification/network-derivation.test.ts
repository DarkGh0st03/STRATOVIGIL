// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The way from a subnet to Amazon S3, by the engine and by the verifier:
 * every rule, with evidence that fits, that says the opposite and that is
 * missing. Each answer is written here by hand from what AWS documents; the
 * two readings never serve as each other's reference. Synthetic only.
 */
import { describe, expect, it } from 'vitest';
import { NETWORK_ATTRIBUTES, deriveNetwork, inBlocks, isPublicAddress } from '../../src/validation/network.js';
import { EvidenceView } from '../../src/verification/evidence-view.js';
import { ATTRIBUTES_READ, localAddress, publicAddress, wayFrom } from '../../src/verification/network-reading.js';
import { MEMBER, STALE, buildWorld, type ResourceSpec } from '../validation/world.js';
import { BUCKET, EC2, ENDPOINT, FROM_SUBNET, GATEWAY, INTERFACE, LIST, NO_ROUTE, OBJECT, REGION, SERVICE, SUBNET, TABLE, TO_GATEWAY, TO_INTERNET, VPC, network, resource, type Network } from './network-world.js';

type Answer = 'gateway' | 'direct' | 'unknown' | 'contradicted';
interface Place {
  readonly region?: string | null;
  readonly subnetArn?: string;
  readonly objectArn?: string;
  readonly bucket?: boolean;
  /** Takes the place of the resource with its ARN. */
  readonly instead?: ResourceSpec;
}
function read(n: Network, p: Place = {}): Answer {
  const bucket: ResourceSpec = { arn: BUCKET, type: 'bucket', account: MEMBER, region: p.region === undefined ? REGION : p.region };
  const { snapshot } = buildWorld({ accounts: [{ id: MEMBER, membership: 'not-member' }], resources: [...(p.bucket === false ? [] : [bucket]), ...network(n).map((r) => (r.arn === p.instead?.arn ? p.instead : r))] });
  const declared = { ...FROM_SUBNET, subnetArn: p.subnetArn ?? SUBNET };
  const engine = deriveNetwork(snapshot, declared, p.objectArn ?? OBJECT);
  const verifier = wayFrom(new EvidenceView(snapshot), declared.subnetArn, p.objectArn ?? OBJECT);
  if (engine.state === 'gateway') {
    expect(verifier).toMatchObject({ kind: 'endpoint', region: engine.region, id: engine.endpointId, vpc: engine.vpcId, vpcArn: engine.vpcArn, account: engine.accountId });
    return 'gateway';
  }
  expect(verifier.kind, verifier.kind === 'none' ? verifier.why : '').toBe(engine.state === 'direct' ? 'internet' : 'none');
  return engine.state === 'unknown' && engine.contradicted ? 'contradicted' : engine.state;
}
const all = (answer: Answer, cases: Readonly<Record<string, Network>>): void => {
  for (const [name, n] of Object.entries(cases)) expect(read(n), name).toBe(answer);
};
/** Another endpoint for Amazon S3 in the VPC, in its list and in the evidence. */
const second = (facts: object, extra: Network = {}): Network => ({ ...extra, vpc: { 's3-endpoint:vpce-2': true, ...extra.vpc }, more: [resource('vpc-endpoint', 'vpce-2', { ...INTERFACE, ...facts }), ...(extra.more ?? [])] });
const PRIVATE_DNS = { 'private-dns': true, 'private-dns-inbound-only': false };
const INBOUND_ONLY = { 'private-dns': true, 'private-dns-inbound-only': true };

describe('the way from a subnet to Amazon S3', () => {
  it('goes through the gateway endpoint of its route table, also beside a route to an internet gateway', () => {
    // Gateway endpoints: traffic for the prefix list of the service uses the endpoint route.
    expect(read({})).toBe('gateway');
    all('gateway', {
      'no other way out': { table: { 'route:0.0.0.0/0': undefined, 'route-state:0.0.0.0/0': undefined } },
      'a NAT device for the rest': { table: { 'route:0.0.0.0/0': 'nat-1' } },
      'a policy that is not read here': { policy: 'unknown' },
      'records that the service defines': { endpoint: { 'dns-record-ip-type': 'service-defined' } },
    });
  });

  it('leaves by the internet gateway when no route leads to an endpoint', () => {
    expect(read({ table: NO_ROUTE })).toBe('direct');
    all('direct', {
      'no endpoint at all': { table: NO_ROUTE, vpc: { [`s3-endpoint:${GATEWAY}`]: undefined }, without: [GATEWAY] },
      'an interface endpoint without private DNS': second({}, { table: NO_ROUTE }),
      'no DynamoDB prefix list': { table: NO_ROUTE, vpc: { 'dynamodb-prefix-list': undefined } },
    });
    all('unknown', {
      'a NAT device': { table: { ...NO_ROUTE, 'route:0.0.0.0/0': 'nat-1' } },
      'a transit gateway': { table: { ...NO_ROUTE, 'route:0.0.0.0/0': 'tgw-1' } },
      'a blackhole': { table: { ...NO_ROUTE, 'route-state:0.0.0.0/0': 'blackhole' } },
      'a route without a state': { table: { ...NO_ROUTE, 'route-state:0.0.0.0/0': undefined } },
      'no default route': { table: { ...NO_ROUTE, 'route:0.0.0.0/0': undefined, 'route-state:0.0.0.0/0': undefined } },
      'a target that is absent': { table: { ...NO_ROUTE, 'route:0.0.0.0/0': null } },
    });
  });

  it('is not known when an interface endpoint may take the name', () => {
    // Endpoints for S3: with private DNS the name of the service resolves to the interface endpoint, whatever the route table has.
    for (const table of [{}, NO_ROUTE]) {
      all('unknown', {
        'private DNS': second(PRIVATE_DNS, { table }),
        'private DNS, inbound only not observed': second({ 'private-dns': true }, { table }),
        'private DNS, inbound only absent': second({ 'private-dns': true, 'private-dns-inbound-only': null }, { table }),
        'private DNS not observed': second({ 'private-dns': undefined }, { table }),
        'private DNS not observed, inbound only': second({ 'private-dns': undefined, 'private-dns-inbound-only': true }, { table }),
        'private DNS absent': second({ 'private-dns': null }, { table }),
        'an endpoint without evidence': { table, vpc: { 's3-endpoint:vpce-2': true } },
        'a type that is not modelled': second({ type: 'GatewayLoadBalancer' }, { table }),
        'a type that is not observed': second({ type: undefined }, { table }),
        'a list that is not complete': { table, vpc: { 's3-endpoints': 'truncated' } },
        'a list that is not observed': { table, vpc: { 's3-endpoints': undefined } },
        'an entry said not to be so': second({}, { table, vpc: { 's3-endpoint:vpce-2': false } }),
        'an entry without a value': second({}, { table, vpc: { 's3-endpoint:vpce-2': null } }),
        'an entry that is a text': second({}, { table, vpc: { 's3-endpoint:vpce-2': 'true' } }),
      });
      expect(read(second({}, { table }))).toBe(table === NO_ROUTE ? 'direct' : 'gateway');
    }
    // Inbound only: the requests from the VPC go on to the gateway endpoint; without a route to it AWS does not say.
    expect(read(second(INBOUND_ONLY))).toBe('gateway');
    expect(read(second(INBOUND_ONLY, { table: NO_ROUTE }))).toBe('unknown');
  });

  it('is contradicted by an endpoint that the lists do not have, or that is of another service or VPC', () => {
    const hidden = (facts: object, extra: Partial<ResourceSpec> = {}): Network => ({ more: [resource('vpc-endpoint', 'vpce-3', { ...INTERFACE, ...PRIVATE_DNS, ...facts }, extra)] });
    all('contradicted', {
      'one that is not listed': hidden({}),
      'another service': { endpoint: { service: `com.amazonaws.${REGION}.dynamodb` } },
      'another VPC': { endpoint: { vpc: 'vpc-2' } },
      'a route to one that is not listed': { vpc: { [`s3-endpoint:${GATEWAY}`]: undefined }, without: [GATEWAY] },
      'a route table of another VPC': { table: { vpc: 'vpc-2' } },
    });
    all('gateway', {
      'one of another VPC': hidden({ vpc: 'vpc-2' }),
      'one of another service': hidden({ service: `com.amazonaws.${REGION}.sqs` }),
      'one that is no longer fresh': hidden({}, { at: STALE }),
    });
    // What it was before does not count beside what it is now.
    const was = hidden({}, { at: STALE }).more ?? [];
    expect(read({ more: [...was, ...(hidden({ vpc: 'vpc-2' }).more ?? [])] })).toBe('gateway');
  });

  it('is not known when a DNS setting or rule of the VPC may give the name another address', () => {
    const host = `s3.${REGION}.amazonaws.com`;
    for (const flag of ['dns-support', 'dns-hostnames', 'amazon-dns']) {
      all('unknown', { [`${flag} off`]: { vpc: { [flag]: false } }, [`${flag} not observed`]: { vpc: { [flag]: undefined } }, [`${flag} a text`]: { vpc: { [flag]: 'true' } } });
    }
    all('unknown', { 'overrides not complete': { vpc: { 'dns-overrides': 'truncated' } }, 'overrides not observed': { vpc: { 'dns-overrides': undefined } } });
    for (const domain of [host, `${host}.`, host.toUpperCase(), `data-1.${host}`, `${REGION}.amazonaws.com`, 'amazonaws.com', 'com', '.', '*', '*.', '*.com', `*.${host}`, `*.data-1.${host}`, 's3.*.amazonaws.com', 'data-*']) {
      expect(read({ vpc: { [`dns-override:${domain}`]: true } }), domain).toBe('unknown');
    }
    for (const domain of ['example.com', '*.example.com', `data-2.${host}`, `x.data-1.${host}`, 's3.eu-west-2.amazonaws.com', 'azonaws.com', 'internal']) {
      expect(read({ vpc: { [`dns-override:${domain}`]: true } }), domain).toBe('gateway');
      expect(read({ vpc: { [`dns-override:${domain}`]: false } }), domain).toBe('unknown');
    }
  });

  it('is not known when another route may be the more specific one for Amazon S3', () => {
    // Subnet route tables: the most specific route that matches is used.
    const to = (destination: string, target = 'vgw-1'): Network => ({ table: { [`route:${destination}`]: target, [`route-state:${destination}`]: 'active' } });
    for (const d of ['52.218.0.0/17', '0.0.0.0/1', '128.0.0.0/1', '3.5.0.0/16', '10.0.0.0/7', '172.16.0.0/11', '172.15.0.0/16', '172.32.0.0/16', '192.168.0.0/15', '192.169.0.0/16', 'pl-3', 'text', '10.0.0.0', '10.0.0.0/33', '10.0.0.0/8/8', '10.0.0/8', '256.0.0.0/8', 'g::/0', '10.0.0.0/x', '/8']) {
      expect(read(to(d)), d).toBe('unknown');
    }
    for (const d of ['10.0.0.0/8', '10.1.0.0/16', '172.16.0.0/12', '172.31.0.0/16', '192.168.0.0/16', '192.168.1.0/24', '10.0.0.1/32', '::/0', '2001:db8::/32', 'pl-2']) {
      expect(read(to(d)), d).toBe('gateway');
    }
    expect(read({ ...to('pl-2'), vpc: { 'dynamodb-prefix-list': undefined } })).toBe('unknown');
    expect(read({ ...to('pl-2'), vpc: { 'dynamodb-prefix-list': null } })).toBe('unknown');
    all('unknown', { 'routes not complete': { table: { routes: 'truncated' } }, 'routes not observed': { table: { routes: undefined } } });
  });

  it('needs the endpoint of the route to be an available gateway that answers with IPv4 records', () => {
    all('unknown', {
      'not available': { endpoint: { state: 'deleting' } },
      'no state': { endpoint: { state: undefined } },
      'both kinds of records': { endpoint: { 'dns-record-ip-type': 'dualstack' } },
      'records not observed': { endpoint: { 'dns-record-ip-type': undefined } },
      'an interface endpoint': { endpoint: { type: 'Interface', 'private-dns': false } },
      'a blackhole': { table: { [`route-state:${LIST}`]: 'blackhole' } },
      'a state that is not observed': { table: { [`route-state:${LIST}`]: undefined } },
      'a target that is no endpoint': { table: { [`route:${LIST}`]: 'nat-1' } },
      'a target that is absent': { table: { [`route:${LIST}`]: null } },
    });
  });

  it('starts from the subnet, its VPC and the table that it is associated with', () => {
    const other = (facts: object): Network => ({ subnet: { 'route-table': 'rtb-2' }, more: [resource('route-table', 'rtb-2', { ...TABLE, ...facts })] });
    expect(read(other({ ...TO_INTERNET }))).toBe('direct');
    expect(read(other({ ...TO_GATEWAY }))).toBe('gateway');
    expect(read({ subnet: { 'route-table': 'rtb-2' } })).toBe('unknown');
    all('unknown', {
      'an association not observed': { subnet: { 'route-table': undefined } },
      'no main table': { vpc: { 'main-route-table': undefined } },
      'a main table that is absent': { vpc: { 'main-route-table': null } },
      'no prefix list': { vpc: { 's3-prefix-list': undefined } },
      'a prefix list that is not one': { vpc: { 's3-prefix-list': 'the list' }, table: NO_ROUTE },
      'a block for a prefix list': { vpc: { 's3-prefix-list': '0.0.0.0/0' }, table: NO_ROUTE },
      'no VPC': { subnet: { vpc: undefined } },
      'a VPC without evidence': { without: ['vpc-1'] },
      'a subnet without evidence': { without: ['subnet-1'] },
      'a table without evidence': { without: ['rtb-main'] },
      'a Local Zone': { subnet: { 'zone-type': 'local-zone' } },
      'a Wavelength Zone': { subnet: { 'zone-type': 'wavelength-zone' } },
      'a zone not observed': { subnet: { 'zone-type': undefined } },
      'an Outpost': { subnet: { outpost: 'op-1' } },
      'an Outpost not observed': { subnet: { outpost: undefined } },
    });
  });

  it('needs the bucket in the region of the subnet', () => {
    expect(read({}, { region: 'eu-west-2' })).toBe('unknown');
    expect(read({}, { region: null })).toBe('unknown');
    expect(read({}, { bucket: false })).toBe('unknown');
    expect(read({ more: [{ arn: BUCKET, type: 'bucket', account: MEMBER, region: 'eu-west-2' }] })).toBe('unknown');
    expect(read({}, { objectArn: 'arn:aws:s3:::data-2/a' })).toBe('unknown');
    expect(read({}, { subnetArn: SUBNET.replace('arn:aws:', 'arn:aws-cn:') })).toBe('unknown');
    expect(read({}, { subnetArn: SUBNET.replace(REGION, 'eu-west-2') })).toBe('unknown');
  });

  it('needs evidence that is fresh, and of which every observation says the same', () => {
    const parts = { subnet: resource('subnet', 'subnet-1', { vpc: 'vpc-1', 'route-table': null, 'zone-type': 'availability-zone', outpost: null }), vpc: resource('vpc', 'vpc-1', VPC), table: resource('route-table', 'rtb-main', { ...TABLE, ...TO_INTERNET, ...TO_GATEWAY }), endpoint: resource('vpc-endpoint', GATEWAY, ENDPOINT) };
    for (const [name, r] of Object.entries(parts)) {
      const id = r.arn.slice(r.arn.lastIndexOf('/') + 1);
      const again = (more: ResourceSpec): Network => ({ more: [more] });
      const replaced = (by: ResourceSpec): Answer => read({}, { instead: by });
      expect(['unknown', 'contradicted'], name).toContain(read({ without: [id] }));
      expect(read(again(r)), name).toBe('gateway');
      expect(read(again({ ...r, attributes: [] })), name).toBe('unknown');
      expect(read(again({ ...r, attributes: (r.attributes ?? []).slice(1) })), name).toBe('unknown');
      expect(read(again({ ...r, attributes: [...(r.attributes ?? []), { name: 'network.other', value: 'x' }] })), name).toBe('unknown');
      expect(read(again({ ...r, attributes: [...(r.attributes ?? []).slice(1), { name: r.attributes?.[0]?.name ?? '', value: 'other' }] })), name).toBe('unknown');
      expect(replaced({ ...r, at: STALE }), name).toBe('unknown');
      expect(replaced(r), name).toBe('gateway');
      // An older one that is not fresh has no say.
      expect(read(again({ ...r, attributes: [], at: STALE })), name).toBe('gateway');
      expect(read(again({ ...r, attributes: [...(r.attributes ?? []), { name: 'kind', value: 'x' }] })), name).toBe('gateway');
    }
    // Two tables that together have the route, and neither alone.
    expect(read({ table: { ...NO_ROUTE }, more: [parts.table] })).toBe('unknown');
    for (const kind of ['subnet', 'vpc', 'table', 'endpoint'] as const) {
      expect(read({ [kind]: { surprise: 'x' } }), kind).toBe('unknown');
      expect(read({ [kind]: { 'route:': 'x' } }), kind).toBe('unknown');
    }
  });

  it('takes no attribute that is there without a value for one that is absent', () => {
    const at = resource('subnet', 'subnet-1', { vpc: 'vpc-1', 'zone-type': 'availability-zone' }).attributes ?? [];
    const absent = (name: string) => ({ name: `network.${name}`, value: null });
    const both = [absent('route-table'), absent('outpost')];
    const subnet = (attributes: NonNullable<ResourceSpec['attributes']>): Answer => read({}, { instead: resource('subnet', 'subnet-1', {}, { attributes }) });
    expect(subnet([...at, ...both])).toBe('gateway');
    for (const state of ['present', 'present-unknown-value'] as const) for (const name of ['route-table', 'outpost']) expect(subnet([...at, ...both.map((a) => (a.name.endsWith(name) ? { ...a, state } : a))]), `${name} ${state}`).toBe('unknown');
  });

  it('is read from the same names by both', () => {
    for (const [kind, names] of Object.entries(NETWORK_ATTRIBUTES)) {
      const mine = ATTRIBUTES_READ[kind as keyof typeof ATTRIBUTES_READ];
      const written = mine.source.replace(/^\^\(\?:|\)\$$/gu, '').replace(/\(\?:([^)]*)\):\.\+/gu, (_, group: string) => group.split('|').map((g) => `${g}:`).join('|')).split('|');
      expect(new Set(written), kind).toEqual(new Set(names));
    }
    expect(Object.keys(ATTRIBUTES_READ)).toEqual(Object.keys(NETWORK_ATTRIBUTES));
    expect(EC2.endsWith(':') && SERVICE.endsWith('.s3')).toBe(true);
  });
});

describe('a public IPv4 address', () => {
  it('is one that a host of the internet can have', () => {
    for (const [value, is] of [['198.51.100.7', true], ['9.255.255.255', true], ['11.0.0.0', true], ['172.15.255.255', true], ['172.32.0.0', true], ['192.167.0.1', true], ['192.169.0.1', true], ['10.0.0.1', false], ['10.255.255.255', false], ['172.16.0.0', false], ['172.31.255.255', false], ['192.168.0.1', false],
      ['0.0.0.0', false], ['0.255.255.255', false], ['1.0.0.0', true], ['100.63.255.255', true], ['100.64.0.0', false], ['100.127.255.255', false], ['100.128.0.0', true], ['126.255.255.255', true], ['127.0.0.1', false], ['127.255.255.255', false], ['128.0.0.0', true],
      ['169.253.255.255', true], ['169.254.0.0', false], ['169.254.255.255', false], ['169.255.0.0', true], ['191.255.255.255', true], ['192.0.0.0', false], ['192.0.0.255', false], ['192.0.1.0', true], ['198.17.255.255', true], ['198.18.0.0', false], ['198.19.255.255', false], ['198.20.0.0', true], ['223.255.255.255', true], ['224.0.0.0', false], ['240.0.0.1', false], ['255.255.255.255', false], ['::1', false], ['1.2.3', false], ['1.2.3.4.5', false], ['256.1.1.1', false], ['01.2.3.4', false], ['1.2.3.x', false], ['', false]] as const) {
      expect([isPublicAddress(value), publicAddress(value)], value).toEqual([is, is]);
    }
  });
});

describe('an address of the VPC', () => {
  it('is one in a block of its local routes', () => {
    const { snapshot } = buildWorld({ accounts: [{ id: MEMBER, membership: 'not-member' }], resources: [{ arn: BUCKET, type: 'bucket', account: MEMBER, region: REGION }, ...network({ table: { 'route:172.16.4.0/22': 'local', 'route-state:172.16.4.0/22': 'active', 'route:192.168.0.0/16': 'pcx-1', 'route-state:192.168.0.0/16': 'active', 'route:2001:db8::/56': 'local', 'route-state:2001:db8::/56': 'active' } })] });
    const [engine, verifier] = [deriveNetwork(snapshot, FROM_SUBNET, OBJECT), wayFrom(new EvidenceView(snapshot), SUBNET, OBJECT)];
    if (engine.state !== 'gateway' || verifier.kind !== 'endpoint') throw new Error('not through the endpoint');
    for (const [value, is] of [['10.0.0.0', true], ['10.0.255.255', true], ['10.1.0.0', false], ['9.255.255.255', false], ['172.16.4.0', true], ['172.16.7.255', true], ['172.16.8.0', false], ['172.16.3.255', false], ['192.168.0.1', false], ['8.8.8.8', false], ['2001:db8::1', false], ['10.0.0.0/16', false], ['010.0.0.1', false], ['', false]] as const) {
      expect([inBlocks(value, engine.blocks), localAddress(value, verifier)], value).toEqual([is, is]);
    }
  });

  it('is read from no more observations than a claim can list', () => {
    const many = (n: number) => {
      const ids = Array.from({ length: n }, (_, i) => `vpce-a${String(i)}`);
      return network({ vpc: Object.fromEntries(ids.map((id) => [`s3-endpoint:${id}`, true])), more: ids.map((id) => resource('vpc-endpoint', id, INTERFACE)) });
    };
    const at = (n: number) => deriveNetwork(buildWorld({ accounts: [{ id: MEMBER, membership: 'not-member' }], resources: [{ arn: BUCKET, type: 'bucket', account: MEMBER, region: REGION }, ...many(n)] }).snapshot, FROM_SUBNET, OBJECT);
    // The subnet, the VPC, the table and the gateway are four of them.
    expect([at(59).state, at(59).evidence.length]).toEqual(['gateway', 63]);
    expect(at(60)).toMatchObject({ state: 'unknown', contradicted: false });
  });
});
