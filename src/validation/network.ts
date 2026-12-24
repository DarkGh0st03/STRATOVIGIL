// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * How a request from a subnet reaches Amazon S3, from the evidence (FR41).
 *
 * The request declares its subnet, and nothing else of the network. The
 * snapshot holds the rest as `network.*` attributes of the subnet, its VPC,
 * the route table and the endpoints. Two states are derived: through one
 * gateway endpoint, or through an internet gateway and no endpoint. In every
 * other case nothing is, with the reason.
 *
 * One subnet, one route table and one hop: this follows no path through a
 * network. Whether the traffic is let through is not asked. The verifier has
 * its own reading of the same evidence.
 */
import type { RequestSpec, Snapshot, SourceCoverage } from '../domain/index.js';

export interface GatewayEndpoint {
  readonly state: 'gateway';
  readonly region: string;
  readonly endpointId: string;
  readonly endpointArn: string;
  readonly vpcId: string;
  readonly vpcArn: string;
  /** The account of the endpoint and of the VPC. */
  readonly accountId: string;
  /** The blocks of the VPC: the destinations of its local routes. No IPv4 address is in one of IPv6. */
  readonly blocks: readonly string[];
  readonly evidence: readonly string[];
}
export type DerivedNetwork =
  | GatewayEndpoint
  | { readonly state: 'direct'; readonly region: string; readonly evidence: readonly string[] }
  | { readonly state: 'unknown'; readonly contradicted: boolean; readonly reason: string; readonly evidence: readonly string[] };

type FromSubnet = Extract<RequestSpec['network'], { state: 'from-vpc-subnet' }>;

/** What the declaration of a subnet is about. */
export const fromSubnetSubject = (subnetArn: string): string => `the caller itself sends the request from an IPv4 address of ${subnetArn}, by the regional name of Amazon S3 as the Amazon DNS server gives it, and through no proxy`;

/** What an assumption that a policy class rests on is about: the subnet, where the way of the request is derived. */
export function classSubject(c: Pick<SourceCoverage, 'policyClass' | 'evidence'>): string {
  const subnet = c.evidence.find((e) => e.startsWith(SUBNET_REF));
  return subnet === undefined ? `policy class ${c.policyClass}` : fromSubnetSubject(subnet.slice(SUBNET_REF.length));
}
/** Marks the subnet of the request in the evidence of a coverage entry. */
export const SUBNET_REF = 'request:subnet:';

const PREFIX = 'resource.attr.network.';
type Fact = string | boolean | null;

/** Ends the derivation. */
class Open extends Error {
  readonly contradicted: boolean;
  constructor(reason: string, contradicted = false) {
    super(reason);
    this.contradicted = contradicted;
  }
}
const open = (reason: string): never => {
  throw new Open(reason);
};
const against = (reason: string): never => {
  throw new Open(reason, true);
};

/** The names of the attributes of each resource; those that end in `:` go on with what they are about. */
export const NETWORK_ATTRIBUTES = Object.freeze({
  subnet: ['vpc', 'route-table', 'zone-type', 'outpost'],
  vpc: ['main-route-table', 'dns-support', 'dns-hostnames', 'amazon-dns', 's3-prefix-list', 'dynamodb-prefix-list', 's3-endpoints', 's3-endpoint:', 'dns-overrides', 'dns-override:'],
  'route-table': ['vpc', 'routes', 'route:', 'route-state:'],
  'vpc-endpoint': ['vpc', 'service', 'type', 'state', 'private-dns', 'private-dns-inbound-only', 'dns-record-ip-type'],
} as const);
type Kind = keyof typeof NETWORK_ATTRIBUTES;

/** What the fresh observations of one resource say, all of them alike. */
class Facts {
  private readonly name: string;
  private readonly facts: ReadonlyMap<string, Fact>;
  constructor(name: string, facts: ReadonlyMap<string, Fact>) {
    this.name = name;
    this.facts = facts;
  }
  /** The value; null when it was observed to be absent. */
  get(attribute: string): Fact {
    const v = this.facts.get(attribute);
    return v === undefined ? open(`${attribute} of ${this.name} is not evidenced`) : v;
  }
  text(attribute: string): string {
    const v = this.get(attribute);
    return typeof v === 'string' ? v : open(`${attribute} of ${this.name} has no value`);
  }
  flag(attribute: string): boolean {
    const v = this.get(attribute);
    return typeof v === 'boolean' ? v : open(`${attribute} of ${this.name} is neither true nor false`);
  }
  /** What a list names. The evidence has to say that the list is complete. */
  list(attribute: string, entry: string): readonly string[] {
    if (this.text(attribute) !== 'complete') open(`${attribute} of ${this.name} is not a complete list`);
    return [...this.facts.keys()].filter((k) => k.startsWith(entry)).map((k) => k.slice(entry.length));
  }
  /** The same for a list whose entries have no value of their own: each has to be true. */
  names(attribute: string, entry: string): readonly string[] {
    const names = this.list(attribute, entry);
    for (const n of names) if (!this.flag(`${entry}${n}`)) open(`${entry}${n} of ${this.name} is said not to be so`);
    return names;
  }
}

class Reader {
  readonly evidence = new Set<string>();
  private readonly snapshot: Snapshot;
  constructor(snapshot: Snapshot) {
    this.snapshot = snapshot;
  }

  /** The one resource with this ARN that exists at the analysis time. */
  current(arn: string): Snapshot['identities'][number] {
    const { aliases, identities, scope } = this.snapshot;
    const id = aliases.find((a) => a.alias === `${scope.partition}:resource:${arn}`)?.current ?? null;
    return (id === null ? undefined : identities.find((i) => i.identityId === id)) ?? open(`${arn} is not current in the evidence`);
  }

  /**
   * Its attributes. Each fresh observation of it has to say the same: a route
   * that a later one no longer has would otherwise stay in what they give
   * together. This is stricter than the precedence of one source over another.
   */
  facts(kind: Kind, arn: string): Facts {
    const { identityId } = this.current(arn);
    const byObservation = new Map<string, Map<string, Fact | undefined>>();
    for (const a of this.snapshot.assertions) {
      if (a.subject !== identityId || a.freshness !== 'fresh') continue;
      for (const observation of a.evidence) {
        const said = byObservation.get(observation) ?? new Map<string, Fact | undefined>();
        byObservation.set(observation, said);
        if (!a.predicate.startsWith(PREFIX)) continue;
        const v = a.value;
        said.set(a.predicate.slice(PREFIX.length), v.state === 'known-absent' ? null : v.state === 'present' && (typeof v.value === 'string' || typeof v.value === 'boolean') ? v.value : undefined);
      }
    }
    const [first, ...others] = [...byObservation].map(([observation, said]) => {
      this.evidence.add(observation);
      return said;
    });
    if (first === undefined) return open(`${arn} has no fresh evidence`);
    const facts = new Map<string, Fact>();
    for (const [name, value] of first) {
      if (value === undefined) return open(`${name} of ${arn} has a value that is not known`);
      if (!NETWORK_ATTRIBUTES[kind].some((n) => (n.endsWith(':') ? name.startsWith(n) && name.length > n.length : name === n))) return open(`${name} of ${arn} is not an attribute that is read`);
      facts.set(name, value);
    }
    if (others.some((o) => o.size !== first.size || [...first].some(([name, value]) => o.get(name) !== value))) return open(`the observations of ${arn} do not say the same`);
    return new Facts(arn, facts);
  }

  /** An endpoint of the VPC for the service that the evidence has and the complete list has not is a contradiction. */
  unlisted(prefix: string, vpcId: string, service: string, listed: ReadonlySet<string>): void {
    const says = (subject: string, name: string, value: string): boolean => this.snapshot.assertions.some((a) => a.subject === subject && a.freshness === 'fresh' && a.predicate === `${PREFIX}${name}` && a.value.state === 'present' && a.value.value === value);
    for (const { arn, identityId, existence } of this.snapshot.identities) {
      if (existence !== 'current' || arn?.startsWith(prefix) !== true || listed.has(arn.slice(prefix.length))) continue;
      if (says(identityId, 'vpc', vpcId) && says(identityId, 'service', service)) against(`${arn} is an endpoint for Amazon S3 that the complete list of the VPC does not have`);
    }
  }
}

/** Whether a name of a zone, or of a rule, is about a host: the same name or one above it. */
function covers(domain: string, host: string): boolean {
  const name = domain.toLowerCase().replace(/\.+$/u, '').replace(/^\*(?:\.|$)/u, '');
  if (name.includes('*')) return open(`the name ${domain} is not read`);
  return name === '' || host === name || host.endsWith(`.${name}`);
}

/** Whether every address of an IPv4 block is private (RFC 1918): Amazon S3 has none there. */
function isPrivate(address: string, length: number): boolean {
  const [a = -1, b = -1] = address.split('.').map(Number);
  return (a === 10 && length >= 8) || (a === 172 && b >= 16 && b <= 31 && length >= 12) || (a === 192 && b === 168 && length >= 16);
}
const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/u;

const asNumber = (address: string): number => address.split('.').reduce((n, part) => n * 256 + Number(part), 0);
/** Whether an IPv4 address is in one of the blocks. */
export function inBlocks(value: string, blocks: readonly string[]): boolean {
  return IPV4.test(value) && blocks.some((block) => {
    const [first = '', length = ''] = block.split('/');
    const size = 2 ** (32 - Number(length));
    return Math.floor(asNumber(value) / size) === Math.floor(asNumber(first) / size);
  });
}

/** The blocks that no host of the internet has (IANA special-purpose registry, multicast and reserved). Those for documentation are not among them: examples use them. */
const NOT_PUBLIC: readonly string[] = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.168.0.0/16', '198.18.0.0/15', '224.0.0.0/3'];
/** Whether a value is a public IPv4 address, the only one that a request from an internet gateway has. */
export const isPublicAddress = (value: string): boolean => IPV4.test(value) && !inBlocks(value, NOT_PUBLIC);

/** Whether a route can hold no address of Amazon S3, or only as the least specific of all. */
function isApart(destination: string): boolean {
  if (destination === '0.0.0.0/0') return true;
  const [address = '', length = '', ...more] = destination.split('/');
  if (more.length > 0 || !/^\d{1,3}$/u.test(length)) return false;
  return IPV4.test(address) ? Number(length) <= 32 && isPrivate(address, Number(length)) : /^[0-9a-f:]*:[0-9a-f:]*$/iu.test(address);
}

function derive(reader: Reader, network: FromSubnet, objectArn: string): Omit<GatewayEndpoint, 'evidence'> | { readonly state: 'direct'; readonly region: string } {
  // Every ARN below is of the partition aws: nothing is found for a subnet of another one.
  const [, , , region = '', account = '', resource = ''] = network.subnetArn.split(':');
  const [bucket = ''] = objectArn.split(':').slice(5).join(':').split('/');
  const arnOf = (kind: Kind, id: string): string => `arn:aws:ec2:${region}:${account}:${kind}/${id}`;
  if (reader.current(`arn:aws:s3:::${bucket}`).region !== region) open('the bucket is not evidenced in the region of the subnet');

  const subnet = reader.facts('subnet', network.subnetArn);
  if (subnet.text('zone-type') !== 'availability-zone' || subnet.get('outpost') !== null) open(`${resource} is not in an Availability Zone`);
  const vpcId = subnet.text('vpc');
  const vpc = reader.facts('vpc', arnOf('vpc', vpcId));
  const inVpc = (facts: Facts, what: string): void => {
    if (facts.text('vpc') !== vpcId) against(`${what} is of another VPC than the subnet`);
  };

  // The name has to give the public addresses of Amazon S3, unless an endpoint of the VPC takes it.
  for (const flag of ['dns-support', 'dns-hostnames', 'amazon-dns']) if (!vpc.flag(flag)) open(`${flag} of ${vpcId} is off`);
  // What answers for the name of the service answers for that of the bucket too, which is below it.
  const host = `${bucket}.s3.${region}.amazonaws.com`;
  for (const domain of vpc.names('dns-overrides', 'dns-override:')) if (covers(domain, host)) open(`the DNS of the VPC may give the name another address, by ${domain}`);

  // Every endpoint for Amazon S3 of the VPC: the route table does not show those that take the name.
  const listed = vpc.names('s3-endpoints', 's3-endpoint:');
  const endpoints = new Map(listed.map((id) => [id, reader.facts('vpc-endpoint', arnOf('vpc-endpoint', id))]));
  const service = `com.amazonaws.${region}.s3`;
  let resolverOnly = false;
  for (const [id, endpoint] of endpoints) {
    inVpc(endpoint, id);
    if (endpoint.text('service') !== service) against(`${id} is listed for Amazon S3 and is of another service`);
    const type = endpoint.text('type');
    if (type === 'Gateway') continue;
    if (type !== 'Interface') open(`${id} is of a type that is not modelled`);
    if (!endpoint.flag('private-dns')) continue;
    if (!endpoint.flag('private-dns-inbound-only')) open(`the interface endpoint ${id} may take the request by its private DNS name`);
    resolverOnly = true;
  }
  reader.unlisted(arnOf('vpc-endpoint', ''), vpcId, service, new Set(listed));

  const own = subnet.get('route-table');
  const table = own === null ? vpc.text('main-route-table') : subnet.text('route-table');
  const routes = reader.facts('route-table', arnOf('route-table', table));
  inVpc(routes, table);
  const destinations = routes.list('routes', 'route:');
  const s3List = vpc.text('s3-prefix-list');
  if (!s3List.startsWith('pl-')) open('the prefix list of Amazon S3 is not one');
  for (const d of destinations) {
    if (d === s3List || isApart(d)) continue;
    if (!d.startsWith('pl-') || d !== vpc.text('dynamodb-prefix-list')) open(`the route to ${d} may be the more specific one for Amazon S3`);
  }
  const target = (destination: string): string => {
    if (routes.text(`route-state:${destination}`) !== 'active') open(`the route to ${destination} is not active`);
    return routes.text(`route:${destination}`);
  };

  if (destinations.includes(s3List)) {
    const id = target(s3List);
    if (!/^vpce-[0-9a-z]+$/u.test(id)) open('the route to Amazon S3 does not lead to an endpoint');
    const gateway = endpoints.get(id) ?? against(`the route to Amazon S3 leads to ${id}, which the complete list of the endpoints does not have`);
    if (gateway.text('type') !== 'Gateway' || gateway.text('state') !== 'available') open(`${id} is not an available gateway endpoint`);
    if (!['ipv4', 'service-defined'].includes(gateway.text('dns-record-ip-type'))) open(`${id} does not answer with IPv4 records alone`);
    const blocks = destinations.filter((d) => routes.get(`route:${d}`) === 'local');
    return { state: 'gateway', region, endpointId: id, endpointArn: arnOf('vpc-endpoint', id), vpcId, vpcArn: arnOf('vpc', vpcId), accountId: account, blocks };
  }
  // After a NAT device or another hop the route table of another subnet decides.
  if (!target('0.0.0.0/0').startsWith('igw-')) open('without a route to an endpoint the request does not leave by an internet gateway of the subnet');
  if (resolverOnly) open('AWS does not say how the name resolves in a subnet without a route to the gateway endpoint');
  return { state: 'direct', region };
}

/** A justification holds 64 references, and the assumption is one of them. */
const MAX_OBSERVATIONS = 63;

/** What the evidence says of the way of a request for an object from the subnet that it declares. */
export function deriveNetwork(snapshot: Snapshot, network: FromSubnet, objectArn: string): DerivedNetwork {
  const reader = new Reader(snapshot);
  const evidence = (): string[] => [...reader.evidence].sort().slice(0, MAX_OBSERVATIONS);
  try {
    const derived = derive(reader, network, objectArn);
    if (reader.evidence.size > MAX_OBSERVATIONS) open(`the way rests on more than ${String(MAX_OBSERVATIONS)} observations, which a claim cannot list`);
    return { ...derived, evidence: evidence() };
  } catch (e) {
    if (e instanceof Open) return { state: 'unknown', contradicted: e.contradicted, reason: e.message, evidence: evidence() };
    throw e;
  }
}
