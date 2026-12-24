// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The verifier's own reading of the way from a subnet to Amazon S3 (FR41).
 *
 * It starts from the snapshot and the subnet that the request declares, and
 * takes nothing from the engine: neither its result nor its code. The names
 * of the attributes are written here again. What is not established gives no
 * way, and the reason.
 */
import type { EvidenceView } from './evidence-view.js';

type Block = readonly [first: number, bits: number];
export type Way =
  | { readonly kind: 'endpoint'; readonly region: string; readonly id: string; readonly vpc: string; readonly identityId: string; readonly vpcArn: string; readonly account: string; /** The IPv4 blocks of its local routes, as first address and size. */ readonly local: readonly Block[] }
  | { readonly kind: 'internet'; readonly region: string }
  | { readonly kind: 'none'; readonly why: string };

/** Each resource with the attributes it may have, and the families of attributes that go on after a colon. */
export const ATTRIBUTES_READ: Readonly<Record<'subnet' | 'vpc' | 'route-table' | 'vpc-endpoint', RegExp>> = Object.freeze({
  subnet: /^(?:vpc|route-table|zone-type|outpost)$/u,
  vpc: /^(?:main-route-table|dns-support|dns-hostnames|amazon-dns|s3-prefix-list|dynamodb-prefix-list|s3-endpoints|dns-overrides|(?:s3-endpoint|dns-override):.+)$/u,
  'route-table': /^(?:vpc|routes|(?:route|route-state):.+)$/u,
  'vpc-endpoint': /^(?:vpc|service|type|state|private-dns|private-dns-inbound-only|dns-record-ip-type)$/u,
});
const MARK = 'resource.attr.network.';

interface Read {
  readonly identityId: string;
  /** By name; an attribute observed to be absent has the value null. */
  readonly at: ReadonlyMap<string, unknown>;
}

/** The attributes on which every fresh observation of a current resource agrees, whole; null when they do not or one is not read. */
function attributesOf(ev: EvidenceView, kind: keyof typeof ATTRIBUTES_READ, arn: string): Read | null {
  const identity = ev.current('resource', arn);
  if (identity === null) return null;
  const mine = ev.snapshot.assertions.filter((a) => a.subject === identity.identityId && a.freshness === 'fresh');
  const accounts = new Set<string>();
  const at = new Map<string, unknown>();
  for (const observation of new Set(mine.flatMap((a) => a.evidence))) {
    const said = mine.filter((a) => a.evidence.includes(observation) && a.predicate.startsWith(MARK)).map((a) => [a.predicate.slice(MARK.length), a.value] as const);
    accounts.add(JSON.stringify(said.map(([name, v]) => [name, v.state, v.state === 'present' ? v.value : null]).sort((x, y) => (String(x[0]) < String(y[0]) ? -1 : 1))));
    for (const [name, v] of said) {
      if (!ATTRIBUTES_READ[kind].test(name)) return null;
      if (v.state === 'known-absent') at.set(name, null);
      else if (v.state === 'present' && (typeof v.value === 'string' || typeof v.value === 'boolean')) at.set(name, v.value);
      else return null;
    }
  }
  return accounts.size === 1 ? { identityId: identity.identityId, at } : null;
}

/** The members of a list that is said to be complete. */
const members = (r: Read, list: string, of: string): string[] | null => (r.at.get(list) === 'complete' ? [...r.at.keys()].flatMap((k) => (k.startsWith(`${of}:`) ? [k.slice(of.length + 1)] : [])) : null);

/** The same for a list of which each member is only said to be there. */
const named = (r: Read, list: string, of: string): string[] | null => {
  const names = members(r, list, of);
  return names?.every((n) => r.at.get(`${of}:${n}`) === true) === true ? names : null;
};

const quad = (text: string): number | null => {
  const parts = text.split('.');
  return parts.length === 4 && parts.every((p) => /^(?:0|[1-9]\d{0,2})$/u.test(p) && Number(p) < 256) ? parts.reduce((n, p) => n * 256 + Number(p), 0) : null;
};
/** The blocks of RFC 1918: first address, and size. */
const PRIVATE_BLOCKS = [[0x0a000000, 8], [0xac100000, 12], [0xc0a80000, 16]] as const;
const within = (address: number, [first, size]: Block): boolean => address >= first && address < first + 2 ** (32 - size);
const inPrivate = (address: number, bits: number): boolean => PRIVATE_BLOCKS.some((b) => bits >= b[1] && within(address, b));

/** What no host of the internet has as its address, as ranges of the first two numbers. The ranges for documentation are left in: examples have them. */
const NEVER_PUBLIC: readonly (readonly [from: number, to: number])[] = [[0x0000, 0x00ff], [0x0a00, 0x0aff], [0x6440, 0x647f], [0x7f00, 0x7fff], [0xa9fe, 0xa9fe], [0xac10, 0xac1f], [0xc0a8, 0xc0a8], [0xc612, 0xc613], [0xe000, 0xffff]];

/** Whether a text is an IPv4 address that a host of the internet can have. */
export function publicAddress(text: string): boolean {
  const n = quad(text);
  if (n === null) return false;
  const head = Math.floor(n / 0x10000);
  // 192.0.0.0/24 is kept for protocols.
  return !NEVER_PUBLIC.some(([from, to]) => head >= from && head <= to) && Math.floor(n / 0x100) !== 0xc00000;
}

/** Whether a text is an IPv4 address of the VPC of an endpoint. */
export function localAddress(text: string, way: Extract<Way, { kind: 'endpoint' }>): boolean {
  const n = quad(text);
  return n !== null && way.local.some((b) => within(n, b));
}

/** Whether a destination is one of those that cannot be more specific for Amazon S3 than its prefix list: everything, IPv6 or private. */
function besides(destination: string): boolean {
  const m = /^([^/]+)\/(\d{1,3})$/u.exec(destination);
  if (m === null) return false;
  const [address = '', bits] = [m[1], Number(m[2])];
  if (address.includes(':')) return /^[\da-f:]+$/iu.test(address);
  const n = quad(address);
  return n !== null && bits <= 32 && ((n === 0 && bits === 0) || inPrivate(n, bits));
}

/** Whether the DNS name of an override can change what a host resolves to; true as well when the name cannot be read. */
function mayAnswer(name: string, host: string): boolean {
  const labels = name.toLowerCase().replace(/\.+$/u, '').split('.').filter((l, i) => i > 0 || (l !== '*' && l !== ''));
  if (labels.some((l) => l.includes('*'))) return true;
  return labels.length === 0 || host.split('.').slice(-labels.length).join('.') === labels.join('.');
}

/** The way of a request for an object that the caller sends from the subnet. */
export function wayFrom(ev: EvidenceView, subnetArn: string, objectArn: string): Way {
  const none = (why: string): Way => ({ kind: 'none', why });
  const at = /^(arn:aws:ec2:([a-z0-9-]+):\d{12}:)subnet\/.+$/u.exec(subnetArn);
  const bucket = /^arn:aws:s3:::([^/]+)\//u.exec(objectArn)?.[1];
  if (at === null || bucket === undefined) return none('the subnet or the object is not in the fragment');
  const [, home = '', region = ''] = at;
  if (ev.current('resource', `arn:aws:s3:::${bucket}`)?.region !== region) return none('the region of the bucket is not that of the subnet');

  const subnet = attributesOf(ev, 'subnet', subnetArn);
  if (subnet?.at.get('zone-type') !== 'availability-zone' || subnet.at.get('outpost') !== null) return none('the subnet is not established in an Availability Zone');
  const vpcId = subnet.at.get('vpc');
  const vpc = typeof vpcId === 'string' ? attributesOf(ev, 'vpc', `${home}vpc/${vpcId}`) : null;
  if (vpc === null || typeof vpcId !== 'string') return none('the VPC of the subnet is not established');

  const names = named(vpc, 'dns-overrides', 'dns-override');
  if (['dns-support', 'dns-hostnames', 'amazon-dns'].some((k) => vpc.at.get(k) !== true)) return none('the VPC is not established to use the Amazon DNS server');
  if (names === null || names.some((n) => mayAnswer(n, `${bucket}.s3.${region}.amazonaws.com`))) return none('what the name of Amazon S3 resolves to is not established');

  const ids = named(vpc, 's3-endpoints', 's3-endpoint');
  if (ids === null) return none('the endpoints for Amazon S3 are not completely known');
  const s3 = `com.amazonaws.${region}.s3`;
  const gateways = new Map<string, Read>();
  let byResolver = false;
  for (const id of ids) {
    const e = attributesOf(ev, 'vpc-endpoint', `${home}vpc-endpoint/${id}`);
    if (e === null || e.at.get('vpc') !== vpcId || e.at.get('service') !== s3) return none(`the endpoint ${id} is not established`);
    if (e.at.get('type') === 'Gateway') gateways.set(id, e);
    else if (e.at.get('type') !== 'Interface') return none(`the endpoint ${id} is of another type`);
    else if (e.at.get('private-dns') !== false) {
      if (e.at.get('private-dns') !== true || e.at.get('private-dns-inbound-only') !== true) return none(`the interface endpoint ${id} may take the name of Amazon S3`);
      byResolver = true;
    }
  }
  const known = new Set(ids.map((id) => `${home}vpc-endpoint/${id}`));
  const left = ev.snapshot.identities.some((i) => {
    if (i.existence !== 'current' || i.arn?.startsWith(`${home}vpc-endpoint/`) !== true || known.has(i.arn)) return false;
    const said = ev.snapshot.assertions.filter((a) => a.subject === i.identityId && a.freshness === 'fresh' && a.value.state === 'present').map((a) => `${a.predicate}=${a.value.state === 'present' ? String(a.value.value) : ''}`);
    return said.includes(`${MARK}vpc=${vpcId}`) && said.includes(`${MARK}service=${s3}`);
  });
  if (left) return none('the VPC has an endpoint for Amazon S3 that its list does not have');

  const tableId = subnet.at.get('route-table') === null ? vpc.at.get('main-route-table') : subnet.at.get('route-table');
  const table = typeof tableId === 'string' ? attributesOf(ev, 'route-table', `${home}route-table/${tableId}`) : null;
  const to = table === null || table.at.get('vpc') !== vpcId ? null : members(table, 'routes', 'route');
  const [list, other] = [vpc.at.get('s3-prefix-list'), vpc.at.get('dynamodb-prefix-list')];
  if (table === null || to === null || typeof list !== 'string' || !/^pl-/u.test(list)) return none('the routes of the subnet are not established');
  if (to.some((d) => d !== list && !besides(d) && !(d === other && d.startsWith('pl-')))) return none('another route may be the more specific one');
  const leads = (d: string): unknown => (to.includes(d) && table.at.get(`route-state:${d}`) === 'active' ? table.at.get(`route:${d}`) : null);

  if (to.includes(list)) {
    const id = leads(list);
    const gateway = typeof id === 'string' ? gateways.get(id) : undefined;
    const records = gateway?.at.get('dns-record-ip-type');
    if (typeof id !== 'string' || gateway?.at.get('state') !== 'available' || (records !== 'ipv4' && records !== 'service-defined')) return none('the route to Amazon S3 leads to no gateway endpoint that is established');
    const local = to.flatMap((d): Block[] => {
      const [first, bits] = d.split('/');
      const n = quad(first ?? '');
      return n !== null && table.at.get(`route:${d}`) === 'local' ? [[n, Number(bits)]] : [];
    });
    return { kind: 'endpoint', region, id, vpc: vpcId, identityId: gateway.identityId, vpcArn: `${home}vpc/${vpcId}`, account: home.split(':')[4] ?? '', local };
  }
  const out = leads('0.0.0.0/0');
  if (byResolver || typeof out !== 'string' || !out.startsWith('igw-')) return none('it is not established that the request leaves by an internet gateway');
  return { kind: 'internet', region };
}
