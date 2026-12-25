// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a context key can hold in the request of this caller for this action:
 * whether it can be missing, and which values it can have. Everything that a
 * request says of a key goes through here: a declared value, each value of a
 * domain, and a key that is said to vary. What cannot be true leaves the
 * request unknown. Sources: IAM-KEYS (availability and values of the global
 * keys), the STS API reference (`AssumeRole`, `GetSessionToken`), the
 * endpoints of AWS STS, IAM and AWS KMS, and the service references for the
 * types of the keys. The verifier has its own copy of these rules.
 */
import type { RequestSpec } from '../domain/index.js';
import { MULTIVALUED_KEYS, isCidr, parseIpv6, parseIsoDate } from './atoms.js';

export interface Bounds {
  /** Whether the key may be missing from the request, or hold no value. */
  readonly absent: boolean;
  readonly fits: (value: string) => boolean;
  /**
   * What the rule says of the values. `any`: nothing, only whether there is
   * one. `form`: how they are written, and all of that form can occur; with
   * `count` there are only so many. Without it the request rules some out.
   */
  readonly values?: 'any' | 'form';
  readonly count?: number;
  /** Whether a text that a policy compares the key with can be met, where that is not a value itself. */
  readonly met?: (text: string) => boolean;
  readonly rule: string;
}

/** What the request says for certain of these keys, without values when one is absent. */
export const certain = (spec: RequestSpec, keys: readonly string[]): ReadonlyMap<string, readonly string[]> =>
  new Map(spec.declaredContext.filter((d) => keys.includes(d.key.toLowerCase()) && d.justification.kind !== 'environment').map((d) => [d.key.toLowerCase(), d.value.state === 'present' ? [d.value.value].flat() : []]));

/** The second that a value of a key of the time names, or null. */
export function secondOf(value: string): number | null {
  if (/^[0-9]+$/u.test(value)) return Number(value);
  const at = parseIsoDate(value);
  return at === null ? null : Math.floor(at / 1000);
}

/**
 * The longest life of temporary credentials, in seconds: those of a role, those
 * of a role that a role session asked for, and those of a user. For a role
 * whose credentials a service gave AWS documents no such limit: that a request
 * alone is held to 12 hours too is a choice of the project.
 */
export const LIFE = Object.freeze({ role: 12 * 3600, chained: 3600, user: 36 * 3600 });

// Which credentials carry a key ---------------------------------------------------

/**
 * The keys of a role session, by what gave its credentials. AWS excludes in so
 * many words only an instance that is also a managed one; that the others do
 * not go together either is a reading of the project.
 */
const ORIGINS: Readonly<Record<string, readonly string[]>> = {
  'an EC2 instance': ['ec2:sourceinstancearn', 'ec2:roledelivery', 'aws:ec2instancesourcevpc', 'aws:ec2instancesourceprivateipv4'],
  'a Lambda function': ['lambda:sourcefunctionarn'],
  'a managed instance': ['ssm:sourceinstancearn'],
  'a build': ['codebuild:buildarn', 'codebuild:projectarn'],
  'AWS Glue': ['glue:roleassumedby', 'glue:credentialissuingservice'],
  'a chat application': ['aws:chatbotsourcearn'],
  'a web identity': ['aws:federatedprovider', 'aws:crosspartitionsourceregion'],
};
/** Keys of a role session too, that can be there beside those of an origin. */
const OF_A_SESSION: readonly string[] = ['aws:sourceidentity', 'identitystore:userid', 'identitystore:identitystorearn', 'aws:identitystorearn', 'aws:identitycenterinstancearn'];

/** What gave the credentials that carry the key; null when it does not say. The keys of a provider begin with its host. */
export const originOf = (key: string): string | null =>
  key.startsWith('saml:') ? 'SAML' : /^[^:/]*\./u.test(key) ? 'a web identity' : (Object.entries(ORIGINS).find(([, keys]) => keys.includes(key))?.[0] ?? null);
const onlyInASession = (key: string): boolean => originOf(key) !== null || OF_A_SESSION.includes(key) || key.startsWith('aws:originidentity/');

// How values are written ----------------------------------------------------------

const BOOLEANS: ReadonlySet<string> = new Set(['aws:securetransport', 'aws:viaawsservice', 'aws:multifactorauthpresent', 'aws:principalisawsservice', 'aws:assumedroot']);
/** Keys that every request has. */
const ALWAYS: ReadonlySet<string> = new Set(['aws:currenttime', 'aws:epochtime', 'aws:requestedregion', 'aws:securetransport', 'aws:viaawsservice', 'aws:useragent']);

/** Blocks of IPv4 that no public address is in: this network, private, shared, loopback, link-local, multicast and reserved. */
const NOT_PUBLIC: readonly (readonly [number, number])[] = [[0x00000000, 8], [0x0a000000, 8], [0x64400000, 10], [0x7f000000, 8], [0xa9fe0000, 16], [0xac100000, 12], [0xc0a80000, 16], [0xe0000000, 3]];

/** Whether a text is a public address, or a block that holds one. */
function isPublic(text: string): boolean {
  if (!isCidr(text)) return false;
  const [address = '', length] = text.split('/');
  if (address.includes(':')) {
    // Global unicast is 2000::/3; a shorter block holds it only when its own bits do not leave it.
    const bits = Math.min(3, length === undefined ? 128 : Number(length));
    return (parseIpv6(address) ?? 0n) >> BigInt(128 - bits) === 1n >> BigInt(3 - bits);
  }
  const n = address.split('.').reduce((sum, x) => sum * 256 + Number(x), 0);
  const own = length === undefined ? 32 : Number(length);
  return !NOT_PUBLIC.some(([block, size]) => own >= size && Math.floor(n / 2 ** (32 - size)) === Math.floor(block / 2 ** (32 - size)));
}

const written = (fits: (value: string) => boolean, rule: string, count?: number): Bounds => ({ absent: true, fits, values: 'form', ...(count === undefined ? {} : { count }), rule });
/** Services whose keys hold one value unless they are listed as holding several. The keys of a web identity, some of which hold several, are not judged. */
const SERVICES: ReadonlySet<string> = new Set(['aws', 'sts', 'iam', 'ec2', 'lambda', 'ssm', 'codebuild', 'glue', 'identitystore', 'saml', 'kms', 's3']);
/** Whether AWS documents the key with one value: a list of values, also of one, is then in no request. */
export const holdsOne = (key: string): boolean => SERVICES.has(key.split(':')[0] ?? '') && !MULTIVALUED_KEYS.has(key);

const matching = (form: RegExp) => (value: string): boolean => form.test(value);
const TAG = /^(?:aws:(?:principal|resource|request)|iam:resource)tag\/(.*)$/su;

/** How AWS writes the values of the key, or null when no rule says. */
function formOf(key: string): Bounds | null {
  if (BOOLEANS.has(key)) return written(matching(/^(?:true|false)$/u), `${key} is true or false`);
  const tag = TAG.exec(key)?.[1];
  if (tag !== undefined) return written((v) => tag !== '' && Array.from(tag).length <= 128 && Array.from(v).length <= 256, 'a tag has a key of 1 to 128 characters and a value of at most 256');
  switch (key) {
    case 'aws:requestedregion':
      return written(matching(/^[a-z]{2,4}(?:-[a-z]+)+-[0-9]{1,2}$/u), 'the value is not the code of a Region');
    case 'sts:rolesessionname':
      return written(matching(/^[\w+=,.@-]{2,64}$/u), 'a session name has 2 to 64 characters among those that AWS STS takes');
    case 'sts:externalid':
      return written(matching(/^[\w+=,.@:/-]{2,1224}$/u), 'an external id has 2 to 1224 characters among those that AWS STS takes');
    case 'aws:multifactorauthage':
      return written((v) => /^[0-9]+(?:\.0+)?$/u.test(v) && Number(v) <= LIFE.user, 'the age of a second factor is a whole number of seconds, and not more than the credentials last');
    case 'ec2:roledelivery':
      return written(matching(/^[12](?:\.0+)?$/u), 'the version of the metadata service is 1.0 or 2.0', 2);
    case 'aws:sourceip':
      return { ...written((v) => !v.includes('/') && isPublic(v), 'the source address of a request that uses no VPC endpoint is one public address'), met: isPublic };
    case 'aws:currenttime':
    case 'aws:epochtime':
    case 'aws:tokenissuetime':
      return { absent: true, fits: (v) => secondOf(v) !== null, values: 'any', rule: `the value of ${key} is not read as a time` };
    default:
      return null;
  }
}

// What a request rules out --------------------------------------------------------

const NOT_THERE = { absent: true, fits: () => false } as const;

/** What the time of the request and that of the issue of its credentials leave to each other. */
function lifeOf(key: string, spec: RequestSpec, user: boolean): Bounds | null {
  const life = user ? LIFE.user : LIFE.role;
  const alive = (issued: string, now: string): boolean => {
    const [from, at] = [secondOf(issued), secondOf(now)];
    return from !== null && at !== null && from <= at && at - from <= life;
  };
  const rule = 'the credentials of a request are issued before it, and not longer ago than is accepted here';
  const about = (names: readonly string[]): readonly string[] => [...certain(spec, names).values()].flat();
  if (key === 'aws:tokenissuetime') {
    const now = about(['aws:currenttime', 'aws:epochtime']);
    return now.length === 0 ? null : { absent: user, fits: (v) => now.every((at) => alive(v, at)), rule };
  }
  if (key !== 'aws:currenttime' && key !== 'aws:epochtime') return null;
  const issued = about(['aws:tokenissuetime']);
  return issued.length === 0 ? null : { absent: false, fits: (v) => issued.every((from) => alive(from, v)), rule };
}

/** Long-term credentials have no issue time, and say nothing of a second factor that was not used. */
function longTerm(key: string, spec: RequestSpec): Bounds | null {
  const rule = 'the request of a user without temporary credentials does not say that no second factor was used';
  if (key === 'aws:multifactorauthpresent' && certain(spec, ['aws:tokenissuetime']).get('aws:tokenissuetime')?.length === 0) return { absent: true, fits: (v) => v !== 'false', rule };
  if (key === 'aws:tokenissuetime' && certain(spec, ['aws:multifactorauthpresent']).get('aws:multifactorauthpresent')?.includes('false') === true) return { absent: false, fits: () => true, values: 'any', rule };
  return null;
}

const DELIVERED: readonly string[] = ['ec2:sourceinstancearn', 'ec2:roledelivery'];

/** What the other keys about the origin of the credentials leave to this one. */
function besideOrigins(key: string, spec: RequestSpec): Bounds | null {
  const own = originOf(key);
  if (own === null) return null;
  const others = certain(spec, spec.declaredContext.map((d) => d.key.toLowerCase()).filter((k) => k !== key));
  const other = [...others].find(([k, values]) => values.length > 0 && ![null, own].includes(originOf(k)));
  if (other !== undefined) return { ...NOT_THERE, rule: `${other[0]} says that the credentials have another origin` };
  const pair = DELIVERED.includes(key) ? others.get(DELIVERED.find((k) => k !== key) ?? '') : undefined;
  if (pair === undefined) return null;
  const rule = `${DELIVERED.join(' and ')} are there together or not at all`;
  return pair.length === 0 ? { ...NOT_THERE, rule } : { absent: false, fits: () => true, values: 'any', rule };
}

/**
 * Whether the service that is asked has no endpoint without TLS: AWS STS, IAM
 * and AWS KMS. Amazon S3 and Amazon EC2 have one. A service checks
 * `iam:PassRole` for a request that is made to it, and not to IAM.
 */
const onlyOverTls = (action: string): boolean => /^(?:sts|iam|kms):/u.test(action) && action !== 'iam:passrole';

/** Every documented rule about the key in this request. A value has to agree with all of them. */
export function documentedBounds(key: string, spec: RequestSpec, user: boolean): readonly Bounds[] {
  const action = spec.action.toLowerCase();
  const always = ALWAYS.has(key) || (key === 'sts:rolesessionname' && action === 'sts:assumerole');
  return [
    user && onlyInASession(key) ? { ...NOT_THERE, rule: `${key} is only in a request with the credentials of a role` } : null,
    always ? ({ absent: false, fits: () => true, values: 'any', rule: `${key} is in every request` } as const) : null,
    key === 'aws:securetransport' && onlyOverTls(action) ? { absent: false, fits: (v: string) => v === 'true', rule: `${action} is asked only over TLS` } : null,
    formOf(key),
    lifeOf(key, spec, user),
    user ? longTerm(key, spec) : null,
    besideOrigins(key, spec),
  ].filter((b) => b !== null);
}

/** Whether two keys leave each other only some values, so that they cannot vary each on its own. */
export function limitEachOther(a: string, b: string, user: boolean): boolean {
  const pair = (one: readonly string[], two: readonly string[]): boolean => (one.includes(a) && two.includes(b)) || (one.includes(b) && two.includes(a));
  if (pair(['aws:tokenissuetime'], ['aws:currenttime', 'aws:epochtime', ...(user ? ['aws:multifactorauthpresent'] : [])]) || pair(DELIVERED, DELIVERED)) return true;
  const [x, y] = [originOf(a), originOf(b)];
  return x !== null && y !== null && x !== y;
}
