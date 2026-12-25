// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The verifier's own reading of policy conditions (M4c; MC4).
 *
 * Reads the `Condition` element of every statement and gives one entry for
 * each operator and key: a test the verifier can decide, or a construct it
 * cannot read. Written apart from the engine and importing none of it: an
 * operator name is read as a grammar (set operator, test, relation,
 * `IfExists`), dates are computed from the civil calendar, numbers and
 * addresses are read into exact integers. The readings themselves are those
 * the semantic profile declares; that they are what AWS does is trusted, not
 * verified. Pure.
 */

/** A value of an ordered test: a number, an instant or an address, exact. */
export interface Point {
  /** The line the point is on: numbers, milliseconds, IPv4 or IPv6 addresses, booleans. */
  readonly line: 'number' | 'instant' | 'v4' | 'v6' | 'truth';
  readonly at: bigint;
}
/** A condition value of an ordered test: from the first point to the last one. */
export interface Span {
  readonly line: Point['line'];
  readonly from: bigint;
  readonly to: bigint;
}
export type Relation = 'eq' | 'lt' | 'le' | 'gt' | 'ge';
export type TestType = 'text' | 'number' | 'instant' | 'address' | 'truth' | 'presence';

/**
 * One unit of a text pattern: a character, one character, or any run of characters.
 * No unit says that the wildcards of an ARN stop at a colon: a pattern of six
 * components is compared with values of six components only, so its own five
 * colons take every colon of the value and leave none to a wildcard.
 */
export type PatternUnit = { readonly unit: 'char'; readonly char: string } | { readonly unit: 'one' | 'run' };

export interface ConditionTest {
  readonly policy: number;
  readonly statement: number;
  readonly pointer: string;
  readonly key: string;
  readonly quantifier: 'any' | 'all' | null;
  readonly type: TestType;
  readonly relation: Relation;
  readonly negated: boolean;
  readonly ifExists: boolean;
  /** Text tests: the patterns, one of which has to match. */
  readonly patterns: readonly (readonly PatternUnit[])[];
  /** Whether a pattern of an ARN operator holds a wildcard: decided only for texts of six components. */
  readonly sixComponents: boolean;
  /** Whether an ARN operator holds exact values only: decided only for texts that are ARNs. */
  readonly anArn: boolean;
  /** Ordered tests: the values, one of which has to be related. */
  readonly spans: readonly Span[];
  /** Presence test: true when the key has to be absent. */
  readonly wantsAbsent: boolean;
}

export interface UnreadCondition {
  readonly policy: number;
  readonly statement: number | null;
  readonly pointer: string;
  /** The key, when the construct names one. */
  readonly key: string | null;
  readonly why: string;
}

export interface ConditionReading {
  readonly tests: readonly ConditionTest[];
  readonly unread: readonly UnreadCondition[];
}

type Rec = Record<string, unknown>;
const isRecord = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v);
const segment = (s: string): string => s.split('~').join('~0').split('/').join('~1');

/**
 * Keys whose value is a list in the AWS documentation, by the place that says
 * so. Written here and not taken from the engine: reading one of them as a
 * single value was once a mistake both made.
 */
const LISTS: Readonly<Record<string, readonly string[]>> = {
  aws: ['TagKeys', 'CalledVia', 'PrincipalOrgPaths', 'PrincipalServiceNamesList', 'ResourceOrgPaths', 'SourceOrgPaths', 'VpceOrgPaths'],
  sts: ['TransitiveTagKeys', 'RequestContextProviders', 'IdentityTokenAudience', 'IdentityTokenScope'],
  kms: ['EncryptionContextKeys', 'GrantOperations', 'ResourceAliases'],
  iam: ['AccountPropertyNamespaces', 'RequestIdentityProviderIssuers', 'ResourceIdentityProviderIssuers'],
  ec2: ['FisTargetArns', 'IKEVersions', 'ImageWatermarkKeys', ...['1', '2'].flatMap((n) => ['DHGroup', 'EncryptionAlgorithms', 'IntegrityAlgorithms'].map((x) => `Phase${n}${x}`)), 'VpcePrivateDnsSpecifiedDomains'],
  s3: ['InventoryAccessibleOptionalFields', 'RequestObjectTagKeys'],
  saml: [
    'cn',
    ...['homepageuri', 'identityauthnpolicyuri', 'legalname', 'superioruri', 'whitepagesuri'].map((x) => `eduorg${x}`),
    ...['affiliation', 'assurance', 'entitlement', 'nickname', 'orgunitdn', 'scopedaffiliation', 'targetedid'].map((x) => `eduperson${x}`),
  ],
};
/** Whether a key holds a list of values: such a key is tested with a set operator or not at all. */
export function holdsList(key: string): boolean {
  const colon = key.indexOf(':');
  const service = foldKey(key.slice(0, Math.max(colon, 0)));
  return Object.hasOwn(LISTS, service) && (LISTS[service] ?? []).some((name) => foldKey(name) === foldKey(key.slice(colon + 1)));
}
/** Why a test of a list without a set operator is not read. The meaning is missing in every state of the key. */
export const NO_SET_OPERATOR = 'a key with a list of values and no set operator';

/** The type of value AWS documents for a key; written here and not taken from the engine, like the lists. */
const DOCUMENTED: Readonly<Record<string, Exclude<TestType, 'text' | 'presence'>>> = {
  'aws:SourceIp': 'address',
  'aws:VpcSourceIp': 'address',
  'aws:Ec2InstanceSourcePrivateIPv4': 'address',
  'aws:CurrentTime': 'instant',
  'aws:TokenIssueTime': 'instant',
  'aws:OriginIdentity/InitialAWSSessionIssueTime': 'instant',
  'aws:EpochTime': 'instant',
  'aws:MultiFactorAuthAge': 'number',
  'aws:OriginIdentity/InitialAWSSessionAge': 'number',
  'sts:DurationSeconds': 'number',
  'ec2:RoleDelivery': 'number',
  'ec2:VolumeSize': 'number',
  'ec2:VolumeIops': 'number',
  'ec2:VolumeThroughput': 'number',
  'ec2:MetadataHttpPutResponseHopLimit': 'number',
  'aws:MultiFactorAuthPresent': 'truth',
  'aws:SecureTransport': 'truth',
  'aws:ViaAWSService': 'truth',
  'aws:PrincipalIsAWSService': 'truth',
  'aws:AssumedRoot': 'truth',
  'sts:RoleAuthorizedByIdp': 'truth',
  'ec2:EbsOptimized': 'truth',
  'ec2:Encrypted': 'truth',
  'ec2:IsLaunchTemplateResource': 'truth',
  'ec2:Public': 'truth',
  'ec2:AssociatePublicIpAddress': 'truth',
};

/** A pattern as the text it is, when it matches that text only. */
const literal = (p: readonly PatternUnit[]): string | null => (p.some((u) => u.unit !== 'char') ? null : p.map((u) => (u.unit === 'char' ? u.char : '')).join(''));

/**
 * Whether a test of these compares a key with values it never has, by their
 * type. The time in seconds can be read as a number too. The two values of a
 * boolean are also texts: a single one of them still parts what can occur.
 */
export function comparesOtherwise(key: string, tests: readonly ConditionTest[]): boolean {
  const type = Object.entries(DOCUMENTED).find(([name]) => foldKey(name) === key)?.[1];
  const strange = tests.filter((t) => t.key === key && t.type !== 'presence' && t.type !== type && !(t.type === 'number' && key === 'aws:epochtime'));
  if (type === undefined || strange.length === 0) return false;
  const texts = new Set(strange.flatMap((t) => t.patterns.map(literal)));
  return type !== 'truth' || texts.size > 1 || !(texts.has('true') || texts.has('false'));
}

/** ASCII letters without case, by code: no Unicode mapping can join two keys. */
export function foldKey(key: string): string {
  let out = '';
  for (let i = 0; i < key.length; i++) {
    const c = key.charCodeAt(i);
    out += c >= 65 && c <= 90 ? String.fromCharCode(c + 32) : key.charAt(i);
  }
  return out;
}

function printable(key: string): boolean {
  for (let i = 0; i < key.length; i++) if (key.charCodeAt(i) < 32 || key.charCodeAt(i) > 126) return false;
  return true;
}

// Values --------------------------------------------------------------------------

const TEN30 = 10n ** 30n;
const digits = (s: string): boolean => /^[0-9]+$/u.test(s);

/** A decimal of at most 31 integer and 30 fractional digits, in units of 10^-30. */
export function readNumber(text: string): bigint | null {
  const negative = text.startsWith('-');
  const [whole = '', fraction, ...more] = (negative ? text.slice(1) : text).split('.');
  if (more.length > 0 || !digits(whole) || whole.length > 31) return null;
  if (fraction !== undefined && (!digits(fraction) || fraction.length > 30)) return null;
  let value = BigInt(whole) * TEN30;
  if (fraction !== undefined) value += BigInt(fraction) * 10n ** BigInt(30 - fraction.length);
  return negative ? -value : value;
}

/** Days from 1970-01-01 to a day of the proleptic Gregorian calendar. */
function civilDays(year: number, month: number, day: number): number {
  // Years begin in March here, so that a leap day is the last day of a year.
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yearOfEra = y - era * 400;
  const dayOfYear = Math.floor((153 * (month + (month > 2 ? -3 : 9)) + 2) / 5) + day - 1;
  return era * 146_097 + yearOfEra * 365 + Math.floor(yearOfEra / 4) - Math.floor(yearOfEra / 100) + dayOfYear - 719_468;
}

function monthLength(year: number, month: number): number {
  if (month === 2) return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0) ? 29 : 28;
  return month === 4 || month === 6 || month === 9 || month === 11 ? 30 : 31;
}

const DATE_FORM = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(?:Z|([+-])(\d{2}):(\d{2})))?$/u;

/** The instant of an ISO 8601 date in milliseconds; null when it names no day or time, or is finer than a millisecond. */
export function readInstant(text: string): bigint | null {
  const m = DATE_FORM.exec(text);
  if (m === null) return null;
  const n = (i: number): number => Number(m[i] ?? '0');
  const [year, month, day, hour, minute, second, zoneHour, zoneMinute] = [n(1), n(2), n(3), n(4), n(5), n(6), n(9), n(10)];
  if (month < 1 || month > 12 || day < 1 || day > monthLength(year, month)) return null;
  if (hour > 23 || minute > 59 || second > 59 || zoneHour > 23 || zoneMinute > 59) return null;
  const fraction = (m[7] ?? '').padEnd(9, '0');
  if (Number(fraction.slice(3)) !== 0) return null;
  const zone = (zoneHour * 60 + zoneMinute) * (m[8] === '-' ? -1 : 1);
  const minutes = (civilDays(year, month, day) * 24 + hour) * 60 + minute - zone;
  return BigInt(minutes) * 60_000n + BigInt(second * 1000 + Number(fraction.slice(0, 3)));
}

/** An address as its version, its bits and its value. */
function readAddress(text: string): { readonly line: 'v4' | 'v6'; readonly width: number; readonly value: bigint } | null {
  if (!text.includes(':')) {
    const bytes = text.split('.');
    if (bytes.length !== 4 || !bytes.every((b) => digits(b) && b.length <= 3 && Number(b) <= 255)) return null;
    return { line: 'v4', width: 32, value: bytes.reduce((acc, b) => acc * 256n + BigInt(b), 0n) };
  }
  const groupsOf = (s: string): string[] => (s === '' ? [] : s.split(':'));
  const at = text.indexOf('::');
  const head = groupsOf(at < 0 ? text : text.slice(0, at));
  const tail = at < 0 ? [] : groupsOf(text.slice(at + 2));
  const given = head.length + tail.length;
  if (at < 0 ? given !== 8 : given > 7) return null;
  const groups = [...head, ...new Array<string>(8 - given).fill('0'), ...tail];
  let value = 0n;
  for (const g of groups) {
    if (!/^[0-9A-Fa-f]{1,4}$/u.test(g)) return null;
    value = value * 65_536n + BigInt(parseInt(g, 16));
  }
  return { line: 'v6', width: 128, value };
}

/** The addresses of a block; an address alone is a block of one. */
export function readBlock(text: string): Span | null {
  const slash = text.indexOf('/');
  const a = readAddress(slash < 0 ? text : text.slice(0, slash));
  if (a === null) return null;
  const suffix = slash < 0 ? String(a.width) : text.slice(slash + 1);
  if (!digits(suffix) || suffix.length > 3 || Number(suffix) > a.width) return null;
  const free = BigInt(a.width - Number(suffix));
  const from = (a.value >> free) << free;
  return { line: a.line, from, to: from + (1n << free) - 1n };
}

/** The point a request value is for a type of test, or null when it is not of that type. */
export function readPoint(type: TestType, text: string): Point | null {
  if (type === 'number') {
    const at = readNumber(text);
    return at === null ? null : { line: 'number', at };
  }
  if (type === 'instant') {
    const at = readInstant(text);
    return at === null ? null : { line: 'instant', at };
  }
  if (type === 'truth') return text === 'true' ? { line: 'truth', at: 1n } : text === 'false' ? { line: 'truth', at: 0n } : null;
  if (type !== 'address' || text.includes('/')) return null;
  const block = readBlock(text);
  return block === null ? null : { line: block.line, at: block.from };
}

// Operators -------------------------------------------------------------------------

interface Operator {
  readonly quantifier: ConditionTest['quantifier'];
  readonly type: TestType;
  readonly relation: Relation;
  readonly negated: boolean;
  readonly ifExists: boolean;
  /** How a text value is read: as it is, as a pattern, or as an ARN pattern. */
  readonly text: 'exact' | 'pattern' | 'arn';
}

const TYPES: readonly (readonly [string, TestType])[] = [
  ['Numeric', 'number'],
  ['Date', 'instant'],
  ['String', 'text'],
  ['Arn', 'text'],
];
const RELATIONS: ReadonlyMap<string, readonly [Relation, boolean]> = new Map([
  ['Equals', ['eq', false]],
  ['NotEquals', ['eq', true]],
  ['LessThan', ['lt', false]],
  ['LessThanEquals', ['le', false]],
  ['GreaterThan', ['gt', false]],
  ['GreaterThanEquals', ['ge', false]],
]);

/** Reads an operator name; a string says why it cannot be read. */
function readOperator(name: string): Operator | string {
  let rest = name;
  let quantifier: Operator['quantifier'] = null;
  for (const [prefix, q] of [['ForAnyValue:', 'any'], ['ForAllValues:', 'all']] as const) {
    if (!rest.startsWith(prefix)) continue;
    quantifier = q;
    rest = rest.slice(prefix.length);
    break;
  }
  const ifExists = rest.endsWith('IfExists');
  if (ifExists) rest = rest.slice(0, rest.length - 'IfExists'.length);
  if (quantifier !== null && ifExists) return 'a set operator with IfExists';
  const plain = { quantifier, ifExists, relation: 'eq', negated: false, text: 'exact' } as const;
  if (rest === 'Null') return quantifier !== null || ifExists ? 'Null takes neither a set operator nor IfExists' : { ...plain, type: 'presence' };
  if (rest === 'Bool') return { ...plain, type: 'truth' };
  if (rest === 'IpAddress') return { ...plain, type: 'address' };
  if (rest === 'NotIpAddress') return { ...plain, type: 'address', negated: true };
  for (const [prefix, type] of TYPES) {
    if (!rest.startsWith(prefix)) continue;
    const relation = rest.slice(prefix.length);
    if (type === 'text') {
      const like = relation === 'Like' || relation === 'NotLike';
      const equal = relation === 'Equals' || relation === 'NotEquals';
      if (!like && !equal) break;
      return { ...plain, type, negated: relation.startsWith('Not'), text: prefix === 'Arn' ? 'arn' : like ? 'pattern' : 'exact' };
    }
    const known = RELATIONS.get(relation);
    if (known === undefined) break;
    return { ...plain, type, relation: known[0], negated: known[1] };
  }
  return `the operator ${name.slice(0, 80)} is not read`;
}

const wild = (text: string): boolean => text.includes('*') || text.includes('?');

function patternOf(text: string, kind: Operator['text']): PatternUnit[] {
  return Array.from(text, (char): PatternUnit => (kind === 'exact' || (char !== '*' && char !== '?') ? { unit: 'char', char } : { unit: char === '*' ? 'run' : 'one' }));
}

/** One condition value as a span of an ordered type. */
function spanOf(type: TestType, text: string): Span | null {
  if (type === 'address') return readBlock(text);
  // A number written in a condition has no superfluous zeros in front.
  if (type === 'number' && /^-?0\d/u.test(text)) return null;
  const p = readPoint(type, text);
  return p === null ? null : { line: p.line, from: p.at, to: p.at };
}

type Values = Pick<ConditionTest, 'patterns' | 'sixComponents' | 'anArn' | 'spans' | 'wantsAbsent'>;

function readValues(op: Operator, raw: unknown): Values | string {
  const list: readonly unknown[] = Array.isArray(raw) ? raw : [raw];
  if (list.length === 0) return 'no value';
  const texts: string[] = [];
  for (const v of list) {
    if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') return 'a value is not a scalar';
    texts.push(String(v));
  }
  if (texts.some((t) => t.includes('${'))) return 'a policy variable';
  const none: Values = { patterns: [], sixComponents: false, anArn: false, spans: [], wantsAbsent: false };
  if (op.type === 'presence') return texts.length === 1 && (texts[0] === 'true' || texts[0] === 'false') ? { ...none, wantsAbsent: texts[0] === 'true' } : 'a presence test takes one true or false';
  if (op.type === 'text') {
    const sixComponents = op.text === 'arn' && texts.some(wild);
    const anArn = op.text === 'arn' && !sixComponents;
    if (op.text === 'arn' && texts.some((t) => (wild(t) ? componentsOf(t) !== 6 : !isArn(t)))) return 'an ARN pattern without six components, or a value that is no ARN';
    return { ...none, sixComponents, anArn, patterns: texts.map((t) => patternOf(t, op.text)) };
  }
  const spans: Span[] = [];
  for (const t of texts) {
    const s = spanOf(op.type, t);
    if (s === null) return 'a value is not of the type of the operator';
    spans.push(s);
  }
  return { ...none, spans };
}

/** The colon-delimited components of a text. */
export function componentsOf(text: string): number {
  let n = 1;
  for (const c of text) if (c === ':') n += 1;
  return n;
}

/** An ARN: its prefix, and five colons or more. */
export const isArn = (text: string): boolean => text.startsWith('arn:') && componentsOf(text) >= 6;

/** Reads every condition of a list of parsed policies, in document order. */
export function readConditions(policies: readonly unknown[]): ConditionReading {
  const tests: ConditionTest[] = [];
  const unread: UnreadCondition[] = [];
  policies.forEach((document, policy) => {
    const skip = (statement: number | null, pointer: string, why: string, key: string | null = null): void => {
      unread.push({ policy, statement, pointer, key, why });
    };
    if (!isRecord(document)) {
      skip(null, '', 'the policy is not an object');
      return;
    }
    const body = document['Statement'];
    if (body === undefined) return;
    const list: readonly unknown[] = Array.isArray(body) ? body : [body];
    list.forEach((s, statement) => {
      const at = Array.isArray(body) ? `/Statement/${String(statement)}` : '/Statement';
      if (!isRecord(s)) {
        skip(statement, at, 'the statement is not an object');
        return;
      }
      const condition = s['Condition'];
      if (condition === undefined) return;
      if (!isRecord(condition) || (s['Effect'] !== 'Allow' && s['Effect'] !== 'Deny')) {
        skip(statement, `${at}/Condition`, 'the condition or the effect is not of the grammar');
        return;
      }
      for (const name of Object.keys(condition)) {
        const here = `${at}/Condition/${segment(name)}`;
        const block = condition[name];
        if (!isRecord(block) || Object.keys(block).length === 0) {
          skip(statement, here, 'the block names no key');
          continue;
        }
        const op = readOperator(name);
        for (const key of Object.keys(block)) {
          const pointer = `${here}/${segment(key)}`;
          if (typeof op === 'string') {
            skip(statement, pointer, op, key);
            continue;
          }
          const values = readValues(op, block[key]);
          if (typeof values === 'string') skip(statement, pointer, values, key);
          else if (!printable(key)) skip(statement, pointer, 'the key has a character outside printable ASCII', key);
          else if (op.quantifier === null && op.type !== 'presence' && holdsList(key)) skip(statement, pointer, NO_SET_OPERATOR, key);
          else tests.push({ policy, statement, pointer, key: foldKey(key), quantifier: op.quantifier, type: op.type, relation: op.relation, negated: op.negated, ifExists: op.ifExists, ...values });
        }
      }
    });
  });
  return { tests, unread };
}
