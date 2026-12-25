// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Atoms of policy conditions (M4b).
 *
 * An atom is one condition operator applied to one context key with its list
 * of values, in one statement. Extraction is syntactic and deterministic: it
 * reads the `Condition` element of every statement of a policy document and
 * never evaluates anything. A construct outside the supported fragment is
 * listed as `unsupported` with its reason and pointer, never dropped and
 * never approximated:
 *
 * - a set operator with `IfExists`, which the pages do not describe
 *   (`ForAllValues:` and `ForAnyValue:` alone are atoms with a quantifier
 *   from version 0.3.0; before, every set operator was unsupported);
 * - `IgnoreCase` operators, `Binary*` and unknown operators;
 * - an ARN pattern (a value of an `Arn*` operator holding `*` or `?`) that
 *   does not have six colon-delimited components: the pages state matching
 *   per component of six and nothing about other ARNs. Wildcard patterns of
 *   `StringLike`, `StringNotLike` and the `Arn*` operators are atoms from
 *   version 0.2.0 (in 0.1.0 they were listed as `pattern`). An exact value
 *   that is no ARN is unsupported from version 0.7.0;
 * - policy variables (`${...}`) in a value, which depend on the request;
 * - an operator without a set operator on a key documented as multivalued
 *   (version 0.6.0): the pages require one and do not say what happens
 *   without it. Before, such a key was read as holding one value, and two
 *   values of one request could never satisfy two conditions together.
 *   `Null` asks only whether the key is there and stays an atom;
 * - a key with a character outside ASCII (version 0.4.0): keys are not case
 *   sensitive, and the pages do not say how other letters compare;
 * - dates in epoch form (the unit is not stated) and values not of the type
 *   of the operator, among them a date that names no day of the calendar or is
 *   finer than a millisecond (version 0.5.0).
 *
 * `NotIpAddress` is an atom from version 0.8.0: the pages say that a condition
 * that requires the key not to match is true when the key is not there, and
 * that this applies to every operator but `IfExists` and `Null`.
 *
 * Statement order, operator order and key order are kept as written. See
 * docs/phase-08/m4b/FRAGMENT_ALGEBRA_MODEL.md.
 */
import { ATOM_EXTRACTION_VERSION, DEFAULT_ATOM_LIMITS, type AtomLimits } from '../domain/index.js';

export { ATOM_EXTRACTION_VERSION, DEFAULT_ATOM_LIMITS, type AtomLimits };

export type AtomFamily = 'string' | 'numeric' | 'date' | 'bool' | 'ip' | 'null';

/**
 * Keys documented as multivalued: `Multivalued` on IAM-KEYS, a type
 * `ArrayOf...` in the Service Authorization Reference of STS, KMS, IAM, EC2
 * and S3. The list is not exhaustive: a multivalued key that is not here is
 * read by the operators the policy uses.
 */
export const MULTIVALUED_KEYS: ReadonlySet<string> = new Set([
  'aws:calledvia', 'aws:principalorgpaths', 'aws:principalservicenameslist', 'aws:resourceorgpaths', 'aws:sourceorgpaths', 'aws:tagkeys', 'aws:vpceorgpaths',
  'sts:identitytokenaudience', 'sts:identitytokenscope', 'sts:requestcontextproviders', 'sts:transitivetagkeys',
  'kms:encryptioncontextkeys', 'kms:grantoperations', 'kms:resourcealiases',
  'iam:accountpropertynamespaces', 'iam:requestidentityproviderissuers', 'iam:resourceidentityproviderissuers',
  'ec2:fistargetarns', 'ec2:ikeversions', 'ec2:imagewatermarkkeys', 'ec2:phase1dhgroup', 'ec2:phase1encryptionalgorithms', 'ec2:phase1integrityalgorithms',
  'ec2:phase2dhgroup', 'ec2:phase2encryptionalgorithms', 'ec2:phase2integrityalgorithms', 'ec2:vpceprivatednsspecifieddomains',
  's3:inventoryaccessibleoptionalfields', 's3:requestobjecttagkeys',
  'saml:cn', 'saml:eduorghomepageuri', 'saml:eduorgidentityauthnpolicyuri', 'saml:eduorglegalname', 'saml:eduorgsuperioruri', 'saml:eduorgwhitepagesuri', 'saml:edupersonaffiliation',
  'saml:edupersonassurance', 'saml:edupersonentitlement', 'saml:edupersonnickname', 'saml:edupersonorgunitdn', 'saml:edupersonscopedaffiliation', 'saml:edupersontargetedid',
]);

/** Whether an operator compares a multivalued key as if it held one value. */
export function lacksSetOperator(operator: string, key: string): boolean {
  return operator !== 'Null' && !operator.startsWith('ForAnyValue:') && !operator.startsWith('ForAllValues:') && MULTIVALUED_KEYS.has(normalizeKey(key));
}

/** One supported atom. Values are normalized to the family: strings, decimal strings, epoch milliseconds, `true`/`false`, CIDR blocks. */
export interface Atom {
  readonly pointer: string;
  readonly statement: number;
  readonly effect: 'Allow' | 'Deny';
  /** The operator as written, and its base without `IfExists`. */
  readonly operator: string;
  readonly base: string;
  readonly family: AtomFamily;
  /** True for operators that match what is not listed (`StringNotEquals`, `NotIpAddress`, ...). */
  readonly negated: boolean;
  readonly ifExists: boolean;
  /** The set operator: some value (`ForAnyValue`), every value (`ForAllValues`), or none. */
  readonly quantifier: 'any' | 'all' | null;
  /** The context key as written, and lowercased: condition keys are not case sensitive. */
  readonly key: string;
  readonly keyNormalized: string;
  readonly values: readonly string[];
}

export type UnsupportedReason =
  /** Before version 0.3.0 only: any set operator. */
  | 'set-operator'
  | 'set-operator-ifexists'
  /** A multivalued key without a set operator. */
  | 'set-operator-missing'
  | 'ignore-case'
  | 'binary'
  | 'unknown-operator'
  /** Version 0.1.0 only: a wildcard pattern. */
  | 'pattern'
  | 'arn-components'
  | 'policy-variable'
  | 'epoch-date'
  | 'value-type'
  /** A key with a character outside ASCII. */
  | 'key-form'
  | 'malformed';

export interface UnsupportedConstruct {
  readonly pointer: string;
  readonly statement: number | null;
  readonly operator: string | null;
  readonly key: string | null;
  readonly reason: UnsupportedReason;
}

export interface AtomExtraction {
  readonly version: typeof ATOM_EXTRACTION_VERSION;
  readonly atoms: readonly Atom[];
  readonly unsupported: readonly UnsupportedConstruct[];
  /** True when a bound stopped the extraction: the lists are then a prefix of the document's. */
  readonly truncated: boolean;
}

const FAMILY: Readonly<Record<string, { readonly family: AtomFamily; readonly negated: boolean; readonly pattern?: boolean }>> = Object.freeze({
  StringEquals: { family: 'string', negated: false },
  StringNotEquals: { family: 'string', negated: true },
  StringLike: { family: 'string', negated: false, pattern: true },
  StringNotLike: { family: 'string', negated: true, pattern: true },
  ArnEquals: { family: 'string', negated: false, pattern: true },
  ArnLike: { family: 'string', negated: false, pattern: true },
  ArnNotEquals: { family: 'string', negated: true, pattern: true },
  ArnNotLike: { family: 'string', negated: true, pattern: true },
  NumericEquals: { family: 'numeric', negated: false },
  NumericNotEquals: { family: 'numeric', negated: true },
  NumericLessThan: { family: 'numeric', negated: false },
  NumericLessThanEquals: { family: 'numeric', negated: false },
  NumericGreaterThan: { family: 'numeric', negated: false },
  NumericGreaterThanEquals: { family: 'numeric', negated: false },
  DateEquals: { family: 'date', negated: false },
  DateNotEquals: { family: 'date', negated: true },
  DateLessThan: { family: 'date', negated: false },
  DateLessThanEquals: { family: 'date', negated: false },
  DateGreaterThan: { family: 'date', negated: false },
  DateGreaterThanEquals: { family: 'date', negated: false },
  Bool: { family: 'bool', negated: false },
  IpAddress: { family: 'ip', negated: false },
  NotIpAddress: { family: 'ip', negated: true },
  Null: { family: 'null', negated: false },
});

const DECIMAL = /^-?(0|[1-9][0-9]{0,30})(\.[0-9]{1,30})?$/u;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:\d{2}))?$/u;
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/(\d{1,2}))?$/u;

/**
 * Keys whose values have a documented form, and the families of operators
 * that read it (IAM-KEYS, `Data type`; the types of the Service
 * Authorization Reference). Not exhaustive: a key that is not here can hold
 * whatever the operators of the policy compare it with.
 */
const FORMS: readonly (readonly [readonly AtomFamily[], readonly string[]])[] = [
  [['ip'], ['aws:sourceip', 'aws:vpcsourceip', 'aws:ec2instancesourceprivateipv4']],
  [['date'], ['aws:currenttime', 'aws:tokenissuetime', 'aws:originidentity/initialawssessionissuetime']],
  [['date', 'numeric'], ['aws:epochtime']],
  [['bool'], ['aws:multifactorauthpresent', 'aws:securetransport', 'aws:viaawsservice', 'aws:principalisawsservice', 'aws:assumedroot', 'sts:roleauthorizedbyidp', 'ec2:ebsoptimized', 'ec2:encrypted', 'ec2:islaunchtemplateresource', 'ec2:public', 'ec2:associatepublicipaddress']],
  [['numeric'], ['aws:multifactorauthage', 'aws:originidentity/initialawssessionage', 'sts:durationseconds', 'ec2:roledelivery', 'ec2:volumesize', 'ec2:volumeiops', 'ec2:volumethroughput', 'ec2:metadatahttpputresponsehoplimit']],
];
const FORM_OF: ReadonlyMap<string, readonly AtomFamily[]> = new Map(FORMS.flatMap(([families, keys]) => keys.map((k) => [k, families] as const)));

/**
 * Whether the operators on a key read its values otherwise than their form.
 * Its states are then split by values that no request may have: no address is
 * written `10.0.0.0/8`. The exception is a boolean compared as text with one
 * of its two values: the other one is what differs from it. (A key that is
 * read in two ways is never split.)
 */
export function readsAnotherForm(key: string, atoms: readonly Atom[]): boolean {
  const families = FORM_OF.get(key);
  const compared = atoms.filter((a) => a.keyNormalized === key && a.family !== 'null');
  if (families === undefined || compared.every((a) => families.includes(a.family))) return false;
  const values = new Set(compared.flatMap((a) => a.values));
  const oneBoolean = families.includes('bool') && values.size === 1 && (values.has('true') || values.has('false'));
  return !oneBoolean;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const esc = (s: string): string => s.replace(/~/g, '~0').replace(/\//g, '~1');

/**
 * The identity of a condition key: ASCII letters in lower case, everything
 * else as written. Unicode case mapping is not used: it maps other characters
 * to ASCII letters (the Kelvin sign to `k`) and would join two keys.
 */
export const normalizeKey = (key: string): string => key.replace(/[A-Z]/gu, (c) => c.toLowerCase());

/**
 * The epoch milliseconds of an ISO 8601 date value, or null. A date without a
 * time is midnight UTC. A day the month does not have, the hour 24 and a
 * value finer than a millisecond are not values (from version 0.5.0): the
 * platform would read another instant, and a comparison would move with it.
 */
export function parseIsoDate(v: string): number | null {
  if (!ISO_DATE.test(v)) return null;
  const [year, month, day] = [v.slice(0, 4), v.slice(5, 7), v.slice(8, 10)].map(Number) as [number, number, number];
  // Day 0 of the next month is the last day of this one; the leap years of a century repeat every 400 years.
  if (day > new Date(Date.UTC(2000 + (year % 400), month, 0)).getUTCDate() || v.slice(11, 13) === '24' || /\.\d{3}\d*[1-9]/u.test(v)) return null;
  const t = Date.parse(v.length === 10 ? `${v}T00:00:00Z` : v);
  return Number.isNaN(t) ? null : t;
}

/** Whether a value is a CIDR block (or an address, read as a single-address block) of IPv4 or IPv6. */
export function isCidr(v: string): boolean {
  const m = IPV4.exec(v);
  if (m !== null) return m.slice(1, 5).every((x) => Number(x) <= 255) && (m[6] === undefined || Number(m[6]) <= 32);
  const [addr = '', prefix, ...rest] = v.split('/');
  if (rest.length > 0 || (prefix !== undefined && !/^\d{1,3}$/u.test(prefix)) || (prefix !== undefined && Number(prefix) > 128)) return false;
  return parseIpv6(addr) !== null;
}

/** The 128-bit value of an IPv6 address in text form, or null (no embedded IPv4, no zone). */
export function parseIpv6(a: string): bigint | null {
  if (!/^[0-9A-Fa-f:]+$/u.test(a) || a.length > 39) return null;
  const halves = a.split('::');
  if (halves.length > 2) return null;
  const parse = (s: string): string[] | null => (s === '' ? [] : s.split(':').every((g) => /^[0-9A-Fa-f]{1,4}$/u.test(g)) ? s.split(':') : null);
  const head = parse(halves[0] ?? '');
  const tail = halves.length === 2 ? parse(halves[1] ?? '') : [];
  if (head === null || tail === null) return null;
  const missing = 8 - head.length - tail.length;
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) return null;
  const groups = [...head, ...Array.from({ length: halves.length === 2 ? missing : 0 }, () => '0'), ...tail];
  return groups.reduce((acc, g) => (acc << 16n) | BigInt(`0x${g}`), 0n);
}

/** The normalized value of `v` for `family`, or the reason it is not supported. */
function normalize(family: AtomFamily, v: string): { readonly value: string } | { readonly reason: UnsupportedReason } {
  if (v.includes('${')) return { reason: 'policy-variable' };
  switch (family) {
    case 'string':
      return { value: v };
    case 'numeric':
      return DECIMAL.test(v) ? { value: v } : { reason: 'value-type' };
    case 'date': {
      if (/^\d+$/u.test(v)) return { reason: 'epoch-date' };
      const t = parseIsoDate(v);
      return t === null ? { reason: 'value-type' } : { value: String(t) };
    }
    case 'bool':
    case 'null':
      return v === 'true' || v === 'false' ? { value: v } : { reason: 'value-type' };
    case 'ip':
      return isCidr(v) ? { value: v.toLowerCase() } : { reason: 'value-type' };
  }
}

/**
 * Extracts the atoms of a parsed policy document. Never throws on a value of
 * the wrong shape: it is listed as `malformed`.
 */
export function extractAtoms(policy: unknown, limits: AtomLimits = DEFAULT_ATOM_LIMITS): AtomExtraction {
  const atoms: Atom[] = [];
  const unsupported: UnsupportedConstruct[] = [];
  let truncated = false;
  const done = (): AtomExtraction => Object.freeze({ version: ATOM_EXTRACTION_VERSION, atoms: Object.freeze(atoms.map((a) => Object.freeze({ ...a, values: Object.freeze([...a.values]) }))), unsupported: Object.freeze(unsupported.map((u) => Object.freeze(u))), truncated });
  if (!isObject(policy)) {
    unsupported.push({ pointer: '', statement: null, operator: null, key: null, reason: 'malformed' });
    return done();
  }
  const raw = policy['Statement'];
  const statements = Array.isArray(raw) ? raw : raw === undefined ? [] : [raw];
  const pointerOf = (i: number): string => (Array.isArray(raw) ? `/Statement/${String(i)}` : '/Statement');
  for (const [i, st] of statements.entries()) {
    if (i >= limits.maxStatements) {
      truncated = true;
      break;
    }
    const at = pointerOf(i);
    if (!isObject(st)) {
      unsupported.push({ pointer: at, statement: i, operator: null, key: null, reason: 'malformed' });
      continue;
    }
    const effect = st['Effect'];
    const condition = st['Condition'];
    if (condition === undefined) continue;
    if ((effect !== 'Allow' && effect !== 'Deny') || !isObject(condition)) {
      unsupported.push({ pointer: `${at}/Condition`, statement: i, operator: null, key: null, reason: 'malformed' });
      continue;
    }
    for (const [operator, block] of Object.entries(condition)) {
      const op = `${at}/Condition/${esc(operator)}`;
      const reject = (reason: UnsupportedReason, key: string | null = null, pointer = op): void => {
        unsupported.push({ pointer, statement: i, operator, key, reason });
      };
      const quantifier = operator.startsWith('ForAnyValue:') ? 'any' : operator.startsWith('ForAllValues:') ? 'all' : null;
      const plain = quantifier === null ? operator : operator.slice(operator.indexOf(':') + 1);
      const ifExists = plain.endsWith('IfExists') && plain !== 'IfExists';
      const base = ifExists ? plain.slice(0, -'IfExists'.length) : plain;
      if (/IgnoreCase$/u.test(base)) {
        reject('ignore-case');
        continue;
      }
      if (base.startsWith('Binary')) {
        reject('binary');
        continue;
      }
      const spec = Object.hasOwn(FAMILY, base) ? FAMILY[base] : undefined;
      if (spec === undefined || ((ifExists || quantifier !== null) && base === 'Null')) {
        reject('unknown-operator');
        continue;
      }
      if (!isObject(block)) {
        reject('malformed');
        continue;
      }
      for (const [key, rawValues] of Object.entries(block)) {
        const kp = `${op}/${esc(key)}`;
        if (atoms.length >= limits.maxAtoms) {
          truncated = true;
          return done();
        }
        const list = Array.isArray(rawValues) ? rawValues : [rawValues];
        if (list.length === 0 || list.length > limits.maxValuesPerAtom || !list.every((v) => typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean')) {
          reject(list.length > limits.maxValuesPerAtom ? 'value-type' : 'malformed', key, kp);
          continue;
        }
        if (/[^\x20-\x7e]/u.test(key)) {
          reject('key-form', key, kp);
          continue;
        }
        const texts = list.map((v) => String(v));
        if (quantifier !== null && ifExists) {
          reject('set-operator-ifexists', key, kp);
          continue;
        }
        if (lacksSetOperator(operator, key)) {
          reject('set-operator-missing', key, kp);
          continue;
        }
        if (spec.pattern === true && base.startsWith('Arn') && texts.some((v) => (v.includes('*') || v.includes('?') ? v.split(':').length !== 6 : !v.startsWith('arn:') || v.split(':').length < 6))) {
          reject('arn-components', key, kp);
          continue;
        }
        const normalized = texts.map((v) => normalize(spec.family, v));
        const bad = normalized.find((n): n is { readonly reason: UnsupportedReason } => 'reason' in n);
        if (bad !== undefined) {
          reject(bad.reason, key, kp);
          continue;
        }
        if (spec.family === 'null' && texts.length !== 1) {
          reject('value-type', key, kp);
          continue;
        }
        atoms.push({ pointer: kp, statement: i, effect, operator, base, family: spec.family, negated: spec.negated, ifExists, quantifier, key, keyNormalized: normalizeKey(key), values: normalized.map((n) => ('value' in n ? n.value : '')) });
      }
    }
  }
  return done();
}
