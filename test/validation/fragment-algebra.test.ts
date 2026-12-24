// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Atoms and the fragment algebra (M4b), checked against a
 * brute-force oracle on small domains: an independent reading of each
 * operator decides every request state of a small universe, and every
 * operation of the algebra must agree with it. Non-emptiness is checked with
 * a witness, so emptiness is checked in both directions.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  ATOM_EXTRACTION_VERSION,
  DEFAULT_ATOM_LIMITS,
  EVERYTHING,
  FamilyMismatch,
  isCidr,
  parseIpv6,
  unionSets,
  NOTHING,
  complement,
  contains,
  equivalent,
  extractAtoms,
  fragmentOf,
  includes,
  intersect,
  isEmpty,
  union,
  witness,
  type Atom,
  type Fragment,
  type RequestValue,
} from '../../src/validation/index.js';

// The oracle -------------------------------------------------------------------

type Family = 'string' | 'numeric' | 'date' | 'bool' | 'ip';
const ipv4 = (a: string): number => a.split('.').reduce((x, y) => x * 256 + Number(y), 0);
const inCidr = (v: string, cidr: string): boolean => {
  const [base = '', p = '32'] = cidr.split('/');
  const size = 2 ** (32 - Number(p));
  return Math.floor(ipv4(v) / size) === Math.floor(ipv4(base) / size);
};
/** Compares two request values of a family as numbers (small, exact values only). */
const num = (family: Family, v: string): number => (family === 'date' ? Date.parse(v) : family === 'bool' ? (v === 'true' ? 1 : 0) : Number(v));

/** The operator of an atom, read directly from its name, on one request state. */
function holds(a: { base: string; family: Family; ifExists: boolean; values: readonly string[]; raw: readonly string[] }, r: RequestValue): boolean {
  if (a.base === 'Null') return a.raw[0] === 'true' ? r.kind === 'absent' : r.kind !== 'absent';
  const negated = a.base.includes('Not');
  if (r.kind === 'absent') return a.ifExists || negated;
  const v = r.value;
  const one = (x: string): boolean => {
    switch (a.base.replace('Not', '')) {
      case 'StringEquals':
        return v === x;
      case 'IpAddress':
        return /^\d+\.\d+\.\d+\.\d+$/u.test(v) && inCidr(v, x);
      case 'Bool':
        return v === x;
      default: {
        if (Number.isNaN(num(a.family, v))) return false;
        const [p, q] = [num(a.family, v), num(a.family, x)];
        if (a.base.endsWith('LessThan')) return p < q;
        if (a.base.endsWith('LessThanEquals')) return p <= q;
        if (a.base.endsWith('GreaterThan')) return p > q;
        if (a.base.endsWith('GreaterThanEquals')) return p >= q;
        return p === q;
      }
    }
  };
  const any = a.raw.some(one);
  return negated ? !any : any;
}

const UNIVERSE: Readonly<Record<Family, readonly string[]>> = {
  string: ['a', 'b', 'c', 'd', 'e', 'arn:p:s:r:1:a', 'arn:p:s:r:1:b', 'arn:p:s:r:1:c:d'],
  numeric: ['-2', '-1', '-0.5', '0', '0.5', '1', '1.25', '2', '3'],
  date: ['2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', '2026-01-02T00:00:00.001Z', '2026-01-03T00:00:00Z'],
  bool: ['true', 'false'],
  ip: ['10.0.0.0', '10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4', '10.0.0.5', '10.0.0.6', '10.0.0.7'],
};
const OPERATORS: Readonly<Record<Family, readonly string[]>> = {
  string: ['StringEquals', 'StringNotEquals', 'StringLike', 'StringNotLike', 'ArnEquals', 'ArnNotLike'],
  numeric: ['NumericEquals', 'NumericNotEquals', 'NumericLessThan', 'NumericLessThanEquals', 'NumericGreaterThan', 'NumericGreaterThanEquals'],
  date: ['DateEquals', 'DateNotEquals', 'DateLessThan', 'DateLessThanEquals', 'DateGreaterThan', 'DateGreaterThanEquals'],
  bool: ['Bool'],
  ip: ['IpAddress', 'NotIpAddress', 'NotIpAddressIfExists'],
};
const CONSTANTS: Readonly<Record<Family, readonly string[]>> = {
  ...UNIVERSE,
  ip: ['10.0.0.0/30', '10.0.0.4/31', '10.0.0.6', '10.0.0.2/31', '10.0.0.0/29'],
};
/** Exact operators of the oracle: patterns without wildcards are exact matches. */
const exactBase = (op: string): string => op.replace('IfExists', '').replace(/^(String|Arn)(Not)?(Equals|Like)$/u, (_m, _f: string, n: string | undefined) => `String${n ?? ''}Equals`);

interface Generated {
  readonly atom: Atom;
  readonly oracle: Parameters<typeof holds>[0];
}

const atomArb = (family: Family): fc.Arbitrary<Generated> =>
  fc.record({ op: fc.constantFrom(...OPERATORS[family]), ifExists: fc.boolean(), values: fc.uniqueArray(fc.constantFrom(...CONSTANTS[family]), { minLength: 1, maxLength: 3 }) }).map(({ op, ifExists, values: drawn }) => {
    // An ARN operator takes ARNs only.
    const values = op.startsWith('Arn') ? [...new Set(drawn.map((v) => (v.startsWith('arn:') ? v : `arn:p:s:r:1:${v}`)))] : drawn;
    const operator = ifExists && !op.endsWith('IfExists') ? `${op}IfExists` : op;
    const e = extractAtoms({ Statement: [{ Effect: 'Allow', Condition: { [operator]: { 'aws:K': op.startsWith('Numeric') || op.startsWith('Date') ? values : values } } }] });
    const atom = e.atoms[0];
    if (atom === undefined) throw new Error(`no atom for ${operator}: ${JSON.stringify(e.unsupported)}`);
    return { atom, oracle: { base: exactBase(operator), family, ifExists: operator.endsWith('IfExists'), values: atom.values, raw: values } };
  });

const states = (family: Family): RequestValue[] => [{ kind: 'absent' }, ...UNIVERSE[family].map((value) => ({ kind: 'value' as const, value }))];
const FAMILIES: readonly Family[] = ['string', 'numeric', 'date', 'bool', 'ip'];

describe('atoms', () => {
  it('are extracted in order, with their key, values and statement', () => {
    const e = extractAtoms({
      Version: '2012-10-17',
      Statement: [
        { Effect: 'Allow', Action: '*', Resource: '*', Condition: { StringEquals: { 'aws:PrincipalTag/team': ['ops', 'dev'] }, NumericLessThan: { 'aws:MultiFactorAuthAge': '3600' } } },
        { Effect: 'Deny', Action: '*', Resource: '*', Condition: { BoolIfExists: { 'aws:SecureTransport': false }, IpAddress: { 'aws:SourceIp': '203.0.113.0/24' }, Null: { 'aws:TokenIssueTime': 'true' }, DateGreaterThan: { 'aws:CurrentTime': '2026-01-01' } } },
      ],
    });
    expect(e.version).toBe(ATOM_EXTRACTION_VERSION);
    expect(e.atoms.map((a) => [a.statement, a.effect, a.operator, a.family, a.negated, a.ifExists, a.keyNormalized, a.values])).toEqual([
      [0, 'Allow', 'StringEquals', 'string', false, false, 'aws:principaltag/team', ['ops', 'dev']],
      [0, 'Allow', 'NumericLessThan', 'numeric', false, false, 'aws:multifactorauthage', ['3600']],
      [1, 'Deny', 'BoolIfExists', 'bool', false, true, 'aws:securetransport', ['false']],
      [1, 'Deny', 'IpAddress', 'ip', false, false, 'aws:sourceip', ['203.0.113.0/24']],
      [1, 'Deny', 'Null', 'null', false, false, 'aws:tokenissuetime', ['true']],
      [1, 'Deny', 'DateGreaterThan', 'date', false, false, 'aws:currenttime', [String(Date.parse('2026-01-01T00:00:00Z'))]],
    ]);
    expect(e.atoms[0]?.pointer).toBe('/Statement/0/Condition/StringEquals/aws:PrincipalTag~1team');
    expect(e.unsupported).toEqual([]);
    expect(e.truncated).toBe(false);
    expect(Object.isFrozen(e) && Object.isFrozen(e.atoms) && Object.isFrozen(e.atoms[0])).toBe(true);
  });

  it('mark every construct outside the fragment with its reason, and invent none', () => {
    const cond = (c: Record<string, unknown>) => extractAtoms({ Statement: { Effect: 'Allow', Condition: c } });
    const reasons = (c: Record<string, unknown>) => {
      const e = cond(c);
      expect(e.atoms).toEqual([]);
      return e.unsupported.map((u) => u.reason);
    };
    // Set operators are atoms with a quantifier from extraction 0.3.0; with IfExists they are not documented.
    expect(cond({ 'ForAnyValue:StringEquals': { 'aws:TagKeys': ['a'] }, 'ForAllValues:StringLike': { 'aws:TagKeys': ['a*'] } }).atoms.map((x) => [x.base, x.quantifier])).toEqual([['StringEquals', 'any'], ['StringLike', 'all']]);
    expect(reasons({ 'ForAnyValue:StringEqualsIfExists': { 'aws:TagKeys': ['a'] } })).toEqual(['set-operator-ifexists']);
    expect(reasons({ StringEqualsIgnoreCase: { k: 'a' } })).toEqual(['ignore-case']);
    expect(reasons({ StringNotEqualsIgnoreCaseIfExists: { k: 'a' } })).toEqual(['ignore-case']);
    expect(reasons({ BinaryEquals: { k: 'QUJD' } })).toEqual(['binary']);
    expect(reasons({ StringMatches: { k: 'a' } })).toEqual(['unknown-operator']);
    expect(reasons({ NullIfExists: { k: 'true' } })).toEqual(['unknown-operator']);
    // Wildcard patterns are atoms from extraction 0.2.0; an ARN pattern of other than six components is not.
    expect(cond({ StringLike: { k: 'a*' }, ArnEquals: { k: 'arn:aws:iam::*:role/x' }, ArnNotLike: { k: 'arn:aws:s3:::b?' } }).atoms.map((x) => x.base)).toEqual(['StringLike', 'ArnEquals', 'ArnNotLike']);
    expect(reasons({ ArnLike: { k: 'arn:aws:iam::*' }, ArnNotEquals: { k: ['arn:aws:iam::1:role/x', 'arn:aws:logs:r:1:log-group:*'] }, ArnEquals: { k: '*' } })).toEqual(['arn-components', 'arn-components', 'arn-components']);
    expect(reasons({ StringEquals: { k: '${aws:username}' } })).toEqual(['policy-variable']);
    // From extraction 0.8.0 also the negated operator of addresses, which holds where the key is absent.
    const elsewhere = cond({ NotIpAddress: { 'aws:SourceIp': '10.0.0.0/8' } });
    expect([elsewhere.unsupported, elsewhere.atoms.map((x) => [x.negated, x.ifExists])]).toEqual([[], [[true, false]]]);
    expect(reasons({ DateLessThan: { k: '1767225600' } })).toEqual(['epoch-date']);
    expect(reasons({ NumericEquals: { k: 'ten' }, Bool: { k: 'yes' }, IpAddress: { k: '10.0.0.0/33' }, DateEquals: { k: '2026-13-45' } })).toEqual(['value-type', 'value-type', 'value-type', 'value-type']);
    // From extraction 0.5.0: a day the month does not have, the hour 24 and a value finer than a millisecond.
    for (const bad of ['2026-02-29', '2026-02-30T00:00:00Z', '1900-02-29', '2100-02-29', '2026-04-31', '2026-01-01T24:00:00Z', '2026-01-01T00:00:00.0001Z']) expect(reasons({ DateEquals: { k: bad } }), bad).toEqual(['value-type']);
    for (const good of ['2024-02-29', '2000-02-29', '2026-12-31T23:59:59.999Z', '2026-01-01T00:00:00.120000Z']) expect(cond({ DateEquals: { k: good } }).unsupported, good).toEqual([]);
    expect(reasons({ Null: { k: ['true', 'false'] } })).toEqual(['value-type']);
    expect(reasons({ StringEquals: { k: [] } })).toEqual(['malformed']);
    expect(reasons({ StringEquals: { k: [{ a: 1 }] } })).toEqual(['malformed']);
    expect(reasons({ StringEquals: 'k' })).toEqual(['malformed']);
    expect(extractAtoms({ Statement: [{ Effect: 'Maybe', Condition: {} }] }).unsupported.map((u) => u.reason)).toEqual(['malformed']);
    expect(extractAtoms({ Statement: ['x'] }).unsupported.map((u) => u.reason)).toEqual(['malformed']);
    expect(extractAtoms(null).unsupported.map((u) => u.reason)).toEqual(['malformed']);
    // Without wildcards, a pattern operator is an exact match; every Arn operator is.
    expect(cond({ StringLike: { k: 'abc' }, ArnEquals: { k: 'arn:aws:iam::111111111111:role/x' } }).atoms.map((a) => a.base)).toEqual(['StringLike', 'ArnEquals']);
    // A statement without a condition has no atom.
    expect(extractAtoms({ Statement: [{ Effect: 'Allow', Action: '*' }] })).toMatchObject({ atoms: [], unsupported: [] });
  });

  it('stop at their bounds and say so', () => {
    const many = { Statement: Array.from({ length: 3 }, () => ({ Effect: 'Allow', Condition: { StringEquals: { a: 'x', b: 'y' } } })) };
    expect(extractAtoms(many, { ...DEFAULT_ATOM_LIMITS, maxStatements: 2 })).toMatchObject({ truncated: true });
    expect(extractAtoms(many, { ...DEFAULT_ATOM_LIMITS, maxStatements: 2 }).atoms).toHaveLength(4);
    expect(extractAtoms(many, { ...DEFAULT_ATOM_LIMITS, maxAtoms: 5 }).atoms).toHaveLength(5);
    expect(extractAtoms(many, { ...DEFAULT_ATOM_LIMITS, maxAtoms: 6 }).truncated).toBe(false);
    const wide = { Statement: { Effect: 'Allow', Condition: { StringEquals: { a: ['1', '2', '3'] } } } };
    expect(extractAtoms(wide, { ...DEFAULT_ATOM_LIMITS, maxValuesPerAtom: 2 }).unsupported.map((u) => u.reason)).toEqual(['value-type']);
    expect(extractAtoms(wide, { ...DEFAULT_ATOM_LIMITS, maxValuesPerAtom: 3 }).atoms).toHaveLength(1);
  });

  it('read IPv6 blocks and decimals exactly', () => {
    const e = extractAtoms({ Statement: { Effect: 'Allow', Condition: { IpAddress: { k: ['2001:DB8:1234:5678::/64', '::1'] }, NumericGreaterThan: { n: '0.000000000000000000000000000001' } } } });
    const [ip, n] = e.atoms.map(fragmentOf);
    if (ip === undefined || n === undefined) throw new Error('atoms');
    expect(contains(ip, { kind: 'value', value: '2001:db8:1234:5678:ffff:ffff:ffff:ffff' })).toBe(true);
    expect(contains(ip, { kind: 'value', value: '2001:db8:1234:5679::' })).toBe(false);
    expect(contains(ip, { kind: 'value', value: '0:0:0:0:0:0:0:1' })).toBe(true);
    expect(contains(ip, { kind: 'value', value: '0.0.0.1' })).toBe(false);
    expect(contains(n, { kind: 'value', value: '0' })).toBe(false);
    expect(contains(n, { kind: 'value', value: '0.000000000000000000000000000001' })).toBe(false);
    expect(contains(n, { kind: 'value', value: '0.000000000000000000000000000002' })).toBe(true);
  });

  it('refuse values just outside their formats', () => {
    expect([isCidr('255.255.255.255/32'), isCidr('256.0.0.0/8'), isCidr('10.0.0.0/33')]).toEqual([true, false, false]);
    expect(parseIpv6('1:2:3:4:5:6:7:8')).not.toBeNull();
    // A compression that stands for no group, and a missing group without one.
    expect([parseIpv6('1:2:3:4::5:6:7:8'), parseIpv6('1:2:3:4:5:6:7')]).toEqual([null, null]);
    const fraction = (digits: number) => extractAtoms({ Statement: { Effect: 'Allow', Condition: { NumericEquals: { n: `0.${'1'.repeat(digits)}` } } } });
    expect(fraction(30).unsupported).toEqual([]);
    expect(fraction(31).unsupported.map((u) => u.reason)).toEqual(['value-type']);
  });
});

describe('the fragment of an atom agrees with the oracle', () => {
  it.each(FAMILIES)('%s', (family) => {
    fc.assert(
      fc.property(atomArb(family), ({ atom, oracle }) => {
        const f = fragmentOf(atom);
        for (const r of states(family)) expect([r, contains(f, r)]).toEqual([r, holds(oracle, r)]);
      }),
      { numRuns: 200 },
    );
  });
});

describe('the representation is canonical', () => {
  it('adjacent intervals are joined, and intervals covering the domain are everything', () => {
    const a = { kind: 'intervals', family: 'numeric', parts: [[0n, 1n]] } as const;
    const b = { kind: 'intervals', family: 'numeric', parts: [[2n, 3n]] } as const;
    expect(unionSets(a, b)).toEqual({ kind: 'intervals', family: 'numeric', parts: [[0n, 3n]] });
    const [n] = extractAtoms({ Statement: { Effect: 'Allow', Condition: { NumericGreaterThan: { k: '1' } } } }).atoms.map(fragmentOf) as [Fragment];
    expect(union(n, complement(n)).present).toEqual({ kind: 'all' });
    // Two adjacent blocks of one condition are one interval: the fragment of the /24.
    const [two, one] = [['10.0.0.0/25', '10.0.0.128/25'], ['10.0.0.0/24']].map((v) => extractAtoms({ Statement: { Effect: 'Allow', Condition: { IpAddress: { k: v } } } }).atoms.map(fragmentOf)[0]);
    expect(two).toEqual(one);
  });
});

describe('the operations agree with the oracle', () => {
  it.each(FAMILIES)('%s: intersection, union, complement, emptiness with a witness, inclusion and equivalence', (family) => {
    fc.assert(
      fc.property(atomArb(family), atomArb(family), (x, y) => {
        const [a, b] = [fragmentOf(x.atom), fragmentOf(y.atom)];
        const and = intersect(a, b);
        const or = union(a, b);
        const not = complement(a);
        for (const r of states(family)) {
          const [p, q] = [holds(x.oracle, r), holds(y.oracle, r)];
          expect(contains(and, r)).toBe(p && q);
          expect(contains(or, r)).toBe(p || q);
          expect(contains(not, r)).toBe(!p);
        }
        for (const f of [a, b, and, or, not]) {
          const w = witness(f, family);
          expect(w === null).toBe(isEmpty(f));
          if (w !== null) expect(contains(f, w)).toBe(true);
        }
        const inc = includes(b, a);
        if (inc) for (const r of states(family)) if (holds(x.oracle, r)) expect(holds(y.oracle, r)).toBe(true);
        if (!inc) {
          const w = witness(intersect(a, complement(b)), family);
          expect(w !== null && contains(a, w) && !contains(b, w)).toBe(true);
        }
        expect(equivalent(a, b)).toBe(includes(a, b) && includes(b, a));
        expect(equivalent(complement(complement(a)), a)).toBe(true);
        expect(isEmpty(intersect(a, not))).toBe(true);
        expect(equivalent(union(a, not), EVERYTHING)).toBe(true);
      }),
      { numRuns: 200 },
    );
  });

  it('identities and a refused combination of families', () => {
    const [s, n] = extractAtoms({ Statement: { Effect: 'Allow', Condition: { StringEquals: { k: 'a' }, NumericEquals: { k: '1' } } } }).atoms.map(fragmentOf) as [Fragment, Fragment];
    expect(() => intersect(s, n)).toThrow(FamilyMismatch);
    const [d] = extractAtoms({ Statement: { Effect: 'Allow', Condition: { DateGreaterThan: { k: '2026-01-01T00:00:00Z' } } } }).atoms.map(fragmentOf) as [Fragment];
    expect(() => intersect(n, d)).toThrow(FamilyMismatch);
    expect(() => union(d, n)).toThrow(FamilyMismatch);
    expect(isEmpty(NOTHING) && !isEmpty(EVERYTHING)).toBe(true);
    expect(equivalent(intersect(s, EVERYTHING), s) && equivalent(union(s, NOTHING), s)).toBe(true);
    expect(witness(NOTHING)).toBeNull();
    expect(witness({ absent: true, present: { kind: 'none' } })).toEqual({ kind: 'absent' });
  });
});
