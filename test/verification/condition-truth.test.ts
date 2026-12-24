// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The verifier's own reading of conditions and the truth vectors it computes
 * (M4c), against finite universes that a naive reading written here decides
 * state by state. Neither the engine nor the verifier is used by the oracle.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { absentHolds, componentsOf, expectedRegions, foldKey, presentVectors, readBlock, readConditions, readInstant, readNumber, readPoint, setHolds, setVectors, valueHolds, type ConditionTest } from '../../src/verification/index.js';
import { policy, states } from './region-proof-world.js';

const testsOf = (...conditions: Record<string, Record<string, unknown>>[]): readonly ConditionTest[] => {
  const r = readConditions([policy(...conditions)]);
  expect(r.unread).toEqual([]);
  return r.tests;
};
const why = (operator: string, value: unknown, key = 'aws:x'): string => readConditions([policy({ [operator]: { [key]: value } })]).unread[0]?.why ?? 'read';

/** The oracle: a glob by recursion on the pattern. */
function glob(p: string, s: string): boolean {
  if (p === '') return s === '';
  if (p.startsWith('*')) return glob(p.slice(1), s) || (s !== '' && glob(p, s.slice(1)));
  return s !== '' && (p.startsWith('?') || p.charAt(0) === s.charAt(0)) && glob(p.slice(1), s.slice(1));
}
function words(alphabet: readonly string[], n: number): string[] {
  let last = [''];
  const out = [''];
  for (let i = 0; i < n; i++) {
    last = last.flatMap((w) => alphabet.map((c) => w + c));
    out.push(...last);
  }
  return out;
}
const vectorsOf = <T>(universe: readonly T[], oracle: readonly ((s: T) => boolean)[]): string[] => [...new Set(universe.map((s) => oracle.map((o) => (o(s) ? '1' : '0')).join('')))].sort();
const got = (r: ReturnType<typeof presentVectors>): string[] => {
  if (!r.ok) throw new Error(r.why);
  return [...r.vectors].sort();
};

describe('the reading of conditions', () => {
  it('reads every operator of the fragment', () => {
    const read = (operator: string, value: unknown): unknown => {
      const t = testsOf({ [operator]: { 'AWS:X': value } })[0];
      return t === undefined ? null : [t.key, t.quantifier, t.type, t.relation, t.negated, t.ifExists, t.sixComponents];
    };
    expect(read('StringEquals', 'a')).toEqual(['aws:x', null, 'text', 'eq', false, false, false]);
    expect(read('StringNotEqualsIfExists', 'a')).toEqual(['aws:x', null, 'text', 'eq', true, true, false]);
    expect(read('ForAllValues:StringNotLike', 'a*')).toEqual(['aws:x', 'all', 'text', 'eq', true, false, false]);
    expect(read('ArnEquals', 'arn:aws:iam::*:role/x')).toEqual(['aws:x', null, 'text', 'eq', false, false, true]);
    expect(read('ArnNotLike', 'arn:aws:iam::1:role/x')).toEqual(['aws:x', null, 'text', 'eq', true, false, false]);
    for (const [name, relation, negated] of [['Equals', 'eq', false], ['NotEquals', 'eq', true], ['LessThan', 'lt', false], ['LessThanEquals', 'le', false], ['GreaterThan', 'gt', false], ['GreaterThanEquals', 'ge', false]] as const) {
      expect(read(`Numeric${name}`, 1)).toEqual(['aws:x', null, 'number', relation, negated, false, false]);
      expect(read(`ForAnyValue:Date${name}`, '2026-01-01')).toEqual(['aws:x', 'any', 'instant', relation, negated, false, false]);
    }
    expect(read('Bool', true)).toEqual(['aws:x', null, 'truth', 'eq', false, false, false]);
    expect(read('IpAddress', '10.0.0.0/8')).toEqual(['aws:x', null, 'address', 'eq', false, false, false]);
    expect(read('NotIpAddress', '::1')).toEqual(['aws:x', null, 'address', 'eq', true, false, false]);
    expect(read('NotIpAddressIfExists', '::1')).toEqual(['aws:x', null, 'address', 'eq', true, true, false]);
    expect(testsOf({ Null: { k: 'true' } })[0]).toMatchObject({ type: 'presence', wantsAbsent: true });
    expect(testsOf({ Null: { k: false } })[0]).toMatchObject({ type: 'presence', wantsAbsent: false });
  });

  it('says what it does not read, and where', () => {
    for (const operator of ['StringEqualsIgnoreCase', 'BinaryEquals', 'StringLessThan', 'NumericLike', 'ArnFoo', 'Nul', 'IfExists', '__proto__x', 'NullIfExists', 'ForAnyValue:Null', 'ForAnyValue:StringEqualsIfExists', 'DateNear']) expect(why(operator, 'true'), operator).not.toBe('read');
    for (const [operator, value] of [['StringEquals', '${aws:x}'], ['StringEquals', []], ['StringEquals', [null]], ['StringEquals', { a: 1 }], ['NumericEquals', '1e3'], ['NumericEquals', '01'], ['NumericEquals', '-007'], ['Bool', 'yes'], ['Null', ['true', 'false']], ['Null', 'maybe'], ['IpAddress', '10.0.0.0/33'], ['IpAddress', '10.0.0'], ['DateEquals', '1700000000'], ['ArnLike', 'arn:*'], ['ArnLike', 'a:b:c:d:e:f:*']] as const) expect(why(operator, value), `${operator} ${JSON.stringify(value)}`).not.toBe('read');
    expect(why('StringEquals', 'a', 'aws:to\u212Aen')).not.toBe('read');
    expect(readConditions([null, { Statement: ['x', { Effect: 'Maybe', Condition: {} }, { Effect: 'Allow', Condition: [] }, { Effect: 'Deny' }, { Effect: 'Deny', Condition: { StringEquals: {}, 'a/b~c': { 'k/1': 1 } } }] }, { Statement: { Effect: 'Allow', Condition: { Foo: { k: 1 } } } }, {}]).unread.map((u) => [u.policy, u.statement, u.pointer, u.key])).toEqual([
      [0, null, '', null],
      [1, 0, '/Statement/0', null],
      [1, 1, '/Statement/1/Condition', null],
      [1, 2, '/Statement/2/Condition', null],
      [1, 4, '/Statement/4/Condition/StringEquals', null],
      [1, 4, '/Statement/4/Condition/a~1b~0c/k~11', 'k/1'],
      [2, 0, '/Statement/Condition/Foo/k', 'k'],
    ]);
  });

  it('folds ASCII letters only', () => {
    expect([foldKey('AWS:TokenZ[@'), foldKey('\u212A\u00C9')]).toEqual(['aws:tokenz[@', '\u212A\u00C9']);
  });
});

describe('values', () => {
  it('reads instants as the calendar gives them', () => {
    fc.assert(
      fc.property(fc.integer({ min: -62_135_596_800_000, max: 253_402_300_799_999 }), fc.integer({ min: -1439, max: 1439 }), (ms, zone) => {
        const utc = new Date(ms).toISOString();
        expect(readInstant(utc)).toBe(BigInt(ms));
        const [h, m] = [Math.floor(Math.abs(zone) / 60), Math.abs(zone) % 60].map((x) => String(x).padStart(2, '0'));
        expect(readInstant(`${utc.slice(0, -1)}${zone < 0 ? '-' : '+'}${h ?? ''}:${m ?? ''}`)).toBe(BigInt(ms - zone * 60_000));
      }),
      { numRuns: 300 },
    );
    expect(readInstant('2026-03-01')).toBe(BigInt(Date.UTC(2026, 2, 1)));
    expect(readInstant('2000-02-29T00:00Z')).toBe(BigInt(Date.UTC(2000, 1, 29)));
    expect(readInstant('2026-01-01T00:00:00.120000000Z')).toBe(BigInt(Date.UTC(2026, 0, 1)) + 120n);
    for (const bad of ['2026-02-29', '2026-02-30T00:00:00Z', '1900-02-29', '2026-04-31', '2026-13-01', '2026-00-10', '2026-01-00', '2026-01-01T24:00:00Z', '2026-01-01T00:60:00Z', '2026-01-01T00:00:60Z', '2026-01-01T00:00:00', '2026-01-01T00:00:00.0001Z', '2026-01-01T00:00:00+24:00', '2026-01-01T00:00:00+00:60', '26-01-01', '']) expect(readInstant(bad), bad).toBeNull();
  });

  it('reads numbers and addresses exactly', () => {
    const U = 10n ** 30n;
    expect([readNumber('1'), readNumber('-0.5'), readNumber(`0.${'0'.repeat(29)}1`), readNumber('-0')]).toEqual([U, -U / 2n, 1n, 0n]);
    for (const bad of ['', '-', '.5', '5.', '1.2.3', '1e2', '+1', ' 1', '1'.repeat(32), `0.${'1'.repeat(31)}`]) expect(readNumber(bad), bad).toBeNull();
    expect(readBlock('10.1.2.3/8')).toEqual({ line: 'v4', from: 10n << 24n, to: (11n << 24n) - 1n });
    expect(readBlock('255.255.255.255')).toEqual({ line: 'v4', from: 2n ** 32n - 1n, to: 2n ** 32n - 1n });
    expect(readBlock('::/0')).toEqual({ line: 'v6', from: 0n, to: 2n ** 128n - 1n });
    expect(readBlock('1:2:3:4:5:6:7:8')?.from).toBe(0x00010002000300040005000600070008n);
    expect([readBlock('1::')?.from, readBlock('::a')?.from, readBlock('1::2')?.from]).toEqual([1n << 112n, 10n, (1n << 112n) + 2n]);
    for (const bad of ['10.0.0.256', '10.0.0.0/', '10.0.0.0/x', '10.0.0.0/33', '1.2.3', '1.2.3.4.5', ':::', '1::2::3', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7::8', '1:2:3:4:5:6:7:8:9', '::g', '::12345', '::/129', '', '::ffff:1.2.3.4']) expect(readBlock(bad), bad).toBeNull();
    expect([readPoint('address', '10.0.0.0/8'), readPoint('truth', 'TRUE'), readPoint('truth', 'false'), readPoint('text', 'x')]).toEqual([null, null, { line: 'truth', at: 0n }, null]);
  });
});

describe('truth vectors of all the values of a type', () => {
  const symbol = fc.constantFrom('a', 'b', '*', '?');
  const pattern = fc.array(symbol, { minLength: 0, maxLength: 3 }).map((x) => x.join(''));
  // `*` and `?` are characters like any other in a value.
  const universe = words(['a', 'b', 'z', '*', '?'], 5);

  it('texts: exactly the vectors of a universe that is large enough', () => {
    fc.assert(
      fc.property(fc.array(fc.record({ operator: fc.constantFrom('StringLike', 'StringNotLike', 'StringEquals', 'StringNotEquals'), values: fc.array(pattern, { minLength: 1, maxLength: 2 }) }), { minLength: 1, maxLength: 2 }), (atoms) => {
        const tests = testsOf(...atoms.map((a) => ({ [a.operator]: { k: a.values } })));
        const oracle = atoms.map((a) => (s: string) => a.values.some((p) => (a.operator.endsWith('Like') ? glob(p, s) : p === s)) !== a.operator.includes('Not'));
        expect(got(presentVectors(tests, 'any'))).toEqual(vectorsOf(universe, oracle));
        for (const s of universe.slice(0, 60)) expect(tests.map((t) => valueHolds(t, s))).toEqual(oracle.map((o) => o(s)));
      }),
      { numRuns: 120 },
    );
  });

  it('texts: a character outside the basic plane is one character', () => {
    const tests = testsOf({ StringLike: { k: '?' } }, { StringEquals: { k: '\u{1F600}' } });
    expect(got(presentVectors(tests, 'any'))).toEqual(['00', '10', '11']);
    expect(tests.map((t) => valueHolds(t, '\u{1F600}'))).toEqual([true, true]);
  });

  it('texts: a character no pattern names is one of the characters', () => {
    for (const named of [':', 'a']) expect(got(presentVectors(testsOf({ StringLike: { k: '?' } }, { StringEquals: { k: named } }), 'any')), named).toEqual(['00', '10', '11']);
  });

  it('ARN patterns: six components, a wildcard never matches a colon, and other texts are not decided', () => {
    const tests = testsOf({ ArnLike: { k: 'a:*:?:c:d:e*' } });
    const parts = ['a', 'x', 'y', 'c', 'd', 'ez'];
    const verdict = (s: string): boolean | null => valueHolds(tests[0] as ConditionTest, s);
    expect([verdict(parts.join(':')), verdict('a::y:c:d:e'), verdict('a:x::c:d:e'), verdict('a:x:y:c:d:f'), verdict('a:x:y:c:d:e:z'), verdict('a'), verdict('a:b:c:c:d:e')]).toEqual([true, true, false, false, null, null, true]);
    // Five colons, one of which only a wildcard could match.
    expect(verdict('a:x:y:z:d:e')).toBe(false);
    expect(presentVectors(tests, 'any')).toEqual({ ok: false, why: 'arn-components' });
    expect(presentVectors(tests, ['a:b'])).toEqual({ ok: false, why: 'arn-components' });
    expect(got(presentVectors(tests, [parts.join(':')]))).toEqual(['1']);
    expect([componentsOf(''), componentsOf('a:b:')]).toEqual([1, 3]);
  });

  it('numbers and instants: exactly the vectors of a grid finer than the values', () => {
    const names = ['Equals', 'NotEquals', 'LessThan', 'LessThanEquals', 'GreaterThan', 'GreaterThanEquals'] as const;
    const related = (name: (typeof names)[number], v: number, x: number): boolean => ({ Equals: v === x, NotEquals: v !== x, LessThan: v < x, LessThanEquals: v <= x, GreaterThan: v > x, GreaterThanEquals: v >= x })[name];
    const grid = Array.from({ length: 29 }, (_, i) => (i - 14) / 2);
    fc.assert(
      fc.property(fc.array(fc.record({ name: fc.constantFrom(...names), values: fc.array(fc.integer({ min: -6, max: 6 }), { minLength: 1, maxLength: 3 }) }), { minLength: 1, maxLength: 3 }), fc.boolean(), (atoms, dates) => {
        const text = (x: number): string => (dates ? new Date(x * 1000).toISOString() : String(x));
        const tests = testsOf(...atoms.map((a) => ({ [`${dates ? 'Date' : 'Numeric'}${a.name}`]: { k: a.values.map(text) } })));
        // Several values: one has to be related; under a negated operator, none may be equal.
        const oracle = atoms.map((a) => (v: number) => (a.name === 'NotEquals' ? !a.values.includes(v) : a.values.some((x) => related(a.name, v, x))));
        expect(got(presentVectors(tests, 'any'))).toEqual(vectorsOf(grid, oracle));
        for (const v of grid) expect(tests.map((t) => valueHolds(t, text(v)))).toEqual(oracle.map((o) => o(v)));
      }),
      { numRuns: 150 },
    );
  });

  it('the grid has a last point on each side, and nothing between two neighbours', () => {
    const nines = `0.${'9'.repeat(30)}`;
    expect(got(presentVectors(testsOf({ NumericGreaterThan: { k: nines } }, { NumericLessThan: { k: '1' } }), 'any'))).toEqual(['01', '10']);
    expect(got(presentVectors(testsOf({ Bool: { k: 'true' } }, { Bool: { k: 'false' } }), 'any'))).toEqual(['01', '10']);
    expect(got(presentVectors(testsOf({ IpAddress: { k: ['0.0.0.0/0', '::/0'] } }), 'any'))).toEqual(['1']);
    expect(got(presentVectors(testsOf({ IpAddress: { k: '0.0.0.0/0' } }), 'any'))).toEqual(['0', '1']);
  });

  it('addresses: exactly the vectors of a small network and what is outside it', () => {
    const inside = Array.from({ length: 16 }, (_, i) => `10.0.0.${String(i)}`);
    const block = fc.tuple(fc.integer({ min: 0, max: 15 }), fc.integer({ min: 28, max: 32 }));
    fc.assert(
      fc.property(fc.array(fc.record({ negated: fc.boolean(), blocks: fc.array(block, { minLength: 1, maxLength: 2 }) }), { minLength: 1, maxLength: 3 }), (atoms) => {
        const tests = testsOf(...atoms.map((a) => ({ [a.negated ? 'NotIpAddress' : 'IpAddress']: { k: a.blocks.map(([h, p]) => `10.0.0.${String(h)}/${String(p)}`) } })));
        const oracle = atoms.map((a) => (s: string) => {
          const n = s.startsWith('10.0.0.') ? Number(s.slice(7)) : null;
          return a.blocks.some(([h, p]) => n !== null && Math.floor(n / 2 ** (32 - p)) === Math.floor(h / 2 ** (32 - p))) !== a.negated;
        });
        expect(got(presentVectors(tests, 'any'))).toEqual(vectorsOf([...inside, '11.0.0.0', '::a00:1'], oracle));
      }),
      { numRuns: 120 },
    );
  });

  it('stops at its bounds and says so', () => {
    const many = Array.from({ length: 16 }, (_, i) => `*${String.fromCharCode(97 + i)}*`);
    expect(presentVectors(testsOf({ StringLike: { k: many } }), 'any')).toEqual({ ok: false, why: 'bound' });
    expect(presentVectors(testsOf({ StringEquals: { k: 'a' } }, { NumericEquals: { k: 1 } }), 'any')).toEqual({ ok: false, why: 'mixed-types' });
    expect(presentVectors(testsOf({ NumericEquals: { k: 1 } }), ['x'])).toEqual({ ok: false, why: 'value-type' });
  });
});

describe('sets of values', () => {
  const values = ['a', 'ab', 'b', 'c'];
  const subsets = Array.from({ length: 15 }, (_, i) => values.filter((_v, j) => ((i + 1) >> j) % 2 === 1));

  it('have exactly the vectors of the subsets of their values', () => {
    fc.assert(
      fc.property(fc.array(fc.record({ all: fc.boolean(), negated: fc.boolean(), patterns: fc.array(fc.constantFrom('a', 'a*', '?', 'c', '*b'), { minLength: 1, maxLength: 2 }) }), { minLength: 1, maxLength: 3 }), (atoms) => {
        const tests = testsOf(...atoms.map((a) => ({ [`${a.all ? 'ForAllValues' : 'ForAnyValue'}:String${a.negated ? 'Not' : ''}Like`]: { k: a.patterns } })));
        const one = (a: (typeof atoms)[number], v: string): boolean => a.patterns.some((p) => glob(p, v)) !== a.negated;
        const oracle = atoms.map((a) => (s: readonly string[]) => (a.all ? s.every((v) => one(a, v)) : s.some((v) => one(a, v))));
        expect(got(setVectors(tests, values))).toEqual(vectorsOf(subsets, oracle));
        for (const s of [[], ...subsets]) expect(tests.map((t) => setHolds(t, s))).toEqual(oracle.map((o) => o(s)));
      }),
      { numRuns: 150 },
    );
  });

  it('absent and empty: false for some value, true for every value', () => {
    const [any, all] = testsOf({ 'ForAnyValue:StringNotEquals': { k: 'a' } }, { 'ForAllValues:StringEquals': { k: 'a' } }) as [ConditionTest, ConditionTest];
    expect([absentHolds(any), absentHolds(all), setHolds(any, []), setHolds(all, [])]).toEqual([false, true, false, true]);
    const [present] = testsOf({ Null: { k: 'false' } }) as [ConditionTest];
    expect([setHolds(present, []), setHolds(present, ['a'])]).toEqual([null, true]);
  });

  it('are not decided for a presence test when the empty set is possible, nor when the operator is of the other kind', () => {
    const present = testsOf({ Null: { k: 'false' } });
    expect(expectedRegions(present, states({ valued: 'multi', empty: true }))).toEqual({ ok: false, why: 'empty-set-presence' });
    expect(expectedRegions(present, states({ valued: 'multi' }))).toEqual({ ok: true, regions: new Set(['absent:0', 'present:1']) });
    expect(expectedRegions(testsOf({ StringEquals: { k: 'a' } }), states({ valued: 'multi' }))).toEqual({ ok: false, why: 'valuedness' });
    expect(expectedRegions(testsOf({ 'ForAnyValue:StringEquals': { k: 'a' } }), states())).toEqual({ ok: false, why: 'valuedness' });
  });
});

describe('absent keys', () => {
  it('fail a plain test, satisfy a negated one and IfExists, and decide a presence test', () => {
    const tests = testsOf({ StringEquals: { k: 'a' } }, { StringNotEquals: { k: 'a' } }, { NumericLessThanIfExists: { k: 1 } }, { Null: { k: 'true' } }, { Null: { k: 'false' } });
    expect(tests.map(absentHolds)).toEqual([false, true, true, true, false]);
  });
});
