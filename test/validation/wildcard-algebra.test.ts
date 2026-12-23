// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The wildcard algebra (M4b, MC5), compared with brute force: a recursive
 * matcher written here, which shares nothing with the automata, decides every
 * string of a small universe, and every operation must agree with it.
 * Emptiness, inclusion and equivalence are also checked beyond the universe:
 * a witness must satisfy the matcher, and a set that is empty must hold no
 * string of the universe.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  AUTOMATON_STATE_BUDGET,
  AutomatonBudgetExceeded,
  DEFAULT_PARTITION_LIMITS,
  FamilyMismatch,
  KEY_AUTOMATON_STATE_BUDGET,
  accepts,
  complement,
  complementAutomaton,
  complementSet,
  constantAutomaton,
  contains,
  equivalent,
  extractAtoms,
  finiteAutomaton,
  fragmentOf,
  globAutomaton,
  includes,
  intersect,
  isEmpty,
  isEmptyAutomaton,
  isUniversalAutomaton,
  partitionRequest,
  productAutomaton,
  shortestAccepted,
  union,
  witness,
  type Fragment,
  type KeyContext,
} from '../../src/validation/index.js';

/** The oracle: a glob read by recursion on the pattern. */
function glob(p: string, s: string): boolean {
  if (p === '') return s === '';
  if (p[0] === '*') return glob(p.slice(1), s) || (s !== '' && glob(p, s.slice(1)));
  return s !== '' && (p[0] === '?' || p[0] === s[0]) && glob(p.slice(1), s.slice(1));
}
/** The oracle for ARN patterns: six components on both sides, each matched on its own. */
function arnGlob(p: string, s: string): boolean {
  const ps = p.split(':');
  const ss = s.split(':');
  return ps.length === 6 && ss.length === 6 && ps.every((x, i) => glob(x, ss[i] as string));
}
/** Every string over `alphabet` of at most `n` characters. */
function words(alphabet: string, n: number): string[] {
  const out = [''];
  let last = [''];
  for (let i = 0; i < n; i++) out.push(...(last = last.flatMap((w) => Array.from(alphabet).map((c) => w + c))));
  return out;
}
const UNIVERSE = words('abz', 5);
const atomOf = (operator: string, values: string | string[]) => {
  const a = extractAtoms({ Statement: { Effect: 'Allow', Condition: { [operator]: { k: values } } } }).atoms[0];
  if (a === undefined) throw new Error('no atom');
  return a;
};
const like = (values: string | string[]): Fragment => fragmentOf(atomOf('StringLike', values));
const has = (f: Fragment, value: string): boolean => contains(f, { kind: 'value', value });
const pattern = fc.string({ unit: fc.constantFrom('a', 'b', '*', '?'), maxLength: 5 });

describe('one pattern', () => {
  it('reads * as any sequence, the empty one included, and ? as one character', () => {
    const table: [string, string[], string[]][] = [
      ['a*', ['a', 'ab', 'a/b:c', 'a*'], ['', 'A', 'ba']],
      ['?', ['a', '?', '\u{1F600}'], ['', 'ab']],
      ['*', ['', 'x', 'x:y/z'], []],
      ['a*b?c', ['abxc', 'azzbbc'], ['abc', 'ab', 'abxcd']],
      ['**', ['', 'q'], []],
      ['?*', ['q', 'qq'], ['']],
    ];
    for (const [p, yes, no] of table) {
      for (const s of yes) expect([p, s, has(like(p), s)]).toEqual([p, s, true]);
      for (const s of no) expect([p, s, has(like(p), s)]).toEqual([p, s, false]);
    }
    expect(like('*').present).toEqual({ kind: 'all' });
  });

  it('agrees with the matcher on every string of the universe', () => {
    fc.assert(fc.property(pattern, (p) => {
      const a = globAutomaton(p);
      expect(UNIVERSE.filter((s) => accepts(a, s))).toEqual(UNIVERSE.filter((s) => glob(p, s)));
    }), { numRuns: 150 });
  });

  it('has the same automaton for two ways of writing one language', () => {
    expect(globAutomaton('a**?')).toEqual(globAutomaton('a?*'));
    expect(globAutomaton('?*?')).toEqual(globAutomaton('??*'));
    expect(globAutomaton('a*')).not.toEqual(globAutomaton('*a'));
    expect(finiteAutomaton(['b', 'a', 'a'])).toEqual(finiteAutomaton(['a', 'b']));
    expect(complementAutomaton(complementAutomaton(globAutomaton('a*b')))).toEqual(globAutomaton('a*b'));
    // A named character that behaves as any other is not kept.
    expect(productAutomaton(globAutomaton('*a*'), globAutomaton('*'), (x, y) => x || y)).toEqual(constantAutomaton(true));
  });

  it('gives a shortest witness', () => {
    expect(shortestAccepted(globAutomaton('a*b?'))).toBe('aba');
    expect(shortestAccepted(complementAutomaton(globAutomaton('?*')))).toBe('');
    expect(shortestAccepted(constantAutomaton(false))).toBeNull();
    fc.assert(fc.property(pattern, (p) => {
      const w = shortestAccepted(globAutomaton(p)) as string;
      expect(glob(p, w)).toBe(true);
      expect(w.length).toBe(Array.from(p).filter((c) => c !== '*').length);
    }), { numRuns: 100 });
  });
});

describe('operations', () => {
  const values = fc.array(pattern, { minLength: 1, maxLength: 3 });
  const operator = fc.constantFrom('StringLike', 'StringNotLike', 'StringEquals', 'StringNotEquals', 'StringLikeIfExists');
  const holds = (op: string, vs: readonly string[], s: string | null): boolean => {
    if (s === null) return op.includes('Not') || op.endsWith('IfExists');
    const any = vs.some((v) => (op.includes('Like') ? glob(v, s) : v === s));
    return op.includes('Not') ? !any : any;
  };

  it('intersection, union, complement, emptiness, inclusion and equivalence agree with enumeration', () => {
    const short = words('abz', 4);
    let decided = 0;
    fc.assert(fc.property(operator, values, operator, values, (o1, v1, o2, v2) => {
      const f = fragmentOf(atomOf(o1, v1));
      const g = fragmentOf(atomOf(o2, v2));
      const states = [null, ...short];
      const at = (x: Fragment, s: string | null): boolean => (s === null ? x.absent : has(x, s));
      const p = states.map((s) => holds(o1, v1, s));
      const q = states.map((s) => holds(o2, v2, s));
      const [both, either, not] = [intersect(f, g), union(f, g), complement(f)];
      expect(states.map((s) => at(f, s))).toEqual(p);
      expect(states.map((s) => at(both, s))).toEqual(p.map((x, i) => x && q[i]));
      expect(states.map((s) => at(either, s))).toEqual(p.map((x, i) => x || q[i]));
      expect(states.map((s) => at(not, s))).toEqual(p.map((x) => !x));
      // f minus g: a witness of it must be decided so by the oracle; without one, no state of the universe is.
      const w = witness(intersect(f, complement(g)));
      const s = w === null ? undefined : w.kind === 'absent' ? null : w.value;
      if (s === undefined) expect(p.some((x, i) => x && !q[i])).toBe(false);
      else {
        decided++;
        expect([holds(o1, v1, s), holds(o2, v2, s)]).toEqual([true, false]);
      }
      expect(includes(g, f)).toBe(w === null);
      expect(isEmpty(intersect(f, complement(g)))).toBe(w === null);
      expect(equivalent(f, g)).toBe(includes(f, g) && includes(g, f));
      expect(equivalent(union(f, g), complement(intersect(complement(f), complement(g))))).toBe(true);
    }), { numRuns: 150 });
    expect(decided).toBeGreaterThan(0);
  });

  it('decide inclusion and disjointness of patterns', () => {
    expect(includes(like('a*'), like('ab*'))).toBe(true);
    expect(includes(like('ab*'), like('a*'))).toBe(false);
    expect(isEmpty(intersect(like('a*'), like('b*')))).toBe(true);
    expect(equivalent(like(['a*', 'ab*']), like('a*'))).toBe(true);
    expect(witness(intersect(like('a*'), like('*b')))).toEqual({ kind: 'value', value: 'ab' });
    // Every string and no string have one form each, whatever automata they come from.
    expect(union(like('a*'), complement(like('a*'))).present).toEqual({ kind: 'all' });
    expect(intersect(like('a*'), complement(like('a*'))).present).toEqual({ kind: 'none' });
    // So has a set a caller builds from an automaton of its own.
    expect(complementSet({ kind: 'automaton', automaton: constantAutomaton(false) })).toEqual({ kind: 'all' });
    expect(complementSet({ kind: 'automaton', automaton: constantAutomaton(true) })).toEqual({ kind: 'none' });
    // A finite set stays finite when it is cut by a pattern.
    expect(intersect(like(['ab', 'cd']), like('a*')).present).toEqual({ kind: 'finite', values: ['ab'] });
  });

  it('refuse a pattern with an interval family', () => {
    expect(() => intersect(like('a*'), fragmentOf(atomOf('NumericEquals', '1')))).toThrow(FamilyMismatch);
  });
});

describe('ARN patterns', () => {
  it('match each of six components on its own', () => {
    const arn = (v: string | string[]) => fragmentOf(atomOf('ArnLike', v));
    expect(has(arn('arn:aws:iam::*:role/x'), 'arn:aws:iam::1:role/x')).toBe(true);
    expect(has(arn('arn:aws:iam::*:role/*'), 'arn:aws:iam::1:role/a/b')).toBe(true);
    // The same text as a string pattern spans colons; as an ARN pattern it does not.
    expect(has(like('arn:*:*:*:*:x'), 'arn:a:b:c:d:e:x')).toBe(true);
    expect(has(arn('arn:*:*:*:*:x'), 'arn:a:b:c:d:e:x')).toBe(false);
    expect(equivalent(fragmentOf(atomOf('ArnEquals', 'arn:aws:s3:::b?')), arn('arn:aws:s3:::b?'))).toBe(true);
    expect([accepts(globAutomaton('*', true), 'x'), accepts(globAutomaton('*', true), ':'), accepts(globAutomaton('?', true), ':')]).toEqual([true, false, false]);
    // A value without a wildcard beside a pattern stays exact.
    const both = arn(['arn:aws:s3:::b?', 'arn:aws:s3:::long']);
    expect([has(both, 'arn:aws:s3:::long'), has(both, 'arn:aws:s3:::b1'), has(both, 'arn:aws:s3:::lon')]).toEqual([true, true, false]);
  });

  it('agree with the matcher over components', () => {
    const part = fc.string({ unit: fc.constantFrom('a', '*', '?'), maxLength: 2 });
    const value = fc.string({ unit: fc.constantFrom('a', 'b'), maxLength: 2 });
    fc.assert(fc.property(fc.tuple(part, part, part, part, part, part), fc.array(value, { minLength: 5, maxLength: 7 }), (ps, vs) => {
      const p = ps.join(':');
      expect(accepts(globAutomaton(p, true), vs.join(':'))).toBe(arnGlob(p, vs.join(':')));
    }), { numRuns: 300 });
  });
});

describe('budgets', () => {
  it('stop a construction past the number of states, and allow it at the number', () => {
    // The states needed by a chain of literals: its characters, the end and the dead state.
    expect(() => globAutomaton('aaaa', false, 5)).toThrow(AutomatonBudgetExceeded);
    expect(globAutomaton('aaaa', false, 6).accept).toHaveLength(6);
    expect(() => finiteAutomaton(['aaaa'], false, 5)).toThrow(AutomatonBudgetExceeded);
    expect(finiteAutomaton(['aaaa'], false, 6).accept).toHaveLength(6);
    const [a, b] = [globAutomaton('*a?'), globAutomaton('*b?')];
    const size = productAutomaton(a, b, (x, y) => x && y).accept.length;
    expect(() => productAutomaton(a, b, (x, y) => x && y, size - 1)).toThrow(AutomatonBudgetExceeded);
    // `a` and `b` have four reachable pairs of states before minimization: start, after a, after b, neither.
    const pair = (budget: number) => productAutomaton(finiteAutomaton(['a']), finiteAutomaton(['b']), (x, y) => x || y, budget);
    expect(accepts(pair(4), 'b')).toBe(true);
    expect(() => pair(3)).toThrow(AutomatonBudgetExceeded);
    expect(isEmptyAutomaton(a)).toBe(false);
    expect(isUniversalAutomaton(a)).toBe(false);
  });

  it('make the key incomplete, name the budget and leave the other keys alone', () => {
    // `*a` followed by n times `?` needs 2^(n+1) states: n = 11 is the last that fits.
    const at = (n: number) => partitionRequest([extractAtoms({ Statement: { Effect: 'Deny', Condition: { StringLike: { k: `*a${'?'.repeat(n)}` }, StringEquals: { j: 'x' } } } })], {});
    expect(AUTOMATON_STATE_BUDGET).toBe(2 ** 12);
    const past = at(12);
    expect(past.completeness).toBe('incomplete');
    expect(past.keys.map((k) => [k.key, k.status])).toEqual([['j', 'complete'], ['k', 'incomplete']]);
    expect(past.keys[1]).toMatchObject({ budget: 'automaton-states' });
    expect(at(11).completeness).toBe('complete');
  });

  it('bound the automata of one key together, each of them being within its own', () => {
    // The largest pattern and its complement use the whole bound of the key.
    const at = (...patterns: string[]) => partitionRequest([extractAtoms({ Statement: patterns.map((v) => ({ Effect: 'Allow', Condition: { StringLike: { k: v } } })) })], {}).keys[0];
    const far = (n: number): string => `*a${'?'.repeat(n)}`;
    expect(KEY_AUTOMATON_STATE_BUDGET).toBe(2 * AUTOMATON_STATE_BUDGET);
    expect(at(far(11))?.status).toBe('complete');
    // `*a` reads only the last of the characters `far(11)` tracks: every product is within its own bound, the sum is not.
    const product = intersect(like(far(11)), like('*a')).present;
    expect(product.kind === 'automaton' && product.automaton.accept.length <= AUTOMATON_STATE_BUDGET).toBe(true);
    expect(at('*a')?.status).toBe('complete');
    expect(at(far(11), '*a')).toMatchObject({ status: 'incomplete', budget: 'automaton-states' });
  });
});

describe('partitions of keys tested by patterns', () => {
  const policy = (c: Record<string, unknown>) => extractAtoms({ Statement: { Effect: 'Allow', Condition: c } });
  const values = (...vs: string[]): Fragment => ({ absent: false, present: { kind: 'finite', values: vs } });

  it('split the states by the truth of every pattern', () => {
    const p = partitionRequest([policy({ StringLike: { k: 'a*' }, StringNotLike: { k: '*b' } })], {}).keys[0];
    if (p?.status !== 'complete' || p.valued !== 'single') throw new Error('not complete');
    expect(p.regions.map((r) => [r.presence, r.provenance.map(Number).join(''), r.witness.kind === 'value' ? r.witness.value : null]).sort()).toEqual([
      ['absent', '01', null],
      ['present', '00', 'b'],
      ['present', '01', ''],
      ['present', '10', 'ab'],
      ['present', '11', 'a'],
    ]);
    for (const s of UNIVERSE.filter((x) => x.length < 4)) expect(p.regions.filter((r) => has(r.fragment, s)).map((r) => r.provenance)).toEqual([[glob('a*', s), !glob('*b', s)]]);
  });

  it('are unsupported for an ARN pattern unless every state has six components or is absent', () => {
    const e = policy({ ArnLike: { k: 'arn:aws:iam::*:role/x' } });
    const status = (k: KeyContext) => {
      const r = partitionRequest([e], { k }).keys[0];
      return r?.status === 'unsupported' ? r.reasons : r?.status;
    };
    const good = 'arn:aws:iam::1:role/x';
    const long = 'arn:aws:logs:r:1:log-group:g';
    expect(status({ classification: 'U' })).toEqual(['arn-components']);
    expect(status({ classification: 'D', state: { kind: 'value', value: good } })).toBe('complete');
    expect(status({ classification: 'D', state: { kind: 'value', value: long } })).toEqual(['arn-components']);
    expect(status({ classification: 'D', state: { kind: 'absent' } })).toBe('complete');
    expect(status({ classification: 'V', domain: values(good, 'arn:aws:iam::1:role/y') })).toBe('complete');
    expect(status({ classification: 'A', domain: values(good, long) })).toEqual(['arn-components']);
    expect(status({ classification: 'V', domain: { absent: true, present: like('arn:aws:iam::1:*').present } })).toEqual(['arn-components']);
  });

  it('are unsupported for an exact ARN unless every state is an ARN or absent', () => {
    const arn = 'arn:aws:iam::1:role/x';
    const long = 'arn:aws:logs:r:1:log-group:g';
    for (const operator of ['ArnEquals', 'ArnNotEquals', 'ArnLike', 'ArnNotLike']) {
      const status = (k: KeyContext, v = arn) => {
        const r = partitionRequest([policy({ [operator]: { k: v } })], { k }).keys[0];
        return r?.status === 'unsupported' ? r.reasons : r?.status;
      };
      const known = (value: string): KeyContext => ({ classification: 'D', state: { kind: 'value', value } });
      expect(status({ classification: 'U' })).toEqual(['arn-components']);
      expect(status(known('plain'))).toEqual(['arn-components']);
      expect(status(known('a:b:c:d:e:f'))).toEqual(['arn-components']);
      expect(status(known('arn:aws:iam::1'))).toEqual(['arn-components']);
      // Text equality needs no component: the last one of an ARN may hold colons.
      expect(status(known(long))).toBe('complete');
      expect(status(known(long), long)).toBe('complete');
      expect(status({ classification: 'D', state: { kind: 'absent' } })).toBe('complete');
      expect(status({ classification: 'V', domain: values(arn, long) })).toBe('complete');
      expect(status({ classification: 'V', domain: values(arn, 'plain') })).toEqual(['arn-components']);
      expect(status(known(arn), 'plain')).toEqual(['arn-components']);
    }
    expect(DEFAULT_PARTITION_LIMITS.maxRegionsPerKey).toBe(256);
  });
});
