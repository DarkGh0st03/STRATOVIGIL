// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The fragment algebra of single-key conditions (M4b).
 *
 * A fragment is the set of request states of one context key that satisfy a
 * condition: whether the key may be absent, and the set of its values when it
 * is present. Values are exact:
 *
 * - **strings**: a finite set, the complement of a finite set, or (from
 *   version 0.2.0) the exact automaton of a set described by wildcard
 *   patterns (`string-automata.ts`);
 * - **numbers, dates, booleans, IP addresses**: a union of disjoint closed
 *   intervals of integers within the domain of the family. A decimal is
 *   scaled by 10^30 (at most 30 decimals), a date is epoch milliseconds, a
 *   boolean is 0 or 1, an IPv4 address is its 32-bit value and an IPv6
 *   address is 2^32 plus its 128-bit value. Open bounds become closed ones
 *   on the integer grid, so emptiness is exact.
 *
 * Intersection, union, complement, emptiness and inclusion are exact on this
 * representation. Combining two families is refused. Nothing here evaluates
 * a policy: an atom becomes a fragment by the documented operator semantics
 * (an absent key fails an ordinary operator and satisfies a negated one;
 * `IfExists` is satisfied by an absent key; `Null` tests presence).
 */
import { parseIpv6, parseIsoDate, type Atom } from './atoms.js';
import { accepts, complementAutomaton, constantAutomaton, finiteAutomaton, globAutomaton, hasWildcard, isEmptyAutomaton, isUniversalAutomaton, productAutomaton, shortestAccepted, type Dfa } from './string-automata.js';

export const FRAGMENT_ALGEBRA_VERSION = '0.2.0';

export type IntervalFamily = 'numeric' | 'date' | 'bool' | 'ip';
export type Interval = readonly [bigint, bigint];

export type ValueSet =
  | { readonly kind: 'all' }
  | { readonly kind: 'none' }
  | { readonly kind: 'finite'; readonly values: readonly string[] }
  | { readonly kind: 'cofinite'; readonly excluded: readonly string[] }
  | { readonly kind: 'automaton'; readonly automaton: Dfa }
  | { readonly kind: 'intervals'; readonly family: IntervalFamily; readonly parts: readonly Interval[] };

export interface Fragment {
  readonly absent: boolean;
  readonly present: ValueSet;
}

export type RequestValue = { readonly kind: 'absent' } | { readonly kind: 'value'; readonly value: string };

export class FamilyMismatch extends Error {}

const SCALE = 10n ** 30n;
const NUM_MAX = 10n ** 31n * SCALE;
/** The range of ECMAScript dates, in milliseconds. */
const DATE_MAX = 8_640_000_000_000_000n;
const V6_BASE = 2n ** 32n;

/** The domain of an interval family. */
export const DOMAIN: Readonly<Record<IntervalFamily, Interval>> = Object.freeze({
  numeric: [-NUM_MAX, NUM_MAX],
  date: [-DATE_MAX, DATE_MAX],
  bool: [0n, 1n],
  ip: [0n, V6_BASE + 2n ** 128n - 1n],
});

const sortedUnique = (xs: Iterable<string>): string[] => [...new Set(xs)].sort();
const ALL: ValueSet = Object.freeze({ kind: 'all' });
const NONE: ValueSet = Object.freeze({ kind: 'none' });

/** Disjoint, sorted, merged (adjacent intervals joined) and clipped to the domain. */
function normalizeParts(family: IntervalFamily, parts: readonly Interval[]): Interval[] {
  const [lo, hi] = DOMAIN[family];
  const clipped = parts.map(([a, b]): Interval => [a < lo ? lo : a, b > hi ? hi : b]).filter(([a, b]) => a <= b);
  clipped.sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0));
  const out: [bigint, bigint][] = [];
  for (const [a, b] of clipped) {
    const last = out[out.length - 1];
    if (last !== undefined && a <= last[1] + 1n) last[1] = b > last[1] ? b : last[1];
    else out.push([a, b]);
  }
  return out;
}

function intervals(family: IntervalFamily, parts: readonly Interval[]): ValueSet {
  const p = normalizeParts(family, parts);
  if (p.length === 0) return NONE;
  const [lo, hi] = DOMAIN[family];
  if (p.length === 1 && p[0]?.[0] === lo && p[0][1] === hi) return ALL;
  return { kind: 'intervals', family, parts: p };
}

function familyOf(s: ValueSet): 'string' | IntervalFamily | null {
  return s.kind === 'finite' || s.kind === 'cofinite' || s.kind === 'automaton' ? 'string' : s.kind === 'intervals' ? s.family : null;
}

function partsOf(s: ValueSet, family: IntervalFamily): readonly Interval[] {
  return s.kind === 'all' ? [DOMAIN[family]] : s.kind === 'none' ? [] : s.kind === 'intervals' ? s.parts : [];
}

function checkFamilies(a: ValueSet, b: ValueSet): 'string' | IntervalFamily | null {
  const fa = familyOf(a);
  const fb = familyOf(b);
  if (fa !== null && fb !== null && fa !== fb) throw new FamilyMismatch(`${fa} and ${fb}`);
  return fa ?? fb;
}

export function complementSet(s: ValueSet): ValueSet {
  switch (s.kind) {
    case 'all':
      return NONE;
    case 'none':
      return ALL;
    case 'finite':
      return s.values.length === 0 ? ALL : { kind: 'cofinite', excluded: s.values };
    case 'cofinite':
      return s.excluded.length === 0 ? NONE : { kind: 'finite', values: s.excluded };
    case 'automaton':
      return automatonSet(complementAutomaton(s.automaton));
    case 'intervals': {
      const [lo, hi] = DOMAIN[s.family];
      const out: Interval[] = [];
      let next = lo;
      for (const [a, b] of s.parts) {
        if (a > next) out.push([next, a - 1n]);
        next = b + 1n;
      }
      if (next <= hi) out.push([next, hi]);
      return intervals(s.family, out);
    }
  }
}

export function intersectSets(a: ValueSet, b: ValueSet): ValueSet {
  const family = checkFamilies(a, b);
  if (a.kind === 'none' || b.kind === 'none') return NONE;
  if (a.kind === 'all') return b;
  if (b.kind === 'all') return a;
  if (family === 'string') {
    if (a.kind === 'finite') return finiteOf(a.values.filter((v) => containsValue(b, v)));
    if (b.kind === 'finite') return finiteOf(b.values.filter((v) => containsValue(a, v)));
    if (a.kind === 'automaton' || b.kind === 'automaton') return automatonSet(productAutomaton(automatonOf(a), automatonOf(b), (x, y) => x && y));
    if (a.kind === 'cofinite' && b.kind === 'cofinite') return { kind: 'cofinite', excluded: sortedUnique([...a.excluded, ...b.excluded]) };
  }
  const f = family as IntervalFamily;
  const out: Interval[] = [];
  for (const [a0, a1] of partsOf(a, f)) for (const [b0, b1] of partsOf(b, f)) {
    const lo = a0 > b0 ? a0 : b0;
    const hi = a1 < b1 ? a1 : b1;
    if (lo <= hi) out.push([lo, hi]);
  }
  return intervals(f, out);
}

export const unionSets = (a: ValueSet, b: ValueSet): ValueSet => complementSet(intersectSets(complementSet(a), complementSet(b)));

function finiteOf(values: readonly string[]): ValueSet {
  return values.length === 0 ? NONE : { kind: 'finite', values: sortedUnique(values) };
}

/** The automaton of a string set. */
function automatonOf(s: ValueSet): Dfa {
  switch (s.kind) {
    case 'all':
      return constantAutomaton(true);
    case 'none':
      return constantAutomaton(false);
    case 'finite':
      return finiteAutomaton(s.values);
    case 'cofinite':
      return finiteAutomaton(s.excluded, true);
    case 'automaton':
      return s.automaton;
    case 'intervals':
      throw new FamilyMismatch(`string and ${s.family}`);
  }
}

/** A string set of an automaton: `none` and `all` when it accepts nothing or everything. */
function automatonSet(a: Dfa): ValueSet {
  if (isEmptyAutomaton(a)) return NONE;
  if (isUniversalAutomaton(a)) return ALL;
  return { kind: 'automaton', automaton: a };
}

/** Whether a string set holds a string. */
function containsValue(s: ValueSet, v: string): boolean {
  switch (s.kind) {
    case 'all':
      return true;
    case 'none':
      return false;
    case 'finite':
      return s.values.includes(v);
    case 'cofinite':
      return !s.excluded.includes(v);
    case 'automaton':
      return accepts(s.automaton, v);
    case 'intervals':
      return false;
  }
}

/**
 * The set of strings matched by the values of a pattern operator: values
 * without a wildcard are exact strings; with one, a glob (`StringLike`) or a
 * glob per ARN component (`Arn*`: a wildcard never matches `:`).
 */
function patternSet(values: readonly string[], arn: boolean): ValueSet {
  const exact = values.filter((v) => !hasWildcard(v));
  let set = finiteOf(exact);
  for (const v of values.filter(hasWildcard)) set = unionSets(set, automatonSet(globAutomaton(v, arn)));
  return set;
}

export const isEmptySet = (s: ValueSet): boolean => s.kind === 'none';

// Fragments ------------------------------------------------------------------

export const complement = (f: Fragment): Fragment => ({ absent: !f.absent, present: complementSet(f.present) });
export const intersect = (a: Fragment, b: Fragment): Fragment => ({ absent: a.absent && b.absent, present: intersectSets(a.present, b.present) });
export const union = (a: Fragment, b: Fragment): Fragment => ({ absent: a.absent || b.absent, present: unionSets(a.present, b.present) });
export const isEmpty = (f: Fragment): boolean => !f.absent && isEmptySet(f.present);
/** Whether every state of `a` is a state of `b`. */
export const includes = (b: Fragment, a: Fragment): boolean => isEmpty(intersect(a, complement(b)));
export const equivalent = (a: Fragment, b: Fragment): boolean => includes(a, b) && includes(b, a);
export const EVERYTHING: Fragment = Object.freeze({ absent: true, present: ALL });
export const NOTHING: Fragment = Object.freeze({ absent: false, present: NONE });

// Values ---------------------------------------------------------------------

/** The scaled integer of a decimal string (at most 30 decimals), or null. */
export function scaledDecimal(v: string): bigint | null {
  const m = /^(-?)(\d{1,31})(?:\.(\d{1,30}))?$/u.exec(v);
  if (m === null) return null;
  const n = BigInt(m[2] ?? '0') * SCALE + BigInt((m[3] ?? '').padEnd(30, '0') || '0');
  return m[1] === '-' ? -n : n;
}

function ipv4(a: string): bigint | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/u.exec(a);
  if (m === null) return null;
  const parts = m.slice(1, 5).map(Number);
  if (parts.some((x) => x > 255)) return null;
  return parts.reduce((acc, x) => (acc << 8n) | BigInt(x), 0n);
}

/** The interval of a CIDR block or an address. */
export function cidrInterval(v: string): Interval | null {
  const [addr = '', p] = v.split('/');
  const v4 = ipv4(addr);
  const bits = v4 === null ? 128 : 32;
  const value = v4 ?? parseIpv6(addr);
  const prefix = p === undefined ? bits : Number(p);
  if (value === null || !Number.isInteger(prefix) || prefix < 0 || prefix > bits) return null;
  const size = 1n << BigInt(bits - prefix);
  const start = (value / size) * size;
  const base = v4 === null ? V6_BASE : 0n;
  return [base + start, base + start + size - 1n];
}

/** The integer of a request value of an interval family, or null when it is not of the family. */
export function pointOf(family: IntervalFamily, v: string): bigint | null {
  switch (family) {
    case 'numeric':
      return scaledDecimal(v);
    case 'date': {
      const t = parseIsoDate(v);
      return t === null ? null : BigInt(t);
    }
    case 'bool':
      return v === 'true' ? 1n : v === 'false' ? 0n : null;
    case 'ip': {
      if (v.includes('/')) return null;
      const r = cidrInterval(v);
      return r === null ? null : r[0];
    }
  }
}

/** Whether a set holds a value of its family. */
export const setContains = (s: ValueSet, value: string): boolean => contains({ absent: false, present: s }, { kind: 'value', value });

/** Whether a fragment holds a request state. A value that is not of the family of an interval set is not held. */
export function contains(f: Fragment, r: RequestValue): boolean {
  if (r.kind === 'absent') return f.absent;
  const s = f.present;
  switch (s.kind) {
    case 'all':
      return true;
    case 'none':
      return false;
    case 'finite':
      return s.values.includes(r.value);
    case 'cofinite':
      return !s.excluded.includes(r.value);
    case 'automaton':
      return accepts(s.automaton, r.value);
    case 'intervals': {
      const p = pointOf(s.family, r.value);
      return p !== null && s.parts.some(([a, b]) => a <= p && p <= b);
    }
  }
}

// Atoms ----------------------------------------------------------------------

/** The interval set of one value of a comparison operator. */
function comparison(base: string, family: IntervalFamily, value: string): Interval[] {
  if (family === 'ip') {
    const r = cidrInterval(value);
    return r === null ? [] : [r];
  }
  // Date values are already epoch milliseconds (see the atom extraction).
  const p = family === 'date' ? BigInt(value) : pointOf(family, value);
  if (p === null) return [];
  const [lo, hi] = DOMAIN[family];
  if (base.endsWith('LessThan')) return [[lo, p - 1n]];
  if (base.endsWith('LessThanEquals')) return [[lo, p]];
  if (base.endsWith('GreaterThan')) return [[p + 1n, hi]];
  if (base.endsWith('GreaterThanEquals')) return [[p, hi]];
  return [[p, p]];
}

/** The values that satisfy the operator of an atom one by one, whatever its set operator. */
export const elementSet = (atom: Atom): ValueSet => fragmentOf({ ...atom, quantifier: null }).present;

/** The fragment of an atom: the request states of its key that satisfy it. An atom with a set operator tests sets, not single states, and has none. */
export function fragmentOf(atom: Atom): Fragment {
  if (atom.quantifier !== null) throw new FamilyMismatch('an atom with a set operator has no fragment of single states');
  if (atom.family === 'null') return atom.values[0] === 'true' ? { absent: true, present: NONE } : { absent: false, present: ALL };
  let matched: ValueSet;
  if (atom.family === 'string') matched = /Like$|^Arn/u.test(atom.base) && atom.values.some(hasWildcard) ? patternSet(atom.values, atom.base.startsWith('Arn')) : finiteOf(atom.values);
  else {
    const family = atom.family;
    matched = intervals(family, atom.values.flatMap((v) => comparison(atom.base, family, v)));
  }
  const present = atom.negated ? complementSet(matched) : matched;
  return { absent: atom.negated || atom.ifExists, present };
}

// Witnesses ------------------------------------------------------------------

function textOf(family: IntervalFamily, p: bigint): string {
  switch (family) {
    case 'numeric': {
      const neg = p < 0n;
      const a = neg ? -p : p;
      const frac = (a % SCALE).toString().padStart(30, '0').replace(/0+$/u, '');
      return `${neg ? '-' : ''}${(a / SCALE).toString()}${frac === '' ? '' : `.${frac}`}`;
    }
    case 'date':
      return new Date(Number(p)).toISOString();
    case 'bool':
      return p === 1n ? 'true' : 'false';
    case 'ip': {
      if (p < V6_BASE) return [24n, 16n, 8n, 0n].map((s) => ((p >> s) & 255n).toString()).join('.');
      const v = p - V6_BASE;
      return Array.from({ length: 8 }, (_, i) => ((v >> BigInt(112 - 16 * i)) & 0xffffn).toString(16)).join(':');
    }
  }
}

/**
 * A request state the fragment holds, or null when it is empty. `family`
 * names the family of a set that is `all`; strings by default.
 */
export function witness(f: Fragment, family: 'string' | IntervalFamily = 'string'): RequestValue | null {
  const s = f.present;
  switch (s.kind) {
    case 'none':
      return f.absent ? { kind: 'absent' } : null;
    case 'finite':
      return { kind: 'value', value: s.values[0] ?? '' };
    case 'cofinite': {
      let n = 0;
      while (s.excluded.includes(`w${String(n)}`)) n++;
      return { kind: 'value', value: `w${String(n)}` };
    }
    case 'automaton':
      return { kind: 'value', value: shortestAccepted(s.automaton) ?? '' };
    case 'intervals': {
      // The point of the first interval closest to zero.
      const [lo, hi] = s.parts[0] ?? [0n, 0n];
      return { kind: 'value', value: textOf(s.family, lo > 0n ? lo : hi < 0n ? hi : 0n) };
    }
    case 'all':
      return { kind: 'value', value: family === 'string' ? 'w0' : textOf(family, 0n) };
  }
}
