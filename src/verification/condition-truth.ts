// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Truth of conditions on states, and the truth vectors that some possible
 * state has (M4c; MC4, MC5).
 *
 * The engine splits the states of a key by intersecting sets. Here no set is
 * represented. For a finite list each value is evaluated. For all numbers,
 * instants or addresses the boundaries of the tests are put in order and one
 * point of each elementary segment is evaluated: no test changes its truth
 * inside one. For all texts the patterns are read one character at a time:
 * what is left to match of every pattern after a prefix (its derivatives)
 * determines the truth of every test on the prefix and on all that follows,
 * so the derivatives reached from the empty text give every truth vector.
 * Sets of values are read by joining the vectors of single values until
 * nothing new appears.
 *
 * Exact within the declared grid of the profile, and bounded: past a bound
 * the answer is that there is none. Pure.
 */
import { componentsOf, isArn, readPoint, type ConditionTest, type PatternUnit, type Point, type TestType } from './condition-reading.js';

export const TRUTH_LIMITS = Object.freeze({
  /** Distinct residuals of the patterns of one key. */
  maxResiduals: 20_000,
  /** Character steps taken over them, counted by residual position. */
  maxSteps: 20_000_000,
  /** Truth vectors of one key. */
  maxVectors: 4096,
  /** Joins of vectors of sets of values. */
  maxJoins: 1_000_000,
});

/** Why the truth vectors of a key are not given. */
export type Undecided = 'mixed-types' | 'value-type' | 'arn-components' | 'valuedness' | 'empty-set-presence' | 'bound';

/** Truth values of the tests of a key, one text of `0` and `1`. */
export type Vector = string;

// Derivatives of patterns -------------------------------------------------------------

/** Positions of a pattern reached without reading anything: a run may be left at once. */
function reach(pattern: readonly PatternUnit[], from: readonly number[]): number[] {
  const out = new Set<number>();
  for (const start of from) {
    for (let i = start; !out.has(i); i++) {
      out.add(i);
      if (pattern[i]?.unit !== 'run') break;
    }
  }
  return [...out].sort((a, b) => a - b);
}

/** What is left of a pattern after one character; `null` is a character no pattern names. */
function derive(pattern: readonly PatternUnit[], left: readonly number[], char: string | null): number[] {
  const next: number[] = [];
  for (const i of left) {
    const u = pattern[i];
    if (u === undefined) continue;
    if (u.unit === 'char') {
      if (u.char === char) next.push(i + 1);
    } else next.push(u.unit === 'run' ? i : i + 1);
  }
  return reach(pattern, next);
}

/** Whether a pattern matches a text: a run takes as little as it can, and only the last one is ever tried again, one character longer. */
function matches(pattern: readonly PatternUnit[], text: string): boolean {
  const chars = Array.from(text);
  let [i, at, run, from] = [0, 0, -1, 0];
  while (at < chars.length) {
    const u = pattern[i];
    if (u?.unit === 'run') {
      [run, from] = [i, at];
      i += 1;
    } else if (u?.unit === 'one' || (u?.unit === 'char' && u.char === chars[at])) {
      i += 1;
      at += 1;
    } else if (run >= 0) {
      from += 1;
      [i, at] = [run + 1, from];
    } else return false;
  }
  while (pattern[i]?.unit === 'run') i += 1;
  return i === pattern.length;
}

// Truth on one state ---------------------------------------------------------------------

function related(t: ConditionTest, p: Point): boolean {
  return t.spans.some((s) => {
    if (s.line !== p.line) return false;
    switch (t.relation) {
      case 'eq':
        return s.from <= p.at && p.at <= s.to;
      case 'lt':
        return p.at < s.from;
      case 'le':
        return p.at <= s.from;
      case 'gt':
        return p.at > s.to;
      case 'ge':
        return p.at >= s.to;
    }
  });
}

/** Whether one present value satisfies a test, read without its set operator; null when it is not of the type of the test. */
export function valueHolds(t: ConditionTest, value: string): boolean | null {
  if (t.type === 'presence') return !t.wantsAbsent;
  if (t.type === 'text') {
    if (t.sixComponents && componentsOf(value) !== 6) return null;
    if (t.anArn && !isArn(value)) return null;
    return t.patterns.some((p) => matches(p, value)) !== t.negated;
  }
  const p = readPoint(t.type, value);
  return p === null ? null : related(t, p) !== t.negated;
}

/** Whether an absent key satisfies a test. */
export function absentHolds(t: ConditionTest): boolean {
  if (t.type === 'presence') return t.wantsAbsent;
  if (t.quantifier !== null) return t.quantifier === 'all';
  return t.negated || t.ifExists;
}

/** Whether a set of values satisfies a test with a set operator, or a presence test on a non-empty set; null when it is not decided. */
export function setHolds(t: ConditionTest, values: readonly string[]): boolean | null {
  if (t.type === 'presence') return values.length === 0 ? null : !t.wantsAbsent;
  if (t.quantifier === null) return null;
  const each = values.map((v) => valueHolds(t, v));
  if (each.includes(null)) return null;
  return t.quantifier === 'all' ? !each.includes(false) : each.includes(true);
}

const bits = (truths: readonly boolean[]): Vector => truths.map((b) => (b ? '1' : '0')).join('');

/** The truth vector of a list of truth values, or null when one is undecided. */
export function vectorOf(truths: readonly (boolean | null)[]): Vector | null {
  return truths.includes(null) ? null : bits(truths as readonly boolean[]);
}

// Vectors of all present values --------------------------------------------------------------

function typeOf(tests: readonly ConditionTest[]): TestType | null | 'mixed' {
  const types = new Set(tests.map((t) => t.type).filter((t) => t !== 'presence'));
  return types.size > 1 ? 'mixed' : ([...types][0] ?? null);
}

/** The lines of the grid a type ranges over, with their first and last point (the domains of the profile). */
const LINES: Readonly<Record<Exclude<TestType, 'text' | 'presence'>, readonly (readonly [Point['line'], bigint, bigint])[]>> = {
  number: [['number', -(10n ** 61n), 10n ** 61n]],
  instant: [['instant', -8_640_000_000_000_000n, 8_640_000_000_000_000n]],
  truth: [['truth', 0n, 1n]],
  address: [
    ['v4', 0n, 2n ** 32n - 1n],
    ['v6', 0n, 2n ** 128n - 1n],
  ],
};

function orderedVectors(tests: readonly ConditionTest[], type: Exclude<TestType, 'text' | 'presence'>): Set<Vector> {
  const out = new Set<Vector>();
  for (const [line, first, last] of LINES[type]) {
    // Where a test may change its truth: at a value, and just after it.
    const starts = new Set<bigint>([first]);
    for (const t of tests) for (const s of t.spans) if (s.line === line) for (const b of [s.from, s.from + 1n, s.to, s.to + 1n]) if (b > first && b <= last) starts.add(b);
    for (const at of starts) out.add(bits(tests.map((t) => (t.type === 'presence' ? !t.wantsAbsent : related(t, { line, at }) !== t.negated))));
  }
  return out;
}

function textVectors(tests: readonly ConditionTest[]): Set<Vector> | null {
  const patterns: { readonly test: number; readonly units: readonly PatternUnit[] }[] = [];
  tests.forEach((t, test) => {
    for (const units of t.patterns) patterns.push({ test, units });
  });
  const named = new Set<string>();
  for (const p of patterns) for (const u of p.units) if (u.unit === 'char') named.add(u.char);
  const alphabet: (string | null)[] = [...named, null];

  // A residual: for every pattern that can still match, the positions left.
  type Residual = readonly (readonly [number, readonly number[]])[];
  const nameOf = (r: Residual): string => r.map(([p, left]) => `${String(p)}:${left.join(',')}`).join(';');
  const start: Residual = patterns.map((p, i) => [i, reach(p.units, [0])] as const);
  const seen = new Set<string>([nameOf(start)]);
  const queue: Residual[] = [start];
  const out = new Set<Vector>();
  let steps = 0;
  for (let q = 0; q < queue.length; q++) {
    const residual = queue[q] as Residual;
    const matched = new Set<number>();
    for (const [p, left] of residual) {
      const pattern = patterns[p];
      if (pattern !== undefined && left.includes(pattern.units.length)) matched.add(pattern.test);
    }
    out.add(bits(tests.map((t, i) => (t.type === 'presence' ? !t.wantsAbsent : matched.has(i) !== t.negated))));
    if (out.size > TRUTH_LIMITS.maxVectors) return null;
    for (const c of alphabet) {
      const next: (readonly [number, readonly number[]])[] = [];
      for (const [p, left] of residual) {
        steps += left.length;
        const after = derive(patterns[p]?.units ?? [], left, c);
        if (after.length > 0) next.push([p, after]);
      }
      if (steps > TRUTH_LIMITS.maxSteps) return null;
      const name = nameOf(next);
      if (seen.has(name)) continue;
      if (seen.size >= TRUTH_LIMITS.maxResiduals) return null;
      seen.add(name);
      queue.push(next);
    }
  }
  return out;
}

export type Vectors = { readonly ok: true; readonly vectors: ReadonlySet<Vector> } | { readonly ok: false; readonly why: Undecided };

/** The vectors some present value has; `values` is a list or every value of the type. Set operators are not read here. */
export function presentVectors(tests: readonly ConditionTest[], values: 'any' | readonly string[]): Vectors {
  const type = typeOf(tests);
  if (type === 'mixed') return { ok: false, why: 'mixed-types' };
  if (values !== 'any') {
    const vectors = new Set<Vector>();
    for (const v of values) {
      const vector = vectorOf(tests.map((t) => valueHolds(t, v)));
      if (vector === null) return { ok: false, why: type === 'text' ? 'arn-components' : 'value-type' };
      vectors.add(vector);
    }
    return { ok: true, vectors };
  }
  if (tests.some((t) => t.sixComponents || t.anArn)) return { ok: false, why: 'arn-components' };
  if (type === null || type === 'text' || type === 'presence') {
    const vectors = textVectors(tests);
    return vectors === null ? { ok: false, why: 'bound' } : { ok: true, vectors };
  }
  const vectors = orderedVectors(tests, type);
  return vectors.size > TRUTH_LIMITS.maxVectors ? { ok: false, why: 'bound' } : { ok: true, vectors };
}

/** The vectors some non-empty set of values has: those of single values, joined until nothing new appears. */
export function setVectors(tests: readonly ConditionTest[], values: 'any' | readonly string[]): Vectors {
  const single = presentVectors(tests, values);
  if (!single.ok) return single;
  const every = tests.map((t) => t.quantifier === 'all' || t.type === 'presence');
  const join = (a: Vector, b: Vector): Vector => every.map((all, i) => ((all ? a[i] === '1' && b[i] === '1' : a[i] === '1' || b[i] === '1') ? '1' : '0')).join('');
  const out = new Set(single.vectors);
  const queue = [...out];
  let joins = 0;
  for (let q = 0; q < queue.length; q++) {
    for (const s of single.vectors) {
      joins += 1;
      if (joins > TRUTH_LIMITS.maxJoins) return { ok: false, why: 'bound' };
      const v = join(queue[q] as Vector, s);
      if (out.has(v)) continue;
      if (out.size >= TRUTH_LIMITS.maxVectors) return { ok: false, why: 'bound' };
      out.add(v);
      queue.push(v);
    }
  }
  return { ok: true, vectors: out };
}
