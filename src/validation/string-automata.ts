// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Exact sets of strings described by wildcard patterns (M4b).
 *
 * A pattern of `StringLike` is read as a glob: `*` matches any sequence of
 * characters, the empty one included, and `?` matches one character; there
 * is no escape and matching is case sensitive. A component of an ARN pattern
 * is read the same way except that a wildcard never matches `:`, so each of
 * the six colon-delimited components is matched separately.
 *
 * A set is a complete deterministic automaton over the characters it names
 * and one more symbol standing for every other character. Automata are
 * minimized and numbered canonically, so two automata of the same language
 * over the same named characters are equal. Every construction is bounded by
 * a number of states; past it `AutomatonBudgetExceeded` is thrown and the
 * caller reports the result as incomplete. Nothing is approximated.
 *
 * Characters are Unicode code points. Pure.
 */

/** The largest automaton built by any operation of this version. */
export const AUTOMATON_STATE_BUDGET = 4096;

export class AutomatonBudgetExceeded extends Error {}

/**
 * A complete deterministic automaton with start state 0. `symbols` are the
 * characters named, sorted; column `symbols.length` of `next` is every other
 * character.
 */
export interface Dfa {
  readonly symbols: readonly string[];
  readonly accept: readonly boolean[];
  readonly next: readonly (readonly number[])[];
}

const byCodePoint = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const charsOf = (s: string): string[] => Array.from(s);

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

/** The column of a character in an automaton. */
function columnOf(a: Dfa, c: string): number {
  const i = a.symbols.indexOf(c);
  return i < 0 ? a.symbols.length : i;
}

/** Whether a pattern holds a wildcard. */
export const hasWildcard = (pattern: string): boolean => pattern.includes('*') || pattern.includes('?');

/**
 * The automaton of a glob pattern. With `arn`, a wildcard does not match
 * `:` (a component of an ARN pattern never spans a colon).
 */
export function globAutomaton(pattern: string, arn = false, budget = AUTOMATON_STATE_BUDGET): Dfa {
  const tokens = charsOf(pattern);
  const n = tokens.length;
  const symbols = [...new Set([...tokens.filter((t) => t !== '*' && t !== '?'), ...(arn ? [':'] : [])])].sort(byCodePoint);
  const closure = (positions: Iterable<number>): number[] => {
    const out = new Set<number>();
    const stack = [...positions];
    while (stack.length > 0) {
      const i = stack.pop() as number;
      if (out.has(i)) continue;
      out.add(i);
      if (i < n && tokens[i] === '*') stack.push(i + 1);
    }
    return [...out].sort((x, y) => x - y);
  };
  // `c` null: a character not named by the pattern.
  const step = (set: readonly number[], c: string | null): number[] => {
    const wild = c === null || !(arn && c === ':');
    const out: number[] = [];
    for (const i of set) {
      if (i >= n) continue;
      const t = tokens[i];
      if (t === '*') {
        if (wild) out.push(i);
      } else if (t === '?') {
        if (wild) out.push(i + 1);
      } else if (t === c) out.push(i + 1);
    }
    return closure(out);
  };
  return subsetConstruction(symbols, closure([0]), step, (set) => set.includes(n), budget);
}

function subsetConstruction(symbols: readonly string[], start: readonly number[], step: (set: readonly number[], c: string | null) => number[], accepting: (set: readonly number[]) => boolean, budget: number): Dfa {
  const index = new Map<string, number>();
  const sets: (readonly number[])[] = [];
  const add = (set: readonly number[]): number => {
    const key = set.join(',');
    const known = index.get(key);
    if (known !== undefined) return known;
    if (sets.length >= budget) throw new AutomatonBudgetExceeded(`more than ${String(budget)} states`);
    index.set(key, sets.length);
    sets.push(set);
    return sets.length - 1;
  };
  add(start);
  const next: number[][] = [];
  for (let q = 0; q < sets.length; q++) {
    const set = sets[q] as readonly number[];
    next.push([...symbols.map((c) => add(step(set, c))), add(step(set, null))]);
  }
  return minimize({ symbols, accept: sets.map(accepting), next });
}

/** The automaton of a finite set of strings, or of its complement. */
export function finiteAutomaton(values: readonly string[], complemented = false, budget = AUTOMATON_STATE_BUDGET): Dfa {
  const words = [...new Set(values)].map(charsOf);
  const symbols = [...new Set(words.flat())].sort(byCodePoint);
  // States of the trie: prefixes, then one dead state.
  const prefixes = new Map<string, number>([['', 0]]);
  const ends = new Set<number>();
  const edges = new Map<number, Map<string, number>>([[0, new Map<string, number>()]]);
  for (const w of words) {
    let q = 0;
    let prefix = '';
    for (const c of w) {
      prefix += c;
      let r = prefixes.get(prefix);
      if (r === undefined) {
        if (prefixes.size + 1 >= budget) throw new AutomatonBudgetExceeded(`more than ${String(budget)} states`);
        r = prefixes.size;
        prefixes.set(prefix, r);
        edges.set(r, new Map());
      }
      edges.get(q)?.set(c, r);
      q = r;
    }
    ends.add(q);
  }
  const dead = prefixes.size;
  const next: number[][] = [];
  const accept: boolean[] = [];
  for (let q = 0; q < dead; q++) {
    const e = edges.get(q) ?? new Map<string, number>();
    next.push([...symbols.map((c) => e.get(c) ?? dead), dead]);
    accept.push(ends.has(q) !== complemented);
  }
  next.push([...symbols.map(() => dead), dead]);
  accept.push(complemented);
  return minimize({ symbols, accept, next });
}

/** The automaton of every string, or of none. */
export const constantAutomaton = (all: boolean): Dfa => deepFreeze({ symbols: [], accept: [all], next: [[0]] });

/** The complement of an automaton. */
export const complementAutomaton = (a: Dfa): Dfa => minimize({ symbols: a.symbols, accept: a.accept.map((x) => !x), next: a.next });

/** The product of two automata under a boolean operation on acceptance. */
export function productAutomaton(a: Dfa, b: Dfa, op: (x: boolean, y: boolean) => boolean, budget = AUTOMATON_STATE_BUDGET): Dfa {
  const symbols = [...new Set([...a.symbols, ...b.symbols])].sort(byCodePoint);
  const columns: (readonly [number, number])[] = [...symbols.map((c) => [columnOf(a, c), columnOf(b, c)] as const), [a.symbols.length, b.symbols.length] as const];
  const index = new Map<number, number>();
  const pairs: [number, number][] = [];
  const width = b.accept.length;
  const add = (p: number, q: number): number => {
    const key = p * width + q;
    const known = index.get(key);
    if (known !== undefined) return known;
    if (pairs.length >= budget) throw new AutomatonBudgetExceeded(`more than ${String(budget)} states`);
    index.set(key, pairs.length);
    pairs.push([p, q]);
    return pairs.length - 1;
  };
  add(0, 0);
  const next: number[][] = [];
  for (let s = 0; s < pairs.length; s++) {
    const [p, q] = pairs[s] as [number, number];
    next.push(columns.map(([ca, cb]) => add((a.next[p] as readonly number[])[ca] as number, (b.next[q] as readonly number[])[cb] as number)));
  }
  return minimize({ symbols, accept: pairs.map(([p, q]) => op(a.accept[p] as boolean, b.accept[q] as boolean)), next });
}

/**
 * The minimal automaton of the language of `a`, its states numbered in
 * breadth-first order from the start over the columns in order, and without
 * the named characters that behave as every other character.
 */
function minimize(a: Dfa): Dfa {
  // Reachable states.
  const order: number[] = [0];
  const seen = new Set([0]);
  for (let i = 0; i < order.length; i++) {
    for (const r of a.next[order[i] as number] as readonly number[]) {
      if (seen.has(r)) continue;
      seen.add(r);
      order.push(r);
    }
  }
  // Moore refinement.
  let cls = new Map(order.map((q) => [q, a.accept[q] ? 1 : 0]));
  for (;;) {
    const sig = new Map<string, number>();
    const refined = new Map<number, number>();
    for (const q of order) {
      const key = [cls.get(q), ...(a.next[q] as readonly number[]).map((r) => cls.get(r))].join(',');
      let c = sig.get(key);
      if (c === undefined) {
        c = sig.size;
        sig.set(key, c);
      }
      refined.set(q, c);
    }
    const stable = sig.size === new Set(cls.values()).size;
    cls = refined;
    if (stable) break;
  }
  // Columns that behave as the column of every other character are dropped.
  const other = a.symbols.length;
  const keep = a.symbols.map((_, i) => order.some((q) => cls.get((a.next[q] as readonly number[])[i] as number) !== cls.get((a.next[q] as readonly number[])[other] as number)));
  const symbols = a.symbols.filter((_, i) => keep[i]);
  const columns = [...a.symbols.map((_, i) => i).filter((i) => keep[i]), other];
  // Canonical numbering of the classes.
  const rep = new Map<number, number>();
  for (const q of order) if (!rep.has(cls.get(q) as number)) rep.set(cls.get(q) as number, q);
  const number = new Map<number, number>();
  const queue = [cls.get(0) as number];
  number.set(queue[0] as number, 0);
  for (let i = 0; i < queue.length; i++) {
    const q = rep.get(queue[i] as number) as number;
    for (const col of columns) {
      const c = cls.get((a.next[q] as readonly number[])[col] as number) as number;
      if (number.has(c)) continue;
      number.set(c, number.size);
      queue.push(c);
    }
  }
  const next: number[][] = [];
  const accept: boolean[] = [];
  for (const c of queue) {
    const q = rep.get(c) as number;
    accept.push(a.accept[q] as boolean);
    next.push(columns.map((col) => number.get(cls.get((a.next[q] as readonly number[])[col] as number) as number) as number));
  }
  return deepFreeze({ symbols, accept, next });
}

/** Whether the automaton accepts nothing (a minimal automaton: one rejecting state). */
export const isEmptyAutomaton = (a: Dfa): boolean => !a.accept.some((x) => x);
/** Whether the automaton accepts every string. */
export const isUniversalAutomaton = (a: Dfa): boolean => a.accept.every((x) => x);

/** Whether the automaton accepts a string. */
export function accepts(a: Dfa, s: string): boolean {
  let q = 0;
  for (const c of charsOf(s)) q = (a.next[q] as readonly number[])[columnOf(a, c)] as number;
  return a.accept[q] as boolean;
}

/** Characters tried, in order, for a symbol that stands for every character not named. */
const OTHER = charsOf('abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-_./');

/** A character the automaton does not name. */
function otherCharacter(a: Dfa): string {
  const c = OTHER.find((x) => !a.symbols.includes(x));
  if (c !== undefined) return c;
  for (let p = 0x100; ; p++) {
    const x = String.fromCodePoint(p);
    if (!a.symbols.includes(x)) return x;
  }
}

/** A shortest accepted string, the first in the order of the columns; null when the language is empty. */
export function shortestAccepted(a: Dfa): string | null {
  const labels = [...a.symbols, otherCharacter(a)];
  const parent = new Map<number, [number, string]>();
  const queue = [0];
  const seen = new Set([0]);
  for (let i = 0; i < queue.length; i++) {
    const q = queue[i] as number;
    if (a.accept[q]) {
      let s = '';
      let at = q;
      while (at !== 0 || parent.has(at)) {
        const p = parent.get(at);
        if (p === undefined) break;
        s = p[1] + s;
        at = p[0];
      }
      return s;
    }
    (a.next[q] as readonly number[]).forEach((r, col) => {
      if (!seen.has(r)) {
        seen.add(r);
        parent.set(r, [q, labels[col] as string]);
        queue.push(r);
      }
    });
  }
  return null;
}

/** Strings of exactly six colon-delimited components: the values the ARN operators are documented for. */
export const ARN_DOMAIN: Dfa = globAutomaton('*:*:*:*:*:*', true);
