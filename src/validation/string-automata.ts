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
 * a number of states, and all those of one call by the work they take
 * (`withinWork`); past either `AutomatonBudgetExceeded` is thrown and the
 * caller reports the result as incomplete. Nothing is approximated.
 *
 * Characters are Unicode code points. Pure.
 */
import { AUTOMATON_STATE_BUDGET, AUTOMATON_WORK_BUDGET } from '../domain/index.js';

export { AUTOMATON_STATE_BUDGET, AUTOMATON_WORK_BUDGET };

export class AutomatonBudgetExceeded extends Error {}

/** The work left to the automata of the running call, or null outside of one. */
let left: number | null = null;

/**
 * Runs `f` with a bound on the work of all the automata it builds. The work is
 * counted, never timed, so that every machine stops at the same place. A call
 * within another one takes from what the outer one has left.
 */
export function withinWork<T>(f: () => T, budget = AUTOMATON_WORK_BUDGET): T {
  if (left !== null) return f();
  left = budget;
  try {
    return f();
  } finally {
    left = null;
  }
}

/** Counts entries of tables, or positions of patterns looked at. */
function spend(work: number): void {
  if (left === null) return;
  left -= work;
  if (left < 0) throw new AutomatonBudgetExceeded('more work than the budget');
}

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
    spend((symbols.length + 1) * (set.length + 1));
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
    spend(symbols.length + 1);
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
    spend(columns.length);
    next.push(columns.map(([ca, cb]) => add((a.next[p] as readonly number[])[ca] as number, (b.next[q] as readonly number[])[cb] as number)));
  }
  return minimize({ symbols, accept: pairs.map(([p, q]) => op(a.accept[p] as boolean, b.accept[q] as boolean)), next });
}

/**
 * The class of every state, two states being in one class when no text tells
 * them apart (Hopcroft): `next` has `width` columns for each of the `n`
 * states. The work is the size of the table times a logarithm, where a
 * refinement in rounds takes as many rounds as a pattern has characters.
 */
function classesOf(n: number, width: number, next: Int32Array, accept: readonly boolean[]): Int32Array {
  // For every state and column, the states that lead to it there.
  const add = (counts: Int32Array | number[], i: number, by: number): void => {
    counts[i] = (counts[i] as number) + by;
  };
  const from = new Int32Array(n * width + 1);
  for (let i = 0; i < next.length; i++) add(from, (next[i] as number) * width + (i % width) + 1, 1);
  for (let i = 1; i < from.length; i++) add(from, i, from[i - 1] as number);
  const sources = new Int32Array(n * width);
  const filled = from.slice();
  for (let i = 0; i < next.length; i++) {
    const at = (next[i] as number) * width + (i % width);
    sources[filled[at] as number] = Math.floor(i / width);
    add(filled, at, 1);
  }
  // The states in the order of their classes; those found to lead into the splitter are moved to the front of their class.
  const members = Int32Array.from([...accept.keys()].sort((x, y) => Number(accept[x]) - Number(accept[y])));
  const place = new Int32Array(n);
  members.forEach((q, i) => (place[q] = i));
  const rejecting = accept.filter((x) => !x).length;
  const cls = Int32Array.from(accept, (x) => (x && rejecting > 0 ? 1 : 0));
  const first = rejecting > 0 && rejecting < n ? [0, rejecting] : [0];
  const end = rejecting > 0 && rejecting < n ? [rejecting, n] : [n];
  const found = first.map(() => 0);
  const work = first.flatMap((_, c) => Array.from({ length: width }, (_x, column) => c * width + column));
  while (work.length > 0) {
    const splitter = work.pop() as number;
    const c = Math.floor(splitter / width);
    const into: number[] = [];
    for (let i = first[c] as number; i < (end[c] as number); i++) {
      const at = (members[i] as number) * width + (splitter % width);
      for (let j = from[at] as number; j < (from[at + 1] as number); j++) into.push(sources[j] as number);
    }
    const touched: number[] = [];
    for (const q of into) {
      const d = cls[q] as number;
      if (found[d] === 0) touched.push(d);
      const [i, j] = [place[q] as number, (first[d] as number) + (found[d] as number)];
      const other = members[j] as number;
      [members[i], members[j], place[other], place[q]] = [other, q, i, j];
      add(found, d, 1);
    }
    for (const d of touched) {
      const [start, stop, k] = [first[d] as number, end[d] as number, found[d] as number];
      found[d] = 0;
      if (k === stop - start) continue;
      // The smaller part is the new class: it alone has to be asked again.
      const e = first.length;
      const [low, high] = k <= stop - start - k ? [start, start + k] : [start + k, stop];
      if (low === start) first[d] = high;
      else end[d] = low;
      first.push(low);
      end.push(high);
      found.push(0);
      for (let i = low; i < high; i++) cls[members[i] as number] = e;
      for (let column = 0; column < width; column++) work.push(e * width + column);
    }
  }
  return cls;
}

/**
 * The minimal automaton of the language of `a`, its states numbered in
 * breadth-first order from the start over the columns in order, and without
 * the named characters that behave as every other character.
 */
function minimize(a: Dfa): Dfa {
  const width = a.symbols.length + 1;
  // Reachable states.
  const order: number[] = [0];
  const at = new Map([[0, 0]]);
  for (let i = 0; i < order.length; i++) {
    spend(width);
    for (const r of a.next[order[i] as number] as readonly number[]) {
      if (at.has(r)) continue;
      at.set(r, order.length);
      order.push(r);
    }
  }
  const next = Int32Array.from({ length: order.length * width }, (_, i) => at.get((a.next[order[Math.floor(i / width)] as number] as readonly number[])[i % width] as number) as number);
  const cls = classesOf(order.length, width, next, order.map((q) => a.accept[q] as boolean));
  const classAt = (state: number, column: number): number => cls[next[state * width + column] as number] as number;
  // Columns that behave as the column of every other character are dropped.
  const columns = Array.from({ length: width }, (_, i) => i).filter((c) => c === width - 1 || order.some((_, q) => classAt(q, c) !== classAt(q, width - 1)));
  // Canonical numbering of the classes, each with a state that stands for it.
  const number = new Map([[cls[0] as number, 0]]);
  const queue = [0];
  for (let i = 0; i < queue.length; i++) {
    for (const c of columns) {
      const to = next[(queue[i] as number) * width + c] as number;
      const d = cls[to] as number;
      if (number.has(d)) continue;
      number.set(d, number.size);
      queue.push(to);
    }
  }
  return deepFreeze({
    symbols: columns.slice(0, -1).map((c) => a.symbols[c] as string),
    accept: queue.map((q) => a.accept[order[q] as number] as boolean),
    next: queue.map((q) => columns.map((c) => number.get(classAt(q, c)) as number)),
  });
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
