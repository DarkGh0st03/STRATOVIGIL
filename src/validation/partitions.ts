// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Partitions of the context keys of one request (M4b).
 *
 * For every key that the atoms of a set of policies test, the states the key
 * may take at the request are split into regions: each region is the set of
 * states on which every atom of the key has one fixed truth value. Absence is
 * its own region. The regions of a key are disjoint and cover the states the
 * key may take; each carries its provenance (the truth value of every atom)
 * and a witness state.
 *
 * What the key may take comes from its classification at the request:
 * `D` a known state (one value, or known absent), `A` a domain of choices,
 * `V` a domain the environment picks from, `U` anything. Only `A` regions are
 * `selectable`; nothing is chosen here.
 *
 * A key the caller gives as multivalued is split into regions of sets
 * instead (`multivalued.ts`): absent, empty, and sets of values.
 *
 * Completeness is tripartite, per key and for the request:
 * - `unsupported` when a construct on the key is outside the fragment, or its
 *   atoms mix families;
 * - `incomplete` when a budget stops the enumeration, or the automata of
 *   wildcard patterns exceed their number of states, one by one or together
 *   for the key (the regions are then not listed, and the result says which
 *   budget);
 * - a key tested by an ARN pattern is `unsupported` (`arn-components`) unless
 *   every state it may take is absent or has six colon-delimited components,
 *   and one tested by an exact ARN unless every state is absent or an ARN
 *   (version 0.4.0);
 * - `complete` otherwise.
 * An incomplete or unsupported key is never read as a region that does not
 * exist. Nothing here evaluates a policy or decides a request.
 */
import { normalizeKey, type Atom, type AtomExtraction } from './atoms.js';
import { EVERYTHING, FamilyMismatch, complement, contains, fragmentOf, intersect, isEmpty, pointOf, unionSets, witness, type Fragment, type IntervalFamily, type RequestValue, type ValueSet } from './fragment-algebra.js';
import { MAX_SET_SIZE, splitSets, type SetRegion, type SetStates, type SetValue } from './multivalued.js';
import { ARN_DOMAIN, AutomatonBudgetExceeded, globAutomaton, hasWildcard } from './string-automata.js';

export const PARTITION_VERSION = '0.4.0';

/** The states of all automata kept while one key is split: a bound on the work, since each automaton has its own. */
export const KEY_AUTOMATON_STATE_BUDGET = 8192;

/** The present values of six colon-delimited components, and absence: the states ARN patterns are documented for. */
/** Absent, or a text that is an ARN: `arn:` and at least six components, the last of which may hold colons. */
const ARN_TEXTS: Fragment = Object.freeze({ absent: true, present: Object.freeze({ kind: 'automaton', automaton: globAutomaton('arn:*:*:*:*:*') }) });
const ARN_STATES: Fragment = Object.freeze({ absent: true, present: Object.freeze({ kind: 'automaton', automaton: ARN_DOMAIN }) });

export type KeyClassification = 'D' | 'A' | 'V' | 'U';

/** What the request context says of one single-valued key: the known state (D), the domain (A, V), or nothing (U). */
export type SingleKeyContext = { readonly valued?: 'single'; readonly classification: 'D'; readonly state: RequestValue } | { readonly valued?: 'single'; readonly classification: 'A' | 'V'; readonly domain: Fragment } | { readonly valued?: 'single'; readonly classification: 'U' };
/** What it says of a multivalued key: a known set, the values its elements may have and whether it may be absent or empty, or nothing. */
export type MultiKeyContext =
  | { readonly valued: 'multi'; readonly classification: 'D'; readonly state: SetValue }
  | { readonly valued: 'multi'; readonly classification: 'A' | 'V'; readonly absent: boolean; readonly empty: boolean; readonly elements: ValueSet }
  | { readonly valued: 'multi'; readonly classification: 'U' };
/** Only the caller can say that a key is multivalued; a key it does not say so of is single-valued. */
export type KeyContext = SingleKeyContext | MultiKeyContext;

export interface PartitionLimits {
  /** Atoms of one key: the cells are 2^n. */
  readonly maxAtomsPerKey: number;
  readonly maxRegionsPerKey: number;
  readonly maxKeys: number;
}

export const DEFAULT_PARTITION_LIMITS: PartitionLimits = Object.freeze({ maxAtomsPerKey: 12, maxRegionsPerKey: 256, maxKeys: 64 });

export interface Region {
  readonly presence: 'absent' | 'present';
  readonly fragment: Fragment;
  /** The truth value of every atom of the key on this region, in the order of `atoms`. */
  readonly provenance: readonly boolean[];
  readonly witness: RequestValue;
  readonly selectable: boolean;
}

export type KeyPartition =
  | { readonly key: string; readonly status: 'complete'; readonly valued: 'single'; readonly classification: KeyClassification; readonly atoms: readonly string[]; readonly regions: readonly Region[] }
  | { readonly key: string; readonly status: 'complete'; readonly valued: 'multi'; readonly classification: KeyClassification; readonly atoms: readonly string[]; readonly cells: readonly ValueSet[]; readonly regions: readonly SetRegion[] }
  | { readonly key: string; readonly status: 'incomplete'; readonly classification: KeyClassification; readonly atoms: readonly string[]; readonly budget: 'atoms-per-key' | 'regions-per-key' | 'keys' | 'automaton-states' | 'element-cells' | 'set-size' }
  | { readonly key: string; readonly status: 'unsupported'; readonly classification: KeyClassification; readonly atoms: readonly string[]; readonly reasons: readonly string[] };

export interface RequestPartition {
  readonly version: typeof PARTITION_VERSION;
  readonly keys: readonly KeyPartition[];
  readonly completeness: 'complete' | 'incomplete' | 'unsupported';
  /** Constructs outside the fragment that name no key (a malformed statement or condition block). */
  readonly unattributed: readonly string[];
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

const familyOfAtoms = (atoms: readonly Atom[]): 'string' | IntervalFamily | null => {
  const f = atoms.find((a) => a.family !== 'null')?.family;
  return f === undefined || f === 'null' ? null : f;
};

/** The states a key may take at the request; null when a known value is not of the family of the atoms. */
function statesOf(ctx: SingleKeyContext, family: 'string' | IntervalFamily): Fragment | null {
  switch (ctx.classification) {
    case 'U':
      return EVERYTHING;
    case 'A':
    case 'V':
      return ctx.domain;
    case 'D':
      if (ctx.state.kind === 'absent') return { absent: true, present: { kind: 'none' } };
      if (family === 'string') return { absent: false, present: { kind: 'finite', values: [ctx.state.value] } };
      {
        const p = pointOf(family, ctx.state.value);
        return p === null ? null : { absent: false, present: { kind: 'intervals', family, parts: [[p, p]] } };
      }
  }
}

const isArnAtom = (a: Atom): boolean => a.base.startsWith('Arn');
/** Whether some state is one the ARN atoms of the key say nothing of: six components for a pattern, an ARN for an exact value. */
const outsideArns = (atoms: readonly Atom[], states: Fragment): boolean =>
  (atoms.some((a) => isArnAtom(a) && a.values.some(hasWildcard)) && !isEmpty(intersect(states, complement(ARN_STATES)))) || (atoms.some((a) => isArnAtom(a) && !a.values.some(hasWildcard)) && !isEmpty(intersect(states, complement(ARN_TEXTS))));

/** The states of a multivalued key; null when a known value is not of the family of the atoms. */
function setStatesOf(ctx: MultiKeyContext, family: 'string' | IntervalFamily): SetStates | null {
  if (ctx.classification === 'U') return { absent: true, empty: true, elements: { kind: 'all' }, exact: false };
  if (ctx.classification !== 'D') return { absent: ctx.absent, empty: ctx.empty, elements: ctx.elements, exact: false };
  if (ctx.state.kind === 'absent') return { absent: true, empty: false, elements: { kind: 'none' }, exact: true };
  let elements: ValueSet = { kind: 'none' };
  for (const value of ctx.state.values) {
    const one = statesOf({ classification: 'D', state: { kind: 'value', value } }, family);
    if (one === null) return null;
    elements = unionSets(elements, one.present);
  }
  return { absent: false, empty: ctx.state.values.length === 0, elements, exact: true };
}

/** The partition of one multivalued key. */
function partitionMultiKey(key: string, atoms: readonly Atom[], ctx: MultiKeyContext, limits: PartitionLimits): KeyPartition {
  const base = { key, classification: ctx.classification, atoms: atoms.map((a) => a.pointer) } as const;
  if (atoms.length > limits.maxAtomsPerKey) return { ...base, status: 'incomplete', budget: 'atoms-per-key' };
  if (ctx.classification === 'D' && ctx.state.kind === 'set' && new Set(ctx.state.values).size > MAX_SET_SIZE) return { ...base, status: 'incomplete', budget: 'set-size' };
  const family = familyOfAtoms(atoms) ?? 'string';
  try {
    const states = setStatesOf(ctx, family);
    if (states === null) return { ...base, status: 'unsupported', reasons: ['value-not-of-family'] };
    if (outsideArns(atoms, { absent: false, present: states.elements })) return { ...base, status: 'unsupported', reasons: ['arn-components'] };
    const split = splitSets(atoms, states, family, ctx.classification === 'A', limits.maxRegionsPerKey, KEY_AUTOMATON_STATE_BUDGET);
    return split.status === 'complete' ? { ...base, ...split, valued: 'multi' } : { ...base, ...split };
  } catch (e) {
    if (e instanceof FamilyMismatch) return { ...base, status: 'unsupported', reasons: ['family-mismatch'] };
    if (e instanceof AutomatonBudgetExceeded) return { ...base, status: 'incomplete', budget: 'automaton-states' };
    throw e;
  }
}

/** The partition of one key. */
function partitionKey(key: string, atoms: readonly Atom[], ctx: KeyContext, limits: PartitionLimits): KeyPartition {
  if (ctx.valued === 'multi') return partitionMultiKey(key, atoms, ctx, limits);
  const ids = atoms.map((a) => a.pointer);
  const base = { key, classification: ctx.classification, atoms: ids } as const;
  if (atoms.length > limits.maxAtomsPerKey) return { ...base, status: 'incomplete', budget: 'atoms-per-key' };
  if (atoms.some((a) => a.quantifier !== null)) return { ...base, status: 'unsupported', reasons: ['valuedness'] };
  const family = familyOfAtoms(atoms) ?? 'string';
  const states = statesOf(ctx, family);
  if (states === null) return { ...base, status: 'unsupported', reasons: ['value-not-of-family'] };
  let cells: { fragment: Fragment; provenance: boolean[] }[] = [{ fragment: states, provenance: [] }];
  try {
    const fragments = atoms.map(fragmentOf);
    if (outsideArns(atoms, states)) return { ...base, status: 'unsupported', reasons: ['arn-components'] };
    let built = 0;
    for (const f of fragments) {
      const next: { fragment: Fragment; provenance: boolean[] }[] = [];
      for (const c of cells) {
        for (const [truth, part] of [[true, f], [false, complement(f)]] as const) {
          const g = intersect(c.fragment, part);
          if (g.present.kind === 'automaton') built += g.present.automaton.accept.length;
          if (built > KEY_AUTOMATON_STATE_BUDGET) return { ...base, status: 'incomplete', budget: 'automaton-states' };
          if (!isEmpty(g)) next.push({ fragment: g, provenance: [...c.provenance, truth] });
        }
      }
      if (next.length > limits.maxRegionsPerKey) return { ...base, status: 'incomplete', budget: 'regions-per-key' };
      cells = next;
    }
  } catch (e) {
    if (e instanceof FamilyMismatch) return { ...base, status: 'unsupported', reasons: ['family-mismatch'] };
    if (e instanceof AutomatonBudgetExceeded) return { ...base, status: 'incomplete', budget: 'automaton-states' };
    throw e;
  }
  const regions: Region[] = [];
  for (const c of cells) {
    const parts: [Region['presence'], Fragment][] = [
      ['absent', { absent: c.fragment.absent, present: { kind: 'none' } }],
      ['present', { absent: false, present: c.fragment.present }],
    ];
    for (const [presence, fragment] of parts) {
      const w = witness(fragment, family);
      if (w === null) continue;
      regions.push({ presence, fragment, provenance: c.provenance, witness: w, selectable: ctx.classification === 'A' });
    }
  }
  if (regions.length > limits.maxRegionsPerKey) return { ...base, status: 'incomplete', budget: 'regions-per-key' };
  return { ...base, status: 'complete', valued: 'single', regions };
}

/**
 * Partitions the keys that the atoms of `extractions` test, for one request
 * whose context `context` gives by lowercased key; a key it does not give is
 * `U`.
 */
export function partitionRequest(extractions: readonly AtomExtraction[], context: Readonly<Record<string, KeyContext>>, limits: PartitionLimits = DEFAULT_PARTITION_LIMITS): RequestPartition {
  const byKey = new Map<string, Atom[]>();
  const unsupportedByKey = new Map<string, string[]>();
  const unattributed: string[] = [];
  let truncatedExtraction = false;
  for (const e of extractions) {
    truncatedExtraction ||= e.truncated;
    for (const a of e.atoms) byKey.set(a.keyNormalized, [...(byKey.get(a.keyNormalized) ?? []), a]);
    for (const u of e.unsupported) {
      if (u.key === null) unattributed.push(`${u.pointer}: ${u.reason}`);
      else unsupportedByKey.set(normalizeKey(u.key), [...(unsupportedByKey.get(normalizeKey(u.key)) ?? []), u.reason]);
    }
  }
  const keys = [...new Set([...byKey.keys(), ...unsupportedByKey.keys()])].sort();
  const out: KeyPartition[] = keys.map((key, i): KeyPartition => {
    const atoms = byKey.get(key) ?? [];
    const ctx: KeyContext = Object.hasOwn(context, key) ? (context[key] ?? { classification: 'U' }) : { classification: 'U' };
    const reasons = unsupportedByKey.get(key);
    if (reasons !== undefined) return { key, status: 'unsupported', classification: ctx.classification, atoms: atoms.map((a) => a.pointer), reasons: [...new Set(reasons)].sort() };
    if (i >= limits.maxKeys) return { key, status: 'incomplete', classification: ctx.classification, atoms: atoms.map((a) => a.pointer), budget: 'keys' };
    return partitionKey(key, atoms, ctx, limits);
  });
  const completeness = unattributed.length > 0 || out.some((k) => k.status === 'unsupported') ? 'unsupported' : truncatedExtraction || out.some((k) => k.status === 'incomplete') ? 'incomplete' : 'complete';
  return deepFreeze({ version: PARTITION_VERSION, keys: out, completeness, unattributed });
}

/** The region of a complete partition of a single-valued key that holds a state, or null (a state the key may not take). `setRegionOf` is the one for multivalued keys. */
export function regionOf(p: KeyPartition, state: RequestValue): Region | null {
  if (p.status !== 'complete' || p.valued !== 'single') return null;
  return p.regions.find((r) => contains(r.fragment, state)) ?? null;
}
