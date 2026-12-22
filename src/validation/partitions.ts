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
 * Completeness is tripartite, per key and for the request:
 * - `unsupported` when a construct on the key is outside the fragment, or its
 *   atoms mix families;
 * - `incomplete` when a budget stops the enumeration (the regions are then
 *   not listed, and the result says which budget);
 * - `complete` otherwise.
 * An incomplete or unsupported key is never read as a region that does not
 * exist. Nothing here evaluates a policy or decides a request.
 */
import { type Atom, type AtomExtraction } from './atoms.js';
import { EVERYTHING, FamilyMismatch, complement, contains, fragmentOf, intersect, isEmpty, pointOf, witness, type Fragment, type IntervalFamily, type RequestValue } from './fragment-algebra.js';

export const PARTITION_VERSION = '0.1.0';

export type KeyClassification = 'D' | 'A' | 'V' | 'U';

/** What the request context says of one key. `states` is the known state (D) or the domain (A, V); ignored for U. */
export type KeyContext = { readonly classification: 'D'; readonly state: RequestValue } | { readonly classification: 'A' | 'V'; readonly domain: Fragment } | { readonly classification: 'U' };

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
  | { readonly key: string; readonly status: 'complete'; readonly classification: KeyClassification; readonly atoms: readonly string[]; readonly regions: readonly Region[] }
  | { readonly key: string; readonly status: 'incomplete'; readonly classification: KeyClassification; readonly atoms: readonly string[]; readonly budget: 'atoms-per-key' | 'regions-per-key' | 'keys' }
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
function statesOf(ctx: KeyContext, family: 'string' | IntervalFamily): Fragment | null {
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

/** The partition of one key. */
function partitionKey(key: string, atoms: readonly Atom[], ctx: KeyContext, limits: PartitionLimits): KeyPartition {
  const ids = atoms.map((a) => a.pointer);
  const base = { key, classification: ctx.classification, atoms: ids } as const;
  if (atoms.length > limits.maxAtomsPerKey) return { ...base, status: 'incomplete', budget: 'atoms-per-key' };
  const fragments = atoms.map(fragmentOf);
  const family = familyOfAtoms(atoms) ?? 'string';
  const states = statesOf(ctx, family);
  if (states === null) return { ...base, status: 'unsupported', reasons: ['value-not-of-family'] };
  let cells: { fragment: Fragment; provenance: boolean[] }[] = [{ fragment: states, provenance: [] }];
  try {
    for (const f of fragments) {
      const next: { fragment: Fragment; provenance: boolean[] }[] = [];
      for (const c of cells) {
        for (const [truth, part] of [[true, f], [false, complement(f)]] as const) {
          const g = intersect(c.fragment, part);
          if (!isEmpty(g)) next.push({ fragment: g, provenance: [...c.provenance, truth] });
        }
      }
      if (next.length > limits.maxRegionsPerKey) return { ...base, status: 'incomplete', budget: 'regions-per-key' };
      cells = next;
    }
  } catch (e) {
    if (e instanceof FamilyMismatch) return { ...base, status: 'unsupported', reasons: ['family-mismatch'] };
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
  return { ...base, status: 'complete', regions };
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
      else unsupportedByKey.set(u.key.toLowerCase(), [...(unsupportedByKey.get(u.key.toLowerCase()) ?? []), u.reason]);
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

/** The region of a complete key partition that holds a state, or null (a state the key may not take). */
export function regionOf(p: KeyPartition, state: RequestValue): Region | null {
  if (p.status !== 'complete') return null;
  return p.regions.find((r) => contains(r.fragment, state)) ?? null;
}
