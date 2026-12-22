// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The states of one multivalued context key, split by its atoms (M4b).
 *
 * A multivalued key is absent, present with the empty set, or present with a
 * finite non-empty set of values; the three are different states. Its atoms
 * carry a set operator, read as the IAM pages describe it:
 *
 * - `ForAnyValue`: some value of the request satisfies the operator; false
 *   when the key is absent or empty;
 * - `ForAllValues`: every value of the request satisfies the operator; true
 *   when the key is absent or empty;
 * - under a negated operator a value satisfies it when it matches none of the
 *   values of the policy.
 *
 * Whether a set satisfies an atom depends only on which cells of the value
 * space it touches, a cell being the values on which every operator of the
 * key has one truth value. A region is the sets with one truth vector; it
 * lists the combinations of cells it stands for. Exact: no set is sampled.
 *
 * Not decided, and reported as unsupported: `Null` on a key that may be the
 * empty set (the pages do not say), an operator without a set operator on a
 * multivalued key, and a set operator on a key not given as multivalued.
 */
import type { Atom } from './atoms.js';
import { complementSet, elementSet, intersectSets, isEmptySet, setContains, witness, type IntervalFamily, type ValueSet } from './fragment-algebra.js';
import { AutomatonBudgetExceeded } from './string-automata.js';

/** Cells of the value space of one key: the combinations are 2^n. */
export const MAX_ELEMENT_CELLS = 10;
/** Values of one known set. */
export const MAX_SET_SIZE = 256;

export type SetValue = { readonly kind: 'absent' } | { readonly kind: 'set'; readonly values: readonly string[] };

/** The states a multivalued key may take: whether absent, whether empty, and the values its elements may have. */
export interface SetStates {
  readonly absent: boolean;
  readonly empty: boolean;
  readonly elements: ValueSet;
  /** True for a known set: it touches every cell of `elements`. */
  readonly exact: boolean;
}

export interface SetRegion {
  readonly presence: 'absent' | 'empty' | 'set';
  /** The combinations of cells (indices of `cells`) the sets of the region touch; empty for `absent` and `empty`. */
  readonly touches: readonly (readonly number[])[];
  /** The truth value of every atom of the key on this region, in the order of `atoms`. */
  readonly provenance: readonly boolean[];
  readonly witness: SetValue;
  readonly selectable: boolean;
}

export type SetSplit =
  | { readonly status: 'complete'; readonly cells: readonly ValueSet[]; readonly regions: readonly SetRegion[] }
  | { readonly status: 'incomplete'; readonly budget: 'element-cells' | 'regions-per-key' | 'automaton-states' }
  | { readonly status: 'unsupported'; readonly reasons: readonly string[] };

/** The truth of a presence test (`Null`) or a quantified atom on a set touching `touched` cells. */
function truthOf(atom: Atom, presence: SetRegion['presence'], holds: readonly boolean[], touched: readonly number[]): boolean {
  if (atom.family === 'null') return (atom.values[0] === 'true') === (presence === 'absent');
  return atom.quantifier === 'all' ? touched.every((i) => holds[i]) : touched.some((i) => holds[i]);
}

/** Splits the states of a multivalued key by its atoms, every one quantified or a presence test. */
export function splitSets(atoms: readonly Atom[], states: SetStates, family: 'string' | IntervalFamily, selectable: boolean, maxRegions: number, stateBudget: number): SetSplit {
  if (atoms.some((a) => a.family !== 'null' && a.quantifier === null)) return { status: 'unsupported', reasons: ['valuedness'] };
  if (states.empty && atoms.some((a) => a.family === 'null')) return { status: 'unsupported', reasons: ['null-empty-set'] };
  let cells: { readonly set: ValueSet; readonly holds: readonly boolean[] }[] = isEmptySet(states.elements) ? [] : [{ set: states.elements, holds: [] }];
  let built = 0;
  for (const atom of atoms) {
    const satisfied = atom.family === 'null' ? null : elementSet(atom);
    const next: { set: ValueSet; holds: boolean[] }[] = [];
    for (const c of cells) {
      // A presence test does not split the values.
      if (satisfied === null) {
        next.push({ set: c.set, holds: [...c.holds, false] });
        continue;
      }
      for (const [truth, part] of [[true, satisfied], [false, complementSet(satisfied)]] as const) {
        const set = intersectSets(c.set, part);
        if (set.kind === 'automaton') built += set.automaton.accept.length;
        if (built > stateBudget) throw new AutomatonBudgetExceeded(`more than ${String(stateBudget)} states`);
        if (!isEmptySet(set)) next.push({ set, holds: [...c.holds, truth] });
      }
    }
    if (next.length > MAX_ELEMENT_CELLS) return { status: 'incomplete', budget: 'element-cells' };
    cells = next;
  }
  const values = cells.map((c) => {
    const w = witness({ absent: false, present: c.set }, family);
    return w?.kind === 'value' ? w.value : '';
  });
  // holds[a][c]: whether the values of cell c satisfy atom a.
  const holds = atoms.map((_, a) => cells.map((c) => c.holds[a] === true));
  const vector = (presence: SetRegion['presence'], touched: readonly number[]): boolean[] => atoms.map((atom, a) => truthOf(atom, presence, holds[a] ?? [], touched));
  const regions: SetRegion[] = [];
  if (states.absent) regions.push({ presence: 'absent', touches: [], provenance: vector('absent', []), witness: { kind: 'absent' }, selectable });
  if (states.empty) regions.push({ presence: 'empty', touches: [], provenance: vector('empty', []), witness: { kind: 'set', values: [] }, selectable });
  const byVector = new Map<string, { provenance: boolean[]; touches: number[][] }>();
  const every = 2 ** cells.length - 1;
  for (let m = states.exact ? every : 1; m <= every && m > 0; m++) {
    const touched = cells.map((_, i) => i).filter((i) => (m >> i) % 2 === 1);
    const provenance = vector('set', touched);
    const key = provenance.map(Number).join('');
    const known = byVector.get(key);
    if (known === undefined) byVector.set(key, { provenance, touches: [touched] });
    else known.touches.push(touched);
  }
  for (const { provenance, touches } of byVector.values()) regions.push({ presence: 'set', touches, provenance, witness: { kind: 'set', values: (touches[0] ?? []).map((i) => values[i] ?? '') }, selectable });
  if (regions.length > maxRegions) return { status: 'incomplete', budget: 'regions-per-key' };
  return { status: 'complete', cells: cells.map((c) => c.set), regions };
}

/** The region of a complete split that holds a state, or null (a state the key may not take). */
export function setRegionOf(p: { readonly cells: readonly ValueSet[]; readonly regions: readonly SetRegion[] }, state: SetValue): SetRegion | null {
  if (state.kind === 'absent') return p.regions.find((r) => r.presence === 'absent') ?? null;
  if (state.values.length === 0) return p.regions.find((r) => r.presence === 'empty') ?? null;
  // A value in no cell gives -1, which no region touches.
  const touched = new Set(state.values.map((v) => p.cells.findIndex((c) => setContains(c, v))));
  const key = [...touched].sort((x, y) => x - y).join();
  return p.regions.find((r) => r.touches.some((t) => t.join() === key)) ?? null;
}
