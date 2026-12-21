// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Properties of class knowledge and of the frame of hypothetical writes,
 * against a naive oracle: a small world of owners and slots with plain maps
 * for observations and writes. The oracle calls nothing of the code under
 * test and knows the rule only as it is written in STATE_OVERLAY_MODEL.md.
 * Each property also has deterministic cases in slot-class-knowledge.test.ts.
 */
import fc from 'fast-check';
import { describe, expect, it, vi } from 'vitest';
import type { EvidenceState, ObservedRecord, SlotRef, SlotWrite, StateOverlay } from '../../src/domain/index.js';
import { listSlots, listSlotsAsOf, serializeEvidenceState, viewSlot, viewSlotAsOf, viewSlotClass, viewSlotClassAsOf } from '../../src/evidence/index.js';
import { HOUR, ago, assess, got } from './freshness-world.js';
import { key, named, ok, overlayOn, put, remove, single, write } from './overlay-world.js';
import { AT, absent, must, present, rec, seed } from './state-world.js';

vi.setConfig({ testTimeout: 60_000 });

const OWNERS = ['a', 'b'] as const;
const NAMES = ['p', 'q', 'r', 's'] as const;
const OLD = ago(2 * HOUR);

/** One observation of a slot. */
interface Seen { readonly value: 'red' | 'blue' | null; readonly fresh: boolean }
interface OwnerWorld {
  /** Observations of each named slot and, last, of the singleton. An empty list is an unbound slot. */
  readonly slots: readonly (readonly Seen[])[];
  /** Freshness of each basis record of a complete listing; or how there is none. */
  readonly listing: readonly boolean[] | 'incomplete' | 'undeclared';
}
type World = readonly OwnerWorld[];
interface Op { readonly owner: number; readonly slot: number; readonly value: string | null }

const seen = fc.record({ value: fc.constantFrom('red', 'red', 'blue', null), fresh: fc.boolean() });
const ownerWorld: fc.Arbitrary<OwnerWorld> = fc.record({
  slots: fc.array(fc.array(seen, { maxLength: 2 }), { minLength: NAMES.length + 1, maxLength: NAMES.length + 1 }),
  listing: fc.oneof({ weight: 3, arbitrary: fc.array(fc.oneof({ weight: 3, arbitrary: fc.constant(true) }, { weight: 1, arbitrary: fc.constant(false) }), { minLength: 1, maxLength: 3 }) }, { weight: 1, arbitrary: fc.constant('incomplete' as const) }, { weight: 1, arbitrary: fc.constant('undeclared' as const) }),
});
const worlds: fc.Arbitrary<World> = fc.tuple(ownerWorld, ownerWorld);
const op: fc.Arbitrary<Op> = fc.record({ owner: fc.nat({ max: 1 }), slot: fc.nat({ max: NAMES.length }), value: fc.oneof(fc.constant(null), fc.constantFrom('m', 'n')) });
/** Write sets: each writes a slot at most once. */
const history = fc.array(fc.uniqueArray(op, { minLength: 1, maxLength: 6, selector: (o) => `${String(o.owner)}/${String(o.slot)}` }), { maxLength: 4 });

const slotRef = (owner: number, slot: number): SlotRef => (slot === NAMES.length ? single(OWNERS[owner] ?? '') : named(OWNERS[owner] ?? '', 'label', NAMES[slot] ?? ''));

function build(w: World): { base: EvidenceState; seedOverlay: StateOverlay } {
  const records: ObservedRecord[] = [rec('z', 'z', 'other', present(true))];
  const bindings: unknown[] = [];
  const listings: unknown[] = [];
  w.forEach((o, i) => {
    const subject = OWNERS[i] ?? '';
    o.slots.forEach((list, n) => {
      const attribute = `slot-${String(n)}`;
      list.forEach((s, k) => records.push(rec(`${subject}-${attribute}-${String(k)}`, subject, attribute, s.value === null ? absent : present(s.value), { at: s.fresh ? AT : OLD, source: k === 0 ? 'src-a' : 'src-b' })));
      if (list.length > 0) bindings.push({ slot: slotRef(i, n), key: key(subject, attribute) });
    });
    const basis = Array.isArray(o.listing) ? (o.listing as readonly boolean[]).map((fresh, k) => rec(`${subject}-l${String(k)}`, subject, `l${String(k)}`, present(true), { at: fresh ? AT : OLD })) : [];
    records.push(...basis);
    if (o.listing !== 'undeclared') listings.push({ owner: { subjectKind: 'item', subject }, slotClass: 'label', completeness: o.listing === 'incomplete' ? 'incomplete' : 'complete', basis: basis.map((r) => r.recordId) });
  });
  const base = seed(records);
  return { base, seedOverlay: overlayOn(base, { bindings, listings }) };
}

const writesOf = (ops: readonly Op[]): SlotWrite[] => ops.map((o) => (o.value === null ? remove(slotRef(o.owner, o.slot)) : put(slotRef(o.owner, o.slot), o.value)));
const applied = (o: StateOverlay, sets: readonly (readonly Op[])[], name = 'w'): StateOverlay => sets.reduce<StateOverlay>((acc, ops, i) => write(acc, `${name}${String(i)}`, writesOf(ops)), o);

// Oracle ---------------------------------------------------------------------

type Status = 'present' | 'known-absent' | 'conflicting' | 'unknown';
/** Whether the class can hold slots nobody identified: only what was declared counts and, at a time, the age of its basis. */
const open = (o: OwnerWorld, timed: boolean): boolean => !Array.isArray(o.listing) || (timed && (o.listing as readonly boolean[]).includes(false));
function observed(o: OwnerWorld, slot: number, timed: boolean): Status {
  const all = o.slots[slot] ?? [];
  const list = all.filter((s) => !timed || s.fresh).map((s) => s.value);
  if (all.length === 0) return slot === NAMES.length || open(o, timed) ? 'unknown' : 'known-absent';
  if (list.length === 0) return 'unknown';
  return new Set(list).size > 1 ? 'conflicting' : list[0] === null ? 'known-absent' : 'present';
}
const lastWrite = (sets: readonly (readonly Op[])[], owner: number, slot: number): Op | undefined => sets.flat().filter((o) => o.owner === owner && o.slot === slot).at(-1);
const resolved = (w: World, sets: readonly (readonly Op[])[], owner: number, slot: number, timed: boolean): Status => {
  const last = lastWrite(sets, owner, slot);
  return last === undefined ? observed(w[owner] as OwnerWorld, slot, timed) : last.value === null ? 'known-absent' : 'present';
};

/** Compares every view of an overlay with the oracle. */
function agrees(w: World, base: EvidenceState, o: StateOverlay, sets: readonly (readonly Op[])[]): void {
  const a = assess(base);
  w.forEach((world, i) => {
    const owner = { subjectKind: 'item', subject: OWNERS[i] ?? '' };
    for (const slotClass of ['label', 'primary']) {
      const isOpen = (timed: boolean): string => (slotClass === 'label' && open(world, timed) ? 'open' : 'closed');
      const [v, t] = [ok(viewSlotClass(o, base, { owner, slotClass })), got(viewSlotClassAsOf(o, base, a, { owner, slotClass }))];
      expect([v.knowledge, t.knowledge, t.observed.knowledge]).toEqual([isOpen(false), isOpen(true), isOpen(false)]);
      const query = { owner, slotClass, after: null, limit: 256 };
      expect(ok(listSlots(o, base, query)).completeness).toBe(isOpen(false) === 'open' ? 'incomplete' : 'complete');
      expect(got(listSlotsAsOf(o, base, a, query)).listing.completeness).toBe(isOpen(true) === 'open' ? 'incomplete' : 'complete');
    }
    for (let slot = 0; slot <= NAMES.length; slot += 1) {
      const [v, t] = [ok(viewSlot(o, base, slotRef(i, slot))), got(viewSlotAsOf(o, base, a, slotRef(i, slot)))];
      expect([slot, v.observed.status, v.resolved.status]).toEqual([slot, observed(world, slot, false), resolved(w, sets, i, slot, false)]);
      expect([slot, t.current.status, t.resolved.status]).toEqual([slot, observed(world, slot, true), resolved(w, sets, i, slot, true)]);
      expect(v.modelled !== null).toBe(lastWrite(sets, i, slot) !== undefined);
    }
  });
}

// Properties -----------------------------------------------------------------

describe('class knowledge: properties', () => {
  it('agrees with the oracle after every write set, and no write set changes it or the evidence', () => {
    const reached = new Set<string>();
    fc.assert(
      fc.property(worlds, history, (w, sets) => {
        const { base, seedOverlay } = build(w);
        const bytes = must(serializeEvidenceState(base));
        let o = seedOverlay;
        agrees(w, base, o, []);
        sets.forEach((ops, i) => {
          o = write(o, `w${String(i)}`, writesOf(ops));
          agrees(w, base, o, sets.slice(0, i + 1));
        });
        expect(must(serializeEvidenceState(base))).toEqual(bytes);
        expect(o.listings).toEqual(seedOverlay.listings);
        for (const x of w) reached.add(`${open(x, false) ? 'open' : 'closed'}/${open(x, true) ? 'open' : 'closed'}`);
      }),
      { numRuns: 60 },
    );
    expect(reached).toEqual(new Set(['open/open', 'closed/open', 'closed/closed']));
  });

  it('removing every known slot of every class never closes an open one: what nobody identified stays unknown', () => {
    let opened = 0;
    fc.assert(
      fc.property(worlds, history, (w, sets) => {
        const { base, seedOverlay } = build(w);
        const before = applied(seedOverlay, sets);
        const a = assess(base);
        w.forEach((world, i) => {
          const owner = { subjectKind: 'item', subject: OWNERS[i] ?? '' };
          const listed = ok(listSlots(before, base, { owner, slotClass: 'label', after: null, limit: 256 })).entries.map((e) => e.slot);
          const emptied = listed.length === 0 ? before : write(before, 'clear', listed.map(remove));
          const never = named(owner.subject, 'label', 'never-seen');
          expect(ok(viewSlotClass(emptied, base, { owner, slotClass: 'label' }))).toEqual(ok(viewSlotClass(seedOverlay, base, { owner, slotClass: 'label' })));
          expect(ok(viewSlot(emptied, base, never)).resolved.status).toBe(open(world, false) ? 'unknown' : 'known-absent');
          expect(got(viewSlotAsOf(emptied, base, a, never)).resolved.status).toBe(open(world, true) ? 'unknown' : 'known-absent');
          if (open(world, false) && listed.length > 0) opened += 1;
        });
      }),
      { numRuns: 60 },
    );
    expect(opened).toBeGreaterThan(10);
  });

  it('two branches of one overlay do not see each other', () => {
    fc.assert(
      fc.property(worlds, history, history, history, (w, common, left, right) => {
        const { base, seedOverlay } = build(w);
        const parent = applied(seedOverlay, common, 'c');
        const l = applied(parent, left, 'l');
        const r = applied(parent, right, 'r');
        agrees(w, base, parent, common);
        agrees(w, base, l, [...common, ...left]);
        agrees(w, base, r, [...common, ...right]);
      }),
      { numRuns: 30 },
    );
  });
});
