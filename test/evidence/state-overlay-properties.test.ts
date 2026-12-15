// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M4a second increment: fast-check properties of state overlays over
 * generic synthetic records. Generic state-update invariants: order
 * independence, frame (only named slots change), observed content and base
 * untouched, last write wins, branch isolation, atomicity with an invalid
 * write at any position, exact paging and checked round trip.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { EvidenceState, ListingView, SlotRef, SlotWrite, StateOverlay } from '../../src/domain/index.js';
import { applyWriteSet, listSlots, readStateOverlay, serializeEvidenceState, serializeStateOverlay, viewSlot } from '../../src/evidence/index.js';
import { baseState, named, ok, overlayOn, put, remove, single, writeSetDoc } from './overlay-world.js';
import { must } from './state-world.js';

const text = (o: StateOverlay): string => new TextDecoder().decode(ok(serializeStateOverlay(o)));
const BASE = baseState();
const BASE_BYTES = new TextDecoder().decode(must(serializeEvidenceState(BASE)));

/** Every slot the generators can write, plus the bound slots. */
const SLOTS: SlotRef[] = [
  ...['a', 'b', 'c'].flatMap((s) => ['x', 'y', 'z', 'w'].map((n) => named(s, 'label', n))),
  single('a'),
  single('b'),
  named('s1', 'tag', 'q', 'service'),
  named('s1', 'tag', 'r', 'service'),
];
const slotId = (s: SlotRef): string => JSON.stringify(s);

const writeArb: fc.Arbitrary<SlotWrite> = fc.tuple(fc.constantFrom(...SLOTS), fc.oneof(fc.constant(null), fc.constantFrom<string | number | boolean>('m', 'n', 7, true))).map(([slot, v]) => (v === null ? remove(slot) : put(slot, v)));

/** Write sets: one write per slot, as the contract requires. */
const writesArb = fc.uniqueArray(writeArb, { minLength: 1, maxLength: 8, selector: (w) => slotId(w.slot) });

function applyAll(o: StateOverlay, sets: readonly SlotWrite[][]): StateOverlay {
  return sets.reduce((acc, writes, i) => ok(applyWriteSet(acc, writeSetDoc(acc.overlayDigest, `w${String(i)}`, writes, i % 2 === 0 ? 'model-1' : 'model-2'))), o);
}

const viewOf = (o: StateOverlay, base: EvidenceState, s: SlotRef) => ok(viewSlot(o, base, s));

describe('properties of state overlays', () => {
  it('order independence: the order of writes inside a write set does not change the overlay', () => {
    fc.assert(
      fc.property(writesArb, fc.integer(), (writes, seedValue) => {
        const o = overlayOn(BASE);
        const shuffled = fc.sample(fc.shuffledSubarray(writes, { minLength: writes.length, maxLength: writes.length }), { numRuns: 1, seed: seedValue })[0] ?? writes;
        expect(text(applyAll(o, [shuffled]))).toBe(text(applyAll(o, [writes])));
      }),
    );
  });

  it('frame and separation: a write set changes only the modelled content of the slots it names', () => {
    fc.assert(
      fc.property(fc.array(writesArb, { maxLength: 3 }), writesArb, (history, writes) => {
        const parent = applyAll(overlayOn(BASE), history);
        const child = ok(applyWriteSet(parent, writeSetDoc(parent.overlayDigest, 'next', writes)));
        const named = new Map(writes.map((w) => [slotId(w.slot), w] as const));
        for (const s of SLOTS) {
          const before = viewOf(parent, BASE, s);
          const after = viewOf(child, BASE, s);
          expect(after.observed).toEqual(before.observed);
          const w = named.get(slotId(s));
          if (w === undefined) expect(after).toEqual(before);
          else expect(after.modelled).toMatchObject({ status: w.op === 'put' ? 'present' : 'known-absent', value: w.op === 'put' ? w.value : null, writeSetId: 'next', generation: child.generation });
        }
        expect(new TextDecoder().decode(must(serializeEvidenceState(BASE)))).toBe(BASE_BYTES);
      }),
    );
  });

  it('isolation: two branches of one parent never see each other, and the parent is unchanged', () => {
    fc.assert(
      fc.property(writesArb, writesArb, (left, right) => {
        const parent = overlayOn(BASE);
        const before = text(parent);
        const l = ok(applyWriteSet(parent, writeSetDoc(parent.overlayDigest, 'left', left)));
        const r = ok(applyWriteSet(parent, writeSetDoc(parent.overlayDigest, 'right', right)));
        expect(text(parent)).toBe(before);
        const leftSlots = new Set(left.map((w) => slotId(w.slot)));
        for (const s of SLOTS) if (!leftSlots.has(slotId(s))) expect(viewOf(l, BASE, s)).toEqual(viewOf(parent, BASE, s));
        expect(codesOf(applyWriteSet(l, writeSetDoc(r.overlayDigest, 'cross', left)))).toEqual(['base-mismatch']);
      }),
    );
  });

  it('atomicity: one invalid write at any position rejects the write set and changes nothing', () => {
    fc.assert(
      fc.property(writesArb, fc.nat(), (writes, at) => {
        const o = overlayOn(BASE);
        const before = text(o);
        const bad = [...writes];
        bad.splice(at % (writes.length + 1), 0, put(named('a', 'undeclared', 'x'), 1));
        const r = applyWriteSet(o, writeSetDoc(o.overlayDigest, 'w', bad));
        expect(r.ok).toBe(false);
        expect(text(o)).toBe(before);
      }),
    );
  });

  it('paging: pages of any size concatenate to the full sorted listing, each slot once', () => {
    fc.assert(
      fc.property(fc.uniqueArray(fc.stringMatching(/^[a-z0-9]{1,6}$/), { minLength: 0, maxLength: 60 }), fc.integer({ min: 1, max: 9 }), (names, size) => {
        const base = overlayOn(BASE);
        const o = names.length === 0 ? base : ok(applyWriteSet(base, writeSetDoc(base.overlayDigest, 'w', names.map((n) => put(named('c', 'label', n), n)))));
        const seen: string[] = [];
        let after: string | null = null;
        // Bounded: a cursor that does not advance must fail the property, not hang it.
        const maxPages = Math.ceil(names.length / size) + 1;
        let done = false;
        for (let i = 0; i < maxPages && !done; i++) {
          const p: ListingView = ok(listSlots(o, BASE, { owner: { subjectKind: 'item', subject: 'c' }, slotClass: 'label', after, limit: size }));
          seen.push(...p.entries.map((e) => (e.slot.slotKey.by === 'name' ? e.slot.slotKey.name : '')));
          done = p.nextAfter === null;
          after = p.nextAfter;
        }
        expect(done).toBe(true);
        expect(seen).toEqual([...names].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)));
      }),
    );
  });

  it('checked round trip: any overlay reads back to identical bytes, and a changed digest is rejected', () => {
    fc.assert(
      fc.property(fc.array(writesArb, { maxLength: 4 }), (sets) => {
        const o = applyAll(overlayOn(BASE), sets);
        const bytes = ok(serializeStateOverlay(o));
        expect(text(ok(readStateOverlay(bytes, BASE)))).toBe(text(o));
        const doc = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
        const tampered = new TextEncoder().encode(JSON.stringify({ ...doc, overlayDigest: '0'.repeat(64) }));
        expect(codesOf(readStateOverlay(tampered, BASE))).toEqual(['integrity-mismatch']);
      }),
    );
  });
});

function codesOf(r: { ok: boolean; issues?: readonly { code: string }[] }): string[] {
  if (r.ok) throw new Error('expected a rejection');
  return [...new Set((r.issues ?? []).map((i) => i.code))].sort();
}
