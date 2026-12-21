// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * State freshness (M4a): fast-check properties over generic synthetic
 * records. Nothing is claimed about the aggregated status when more records
 * become eligible: a further fresh record can turn an observed key into a
 * conflicting one. Each property also has deterministic cases in
 * state-freshness.test.ts and overlay-freshness.test.ts.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { EvidenceState, ObservedRecord, SlotRef, SlotWrite, StateOverlay } from '../../src/domain/index.js';
import { applyWriteSet, listSlotsAsOf, serializeEvidenceState, viewKeyAsOf, viewSlotAsOf } from '../../src/evidence/index.js';
import { ago, assess, classes, got } from './freshness-world.js';
import { key, named, ok, overlayOn, put, remove, writeSetDoc } from './overlay-world.js';
import { AT, absent, must, present, rec, seed, unavailable } from './state-world.js';

const NAMES = ['x', 'y', 'z'];
const SLOTS: SlotRef[] = [...NAMES, 'w'].map((n) => named('a', 'label', n));
const OWNER = { subjectKind: 'item', subject: 'a' };

/** Ages around the limits, in seconds; negative is after the analysis time. */
const timeArb = fc.oneof({ arbitrary: fc.integer({ min: -120, max: 240 }).map(ago), weight: 6 }, { arbitrary: fc.constantFrom('unknown', AT), weight: 1 });
const valueArb: fc.Arbitrary<ObservedRecord['observation']> = fc.constantFrom(present('red'), present('blue'), absent, unavailable());
const recordArb = fc.record({ name: fc.constantFrom(...NAMES), value: valueArb, time: timeArb, source: fc.constantFrom('src-a', 'src-b') });
const policyArb = fc.record({
  defaultMaxAgeSeconds: fc.integer({ min: 0, max: 200 }),
  futureToleranceSeconds: fc.integer({ min: 0, max: 100 }),
  perSource: fc.option(fc.integer({ min: 0, max: 200 }), { nil: undefined }).map((m) => (m === undefined ? [] : [{ sourceId: 'src-b', maxAgeSeconds: m }])),
});

const worldArb = fc.record({ records: fc.array(recordArb, { maxLength: 12 }), basis: fc.array(timeArb, { minLength: 1, maxLength: 4 }), policy: policyArb });
type Drawn = (typeof worldArb) extends fc.Arbitrary<infer T> ? T : never;

function build(d: Drawn): { records: ObservedRecord[]; base: EvidenceState; overlay: StateOverlay } {
  const basis = d.basis.map((at, i) => rec(`l${String(i)}`, 'a', 'listing', present(true), { at }));
  const records = [...d.records.map((r, i) => rec(`r${String(i).padStart(2, '0')}`, 'a', `label-${r.name}`, r.value, { at: r.time, source: r.source })), ...basis];
  const base = seed(records);
  const overlay = overlayOn(base, { bindings: NAMES.map((n) => ({ slot: named('a', 'label', n), key: key('a', `label-${n}`) })), listings: [{ owner: OWNER, slotClass: 'label', completeness: 'complete', basis: basis.map((b) => b.recordId) }] });
  return { records, base, overlay };
}

describe('properties of state freshness', () => {
  it('determinism: the assessment depends on the content, not on the order of the inputs', () => {
    fc.assert(
      fc.property(worldArb, (d) => {
        const { records, base } = build(d);
        const again = seed([...records].reverse());
        expect(assess(again, d.policy)).toEqual(assess(base, d.policy));
      }),
    );
  });

  it('a longer maximum age excludes no record that was fresh, and changes only stale records', () => {
    fc.assert(
      fc.property(worldArb, fc.integer({ min: 0, max: 300 }), (d, more) => {
        const { base } = build(d);
        const longer = { ...d.policy, defaultMaxAgeSeconds: d.policy.defaultMaxAgeSeconds + more, perSource: d.policy.perSource.map((o) => ({ ...o, maxAgeSeconds: o.maxAgeSeconds + more })) };
        const before = classes(assess(base, d.policy));
        for (const [id, after] of Object.entries(classes(assess(base, longer)))) {
          if (before[id] === 'stale') expect(['stale', 'fresh']).toContain(after);
          else expect(after).toBe(before[id]);
        }
      }),
    );
  });

  it('support: every definite proposition is that of its fresh records, and every record of the key is accounted for once', () => {
    fc.assert(
      fc.property(worldArb, (d) => {
        const { records, base } = build(d);
        const a = assess(base, d.policy);
        const freshness = classes(a);
        for (const n of NAMES) {
          const v = got(viewKeyAsOf(base, a, key('a', `label-${n}`)));
          const own = new Map(records.filter((r) => r.key.attribute === `label-${n}`).map((r) => [r.recordId, r] as const));
          expect([...v.records, ...v.excluded.map((e) => e.recordId), ...v.unavailable.map((e) => e.recordId)].sort()).toEqual([...own.keys()].sort());
          for (const id of v.records) {
            expect(freshness[id]).toBe('fresh');
            if (v.status === 'observed') expect(own.get(id)?.observation).toEqual(v.value);
          }
          for (const e of [...v.excluded, ...v.unavailable]) expect(e.freshness).toBe(freshness[e.recordId]);
          expect(v.excluded.every((e) => e.freshness !== 'fresh')).toBe(true);
          expect(v.status === 'unknown').toBe(v.records.length === 0);
          expect(v.status === 'conflicting').toBe(new Set(v.records.map((id) => JSON.stringify(own.get(id)?.observation))).size > 1);
          expect(v.value === null).toBe(v.status !== 'observed');
        }
      }),
    );
  });

  it('an expired basis record keeps no absence derived from the listing', () => {
    fc.assert(
      fc.property(worldArb, (d) => {
        const { base, overlay } = build(d);
        const a = assess(base, d.policy);
        const freshness = classes(a);
        const allFresh = d.basis.every((_, i) => freshness[`l${String(i)}`] === 'fresh');
        const page = got(listSlotsAsOf(overlay, base, a, { owner: OWNER, slotClass: 'label', after: null, limit: 10 }));
        expect(page.listing.completeness).toBe(allFresh ? 'complete' : 'incomplete');
        expect(page.listing.downgradedBy.length > 0).toBe(!allFresh);
        expect(got(viewSlotAsOf(overlay, base, a, named('a', 'label', 'w'))).current.status).toBe(allFresh ? 'known-absent' : 'unknown');
        for (const e of page.entries) expect(e.current.origin).toBe('binding');
      }),
    );
  });

  it('writes change neither the freshness nor the current content, and no view changes the state', () => {
    const writesArb = fc.uniqueArray(fc.tuple(fc.constantFrom(...SLOTS), fc.boolean()).map(([slot, p]): SlotWrite => (p ? put(slot, 'm') : remove(slot))), { minLength: 1, selector: (w) => JSON.stringify(w.slot) });
    fc.assert(
      fc.property(worldArb, writesArb, (d, writes) => {
        const { base, overlay } = build(d);
        const bytes = must(serializeEvidenceState(base));
        const a = assess(base, d.policy);
        const written = ok(applyWriteSet(overlay, writeSetDoc(overlay.overlayDigest, 'ws', writes)));
        for (const s of SLOTS) {
          const before = got(viewSlotAsOf(overlay, base, a, s));
          const after = got(viewSlotAsOf(written, base, a, s));
          expect(after.current).toEqual(before.current);
          const w = writes.find((x) => JSON.stringify(x.slot) === JSON.stringify(s));
          expect(after.resolved.origin === 'modelled').toBe(w !== undefined);
          if (w === undefined) expect(after.resolved).toEqual(before.resolved);
        }
        expect(assess(base, d.policy)).toEqual(a);
        expect(must(serializeEvidenceState(base))).toEqual(bytes);
      }),
    );
  });
});
