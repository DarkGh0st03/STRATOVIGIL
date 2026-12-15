// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M4a R1: fast-check properties of the M1 → overlay adapter over generated
 * synthetic worlds (slot observations with every outcome and freshness,
 * listings with every completeness fact, current and deleted owners):
 * acceptance of genuine evidence, independence of observation order,
 * agreement with the current M1 status, conservative absence, completeness
 * declared only when current and complete, and checked round trip.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { M1OverlayAdapterOutput, Snapshot } from '../../src/domain/index.js';
import { adaptM1Snapshot, currentListingCompleteness, encodeM1Subject, currentSlotStatus, inspectM1Slot, readM1AdapterOutput, serializeM1AdapterOutput } from '../../src/evidence/index.js';
import { T0, obs, roleSubject } from './helpers.js';
import { POLICY, POLICY_B, inlineListing, inlineSlot, listingContent, roleId, world, type World } from './m1-adapter-world.js';

const NAMES = ['a', 'b', 'c d', 'e/f'];
const PROBES = [...NAMES, 'never'];
const STALE = '2025-01-01T00:00:00Z';
const ID = roleId();

interface SlotSpec {
  readonly name: string;
  readonly outcome: 'doc1' | 'doc2' | 'access-denied' | 'not-found';
  readonly at: string;
  readonly source: string;
}
interface ListingSpec {
  readonly items: string[];
  readonly truncated: boolean | 'unknown';
  readonly partial: boolean;
  readonly at: string;
  readonly source: string;
}
interface Spec {
  readonly slots: SlotSpec[];
  readonly listings: ListingSpec[];
  readonly deleted: boolean;
}

const atArb = fc.constantFrom(T0, T0, T0, STALE, 'unknown');
const sourceArb = fc.constantFrom('api', 'api2');
const slotArb: fc.Arbitrary<SlotSpec> = fc.record({ name: fc.constantFrom(...NAMES), outcome: fc.constantFrom('doc1', 'doc2', 'access-denied', 'not-found'), at: atArb, source: sourceArb });
const listingArb: fc.Arbitrary<ListingSpec> = fc.record({
  items: fc.subarray(NAMES),
  truncated: fc.constantFrom<boolean | 'unknown'>(false, false, true, 'unknown'),
  partial: fc.boolean(),
  at: atArb,
  source: sourceArb,
});
const specArb: fc.Arbitrary<Spec> = fc.record({ slots: fc.array(slotArb, { maxLength: 6 }), listings: fc.array(listingArb, { maxLength: 3 }), deleted: fc.boolean() });

function observationsOf(spec: Spec): Record<string, unknown>[] {
  const list: Record<string, unknown>[] = [obs({ id: 'role', subject: roleSubject('app'), at: '2026-11-29T00:00:00Z', content: { uniqueId: 'AROAEXAMPLEEXAMPLE01', name: 'app', path: '/' } })];
  if (spec.deleted) list.push(obs({ id: 'role-gone', subject: roleSubject('app'), outcome: 'not-found', code: 'NoSuchEntity', at: T0 }));
  spec.slots.forEach((s, i) => {
    const id = `s-${String(i)}`;
    const subject = inlineSlot(s.name);
    if (s.outcome === 'doc1' || s.outcome === 'doc2') list.push(obs({ id, subject, source: s.source, at: s.at, content: { documentFile: `${s.outcome}.json`, attachedPolicy: null } }));
    else list.push(obs({ id, subject, source: s.source, at: s.at, outcome: s.outcome, code: s.outcome === 'not-found' ? 'NoSuchEntity' : null }));
  });
  spec.listings.forEach((l, i) => {
    list.push(obs({ id: `l-${String(i)}`, subject: inlineListing(), source: l.source, at: l.at, content: listingContent(l.items, l.truncated, l.partial) }));
  });
  return list;
}

const FILES = { 'doc1.json': POLICY, 'doc2.json': POLICY_B };
/** The world, supplying the bytes of exactly the documents its observations name. */
function worldOf(observations: Record<string, unknown>[]): World {
  const w = world(observations, FILES);
  const named = new Set(w.snapshot.observations.flatMap((o) => o.documents.map((d) => d.file)));
  return { ...w, documents: new Map([...w.documents].filter(([f]) => named.has(f))) };
}

function adaptedOrThrow(w: World): M1OverlayAdapterOutput {
  const r = adaptM1Snapshot(w);
  if (!r.ok) throw new Error(JSON.stringify(r.issues.slice(0, 3)));
  return r.value;
}

const slotOf = (s: Snapshot, n: string) => s.policySlots.find((p) => p.slotKey.by === 'name' && p.slotKey.name === n);
const existence = (out: M1OverlayAdapterOutput, n: string): string => {
  const v = inspectM1Slot(out, ID, 'identity-inline', { by: 'name', name: n });
  if (!v.ok) throw new Error('inspect');
  return v.value.existence.observed.status;
};
const roleOwnerId = (s: Snapshot): string => s.identities.find((i) => i.entityType === 'role')?.identityId ?? ID;

describe('M1 adapter properties (generated synthetic worlds)', () => {
  it('genuine evidence is always accepted; observation order changes nothing but bundle positions', () => {
    fc.assert(
      fc.property(specArb, fc.integer({ min: 0, max: 1000 }), (spec, seed) => {
        const observations = observationsOf(spec);
        const shuffled = [...observations].sort((x, y) => ((String(x['observationId']).length * 31 + seed) % 7) - ((String(y['observationId']).length * 17 + seed) % 5));
        const a = adaptedOrThrow(worldOf(observations));
        const b = adaptedOrThrow(worldOf(shuffled));
        expect(b.subjects).toEqual(a.subjects);
        expect(b.slots).toEqual(a.slots);
        expect(b.listings).toEqual(a.listings);
        expect(b.overlay.bindings).toEqual(a.overlay.bindings);
        expect(b.overlay.listings).toEqual(a.overlay.listings);
        expect(b.state.records.map((r) => [r.recordId, r.key, r.observation])).toEqual(a.state.records.map((r) => [r.recordId, r.key, r.observation]));
      }),
      { numRuns: 60 },
    );
  });

  it('the overlay view of every M1 slot agrees with the M1 status as it applies now', () => {
    fc.assert(
      fc.property(specArb, (spec) => {
        const w = worldOf(observationsOf(spec));
        const out = adaptedOrThrow(w);
        const owner = roleOwnerId(w.snapshot);
        for (const slot of w.snapshot.policySlots) {
          if (slot.slotKey.by !== 'name') continue;
          const v = inspectM1Slot(out, owner, 'identity-inline', slot.slotKey);
          if (!v.ok) throw new Error('inspect');
          const now = currentSlotStatus(slot);
          const got = v.value.existence.observed.status;
          if (now === 'present' || now === 'present-content-unknown') expect(got).toBe('present');
          else if (now === 'known-absent') expect(got).toBe('known-absent');
          else expect(['unknown', 'conflicting']).toContain(got);
          if (slot.applicability.state !== 'current') expect(got).toBe('unknown');
        }
      }),
      { numRuns: 80 },
    );
  });

  it('absence is never stronger than M1: only from a current known-absent slot or a current complete listing', () => {
    fc.assert(
      fc.property(specArb, (spec) => {
        const w = worldOf(observationsOf(spec));
        const out = adaptedOrThrow(w);
        if (spec.deleted) return;
        const listing = w.snapshot.listings.find((l) => l.owner === ID);
        const complete = listing !== undefined && currentListingCompleteness(listing) === 'complete';
        for (const n of PROBES) {
          if (existence(out, n) !== 'known-absent') continue;
          const slot = slotOf(w.snapshot, n);
          if (slot !== undefined) expect(currentSlotStatus(slot)).toBe('known-absent');
          else {
            expect(complete).toBe(true);
            expect(listing?.items.some((i) => i.by === 'name' && i.name === n)).toBe(false);
          }
        }
      }),
      { numRuns: 80 },
    );
  });

  it('a listing is declared complete exactly when M1 observed it complete and it is current', () => {
    fc.assert(
      fc.property(specArb, (spec) => {
        const w = worldOf(observationsOf(spec));
        const out = adaptedOrThrow(w);
        for (const l of w.snapshot.listings) {
          const entry = out.listings.find((e) => e.slotClass === l.slotClass && e.subject === encodeM1Subject(l.owner));
          expect(entry?.declared).toBe(currentListingCompleteness(l) === 'complete' ? 'complete' : 'incomplete');
          expect(entry?.observedCompleteness).toBe(l.completeness);
          expect(entry?.members).toEqual(l.items);
        }
      }),
      { numRuns: 80 },
    );
  });

  it('checked round trip: serialize and read give the same output', () => {
    fc.assert(
      fc.property(specArb, (spec) => {
        const out = adaptedOrThrow(worldOf(observationsOf(spec)));
        const bytes = serializeM1AdapterOutput(out);
        if (!bytes.ok) throw new Error('serialize');
        const back = readM1AdapterOutput(bytes.value);
        expect(back.ok && back.value.artifactDigest).toBe(out.artifactDigest);
      }),
      { numRuns: 40 },
    );
  });
});
