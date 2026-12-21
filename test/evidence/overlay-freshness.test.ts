// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * State freshness (M4a): time-aware views of slots and listings. Observed,
 * current, modelled and resolved content stay apart; a complete listing
 * lasts as long as every record of its basis. Generic synthetic records only.
 */
import { describe, expect, it } from 'vitest';
import { ListingViewAsOf, SlotViewAsOf, type EvidenceState, type ObservedRecord, type SlotRef, type StateOverlay } from '../../src/domain/index.js';
import { listSlots, listSlotsAsOf, serializeEvidenceState, serializeStateOverlay, viewSlot, viewSlotAsOf } from '../../src/evidence/index.js';
import { HOUR, ago, assess, got, refused, type PolicyParts } from './freshness-world.js';
import { key, named, ok, overlayOn, put, remove, single, write } from './overlay-world.js';
import { AT, absent, must, present, rec, seed, unavailable } from './state-world.js';

const OLD = ago(2 * HOUR);
const X = named('a', 'label', 'x');
/** An unbound name of the class. */
const W = named('a', 'label', 'w');
const OWNER = { subjectKind: 'item', subject: 'a' };

const listing = (basis: string[], completeness = 'complete'): Record<string, unknown> => ({ owner: OWNER, slotClass: 'label', completeness, basis });

interface World {
  readonly base: EvidenceState;
  readonly overlay: StateOverlay;
}

/** `content` is the record of the bound slot x; `basis` are listing records l1, l2, … with the given times. */
function world(content: ObservedRecord['observation'], contentAt: string, basisAt: readonly string[], completeness = 'complete'): World {
  const basis = basisAt.map((at, i) => rec(`l${String(i + 1)}`, 'a', `listing-${String(i + 1)}`, present(true), { at }));
  const base = seed([rec('c1', 'a', 'label-x', content, { at: contentAt }), ...basis]);
  const overlay = overlayOn(base, { bindings: [{ slot: X, key: key('a', 'label-x') }], listings: basis.length === 0 && completeness === 'complete' ? [] : [listing(basis.map((b) => b.recordId), completeness)] });
  return { base, overlay };
}

const slotAt = (w: World, slot: SlotRef, parts: PolicyParts = {}): SlotViewAsOf => got(viewSlotAsOf(w.overlay, w.base, assess(w.base, parts), slot));
const listAt = (w: World, parts: PolicyParts = {}, after: string | null = null, limit = 256): ListingViewAsOf => got(listSlotsAsOf(w.overlay, w.base, assess(w.base, parts), { owner: OWNER, slotClass: 'label', after, limit }));
const over = (w: World, ...writes: unknown[]): World => ({ base: w.base, overlay: write(w.overlay, 'ws-1', writes) });

describe('state freshness: slots', () => {
  it('takes a bound slot from its fresh key, and leaves the untimed view as it is', () => {
    const w = world(present('red'), AT, [AT]);
    const v = slotAt(w, X);
    expect(v.current).toMatchObject({ status: 'present', origin: 'binding', value: present('red'), unknownReason: null, listing: null, key: { status: 'observed', records: ['c1'] } });
    expect(v.resolved).toEqual({ status: 'present', value: 'red', origin: 'observed' });
    const untimed = ok(viewSlot(w.overlay, w.base, X));
    expect(v.observed).toEqual(untimed.observed);
    expect(v.resolved).toEqual(untimed.resolved);
    expect(SlotViewAsOf.parse(v)).toEqual(v);
    expect(slotAt(world(absent, AT, [AT]), X).current).toMatchObject({ status: 'known-absent', origin: 'binding', value: absent, unknownReason: null });
  });

  it('never replaces a bound slot whose evidence is stale or unavailable by an absence from a complete listing', () => {
    for (const [content, at, unknownReason] of [[present('red'), OLD, 'not-fresh'], [absent, OLD, 'not-fresh'], [present('red'), 'unknown', 'not-fresh'], [unavailable(), AT, 'unavailable']] as const) {
      const w = world(content, at, [AT]);
      const v = slotAt(w, X);
      expect(v.current).toMatchObject({ status: 'unknown', origin: 'binding', value: null, unknownReason, listing: null });
      expect(v.resolved).toEqual({ status: 'unknown', value: null, origin: 'observed' });
      expect(listAt(w).listing.completeness).toBe('complete');
      expect(listAt(w).entries[0]?.current).toEqual(v.current);
    }
  });

  it('shows a stale presence as observed content and not as current content', () => {
    const v = slotAt(world(present('red'), OLD, [AT]), X);
    expect(v.observed).toMatchObject({ status: 'present', value: present('red'), records: ['c1'] });
    expect(v.current.key).toMatchObject({ unknownReason: 'not-fresh', excluded: [{ recordId: 'c1', freshness: 'stale' }], observed: { status: 'observed' } });
  });

  it('keeps a conflict among fresh records, and one side of a conflict when only it is fresh', () => {
    const build = (t1: string, t2: string): World => {
      const base = seed([rec('c1', 'a', 'label-x', present('red'), { at: t1 }), rec('c2', 'a', 'label-x', absent, { at: t2, source: 'src-b' })]);
      return { base, overlay: overlayOn(base, { bindings: [{ slot: X, key: key('a', 'label-x') }], listings: [] }) };
    };
    expect(slotAt(build(AT, AT), X)).toMatchObject({ observed: { status: 'conflicting' }, current: { status: 'conflicting', value: null, unknownReason: null }, resolved: { status: 'conflicting', value: null, origin: 'observed' } });
    const half = slotAt(build(OLD, AT), X);
    expect(half).toMatchObject({ observed: { status: 'conflicting' }, current: { status: 'known-absent', value: absent }, resolved: { status: 'known-absent', value: null, origin: 'observed' } });
    expect(half.current.key?.originalConflict?.values).toHaveLength(2);
  });

  it('knows an unbound slot absent only while the listing is complete, and says why it is unknown', () => {
    expect(slotAt(world(present('red'), OLD, [AT]), W).current).toMatchObject({ status: 'known-absent', origin: 'listing', value: null, unknownReason: null, key: null, listing: { completeness: 'complete' } });
    const expired = slotAt(world(present('red'), AT, [OLD]), W);
    expect(expired.observed).toMatchObject({ status: 'known-absent', origin: 'listing' });
    expect(expired.current).toMatchObject({ status: 'unknown', origin: 'none', value: null, unknownReason: 'listing-not-fresh', listing: { completeness: 'incomplete', downgradedBy: [{ recordId: 'l1', freshness: 'stale' }] } });
    expect(expired.resolved).toEqual({ status: 'unknown', value: null, origin: 'none' });
    expect(slotAt(world(present('red'), AT, [AT], 'incomplete'), W).current).toMatchObject({ status: 'unknown', unknownReason: 'listing-incomplete', listing: { downgradedBy: [] } });
    expect(slotAt(world(present('red'), AT, []), W).current).toMatchObject({ status: 'unknown', unknownReason: 'listing-incomplete', listing: { declared: { completeness: 'incomplete', origin: 'undeclared', basis: [] }, basis: [] } });
    expect(slotAt(world(present('red'), AT, [AT]), single('a')).current).toMatchObject({ status: 'unknown', origin: 'none', unknownReason: 'unbound', key: null, listing: null });
  });

  it('keeps a hypothetical write apart from evidence: it is never fresh and never changes the current content', () => {
    const w = world(present('red'), OLD, [OLD]);
    const before = { x: slotAt(w, X), w: slotAt(w, W) };
    const written = over(w, put(X, 'blue'), put(W, 'new'));
    const removed = over(w, remove(X), remove(W));
    for (const [slot, was] of [[X, before.x], [W, before.w]] as const) {
      const value = slot === X ? 'blue' : 'new';
      const p = slotAt(written, slot);
      expect(p).toMatchObject({ modelled: { status: 'present', value, authority: 'hypothetical' }, resolved: { status: 'present', value, origin: 'modelled' } });
      const r = slotAt(removed, slot);
      // A modelled removal is not an observed absence.
      expect(r).toMatchObject({ modelled: { status: 'known-absent', value: null }, resolved: { status: 'known-absent', value: null, origin: 'modelled' }, current: { status: 'unknown' } });
      for (const v of [p, r]) {
        expect(v.current).toEqual(was.current);
        expect(v.observed).toEqual(was.observed);
      }
    }
    expect(assess(written.base)).toEqual(assess(w.base));
  });
});

describe('state freshness: listings', () => {
  it('stays complete only while every basis record is fresh, and names those that are not', () => {
    expect(listAt(world(present('red'), AT, [AT, ago(HOUR)])).listing).toEqual({
      declared: { completeness: 'complete', origin: 'declared', basis: ['l1', 'l2'] },
      basis: [{ recordId: 'l1', freshness: 'fresh' }, { recordId: 'l2', freshness: 'fresh' }],
      completeness: 'complete',
      downgradedBy: [],
    });
    for (const [time, freshness] of [[OLD, 'stale'], ['unknown', 'time-unknown'], [ago(-61), 'after-analysis-time']] as const) {
      const w = world(present('red'), AT, [AT, time]);
      const l = listAt(w).listing;
      expect(l).toEqual({
        declared: { completeness: 'complete', origin: 'declared', basis: ['l1', 'l2'] },
        basis: [{ recordId: 'l1', freshness: 'fresh' }, { recordId: 'l2', freshness }],
        completeness: 'incomplete',
        downgradedBy: [{ recordId: 'l2', freshness }],
      });
      expect(slotAt(w, W).current.listing).toEqual(l);
    }
  });

  it('takes no other fresh record as a replacement basis', () => {
    const base = seed([rec('l1', 'a', 'listing', present(true), { at: OLD }), rec('l2', 'a', 'listing', present(true), { at: AT })]);
    const w = { base, overlay: overlayOn(base, { bindings: [], listings: [listing(['l1'])] }) };
    expect(listAt(w).listing).toMatchObject({ basis: [{ recordId: 'l1', freshness: 'stale' }], completeness: 'incomplete' });
  });

  it('never completes a listing that was declared incomplete, also when the evidence against it expired', () => {
    // l2 contradicts l1; whoever declared the listing incomplete because of it did not record a reason that time can remove.
    const base = seed([rec('l1', 'a', 'listing', present('x'), { at: AT }), rec('l2', 'a', 'listing', present('y'), { at: OLD, source: 'src-b' })]);
    for (const basis of [['l1', 'l2'], ['l1'], []]) {
      const w = { base, overlay: overlayOn(base, { bindings: [], listings: [listing(basis, 'incomplete')] }) };
      expect(listAt(w).listing).toMatchObject({ declared: { completeness: 'incomplete', origin: 'declared', basis }, completeness: 'incomplete', downgradedBy: [] });
      expect(slotAt(w, W).current).toMatchObject({ status: 'unknown', unknownReason: 'listing-incomplete' });
    }
    const undeclared = { base, overlay: overlayOn(base, { bindings: [], listings: [] }) };
    expect(listAt(undeclared).listing).toEqual({ declared: { completeness: 'incomplete', origin: 'undeclared', basis: [] }, basis: [], completeness: 'incomplete', downgradedBy: [] });
  });

  it('counts the one position of a singleton class as complete and says nothing about its content', () => {
    const base = seed([rec('p1', 'a', 'primary', present('v'), { at: OLD })]);
    const overlay = overlayOn(base, { bindings: [{ slot: single('a'), key: key('a', 'primary') }], listings: [] });
    const page = got(listSlotsAsOf(overlay, base, assess(base), { owner: OWNER, slotClass: 'primary', after: null, limit: 1 }));
    expect(page).toMatchObject({ cardinality: 'singleton', total: 1, listing: { declared: { completeness: 'complete', origin: 'singleton', basis: [] }, completeness: 'complete', downgradedBy: [] } });
    expect(page.entries[0]?.current).toMatchObject({ status: 'unknown', unknownReason: 'not-fresh' });
  });

  it('keeps the slots, order, cursor, total and limits of the untimed listing, expired slots included', () => {
    const names = ['d', 'b', 'e', 'a', 'c'];
    const base = seed([...names.map((n, i) => rec(`c${String(i)}`, 'a', `label-${n}`, present(n), { at: i % 2 === 0 ? AT : OLD })), rec('l1', 'a', 'listing', present(true), { at: OLD })]);
    const overlay = write(overlayOn(base, { bindings: names.map((n) => ({ slot: named('a', 'label', n), key: key('a', `label-${n}`) })), listings: [listing(['l1'])] }), 'ws-1', [put(named('a', 'label', 'bb'), 1)]);
    const a = assess(base);
    const seen: string[] = [];
    let after: string | null = null;
    do {
      const query = { owner: OWNER, slotClass: 'label', after, limit: 2 };
      const page: ListingViewAsOf = got(listSlotsAsOf(overlay, base, a, query));
      const untimed = ok(listSlots(overlay, base, query));
      expect(ListingViewAsOf.parse(page)).toEqual(page);
      expect({ owner: page.owner, slotClass: page.slotClass, total: page.total, nextAfter: page.nextAfter, declared: page.listing.declared }).toEqual({
        owner: untimed.owner,
        slotClass: untimed.slotClass,
        total: 6,
        nextAfter: untimed.nextAfter,
        declared: { completeness: untimed.completeness, origin: untimed.completenessOrigin, basis: untimed.basis },
      });
      expect(page.entries.map((e) => ({ slot: e.slot, observed: e.observed, modelled: e.modelled }))).toEqual(untimed.entries.map((e) => ({ slot: e.slot, observed: e.observed, modelled: e.modelled })));
      for (const e of page.entries) {
        expect(got(viewSlotAsOf(overlay, base, a, e.slot))).toEqual({ assessment: page.assessment, ...e });
        seen.push(e.slot.slotKey.by === 'name' ? `${e.slot.slotKey.name}:${e.current.status}` : '');
      }
      after = page.nextAfter;
    } while (after !== null);
    expect(seen).toEqual(['a:unknown', 'b:unknown', 'bb:unknown', 'c:present', 'd:present', 'e:present']);
    expect(refused(listSlotsAsOf(overlay, base, a, { owner: OWNER, slotClass: 'label', after: null, limit: 257 }))).toEqual(['bounds']);
    expect(refused(listSlotsAsOf(overlay, base, a, { owner: OWNER, slotClass: 'other', after: null, limit: 1 }))).toEqual(['out-of-scope-slot-class']);
  });
});

describe('state freshness: overlay boundary', () => {
  const w = world(present('red'), AT, [AT]);
  const query = { owner: OWNER, slotClass: 'label', after: null, limit: 1 };

  it('names the overlay and the assessment it was computed from', () => {
    const a = assess(w.base);
    const binding = { assessmentDigest: a.assessmentDigest, stateDigest: w.base.stateDigest, policyDigest: a.policyDigest, asOf: AT, overlayDigest: w.overlay.overlayDigest };
    expect(slotAt(w, X).assessment).toEqual(binding);
    expect(listAt(w).assessment).toEqual(binding);
  });

  it('refuses an assessment of another state, a copied assessment, a copied overlay and another base', () => {
    const other = world(present('red'), OLD, [AT]);
    const a = assess(w.base);
    for (const [run, code] of [
      [(): unknown => viewSlotAsOf(w.overlay, w.base, assess(other.base), X), 'state-mismatch'],
      [(): unknown => listSlotsAsOf(w.overlay, w.base, assess(other.base), query), 'state-mismatch'],
      [(): unknown => viewSlotAsOf(w.overlay, w.base, { ...a }, X), 'unvalidated-assessment'],
      [(): unknown => listSlotsAsOf(w.overlay, w.base, { ...a }, query), 'unvalidated-assessment'],
      [(): unknown => viewSlotAsOf({ ...w.overlay }, w.base, a, X), 'unvalidated-state'],
      [(): unknown => viewSlotAsOf(w.overlay, { ...w.base }, a, X), 'unvalidated-base'],
      [(): unknown => viewSlotAsOf(w.overlay, other.base, assess(other.base), X), 'base-mismatch'],
      [(): unknown => viewSlotAsOf(w.overlay, w.base, a, named('a', 'none', 'x')), 'out-of-scope-slot-class'],
    ] as const) {
      expect(run()).toMatchObject({ ok: false, issues: [{ code }] });
    }
  });

  it('changes neither the state nor the overlay, and gives frozen, equal results on every call', () => {
    const bytes = { state: must(serializeEvidenceState(w.base)), overlay: ok(serializeStateOverlay(w.overlay)) };
    const first = { slot: slotAt(w, X), list: listAt(w) };
    expect({ slot: slotAt(w, X), list: listAt(w) }).toEqual(first);
    for (const part of [first.slot, first.slot.current, first.slot.current.key, first.list, first.list.entries, first.list.listing.basis]) expect(Object.isFrozen(part)).toBe(true);
    expect({ state: must(serializeEvidenceState(w.base)), overlay: ok(serializeStateOverlay(w.overlay)) }).toEqual(bytes);
  });
});
