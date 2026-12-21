// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What is known of the slots of one owner and class, with and without time:
 * closed or open, and why. No write, no removal and no number of known slots
 * decides it. Generic synthetic records only.
 */
import { describe, expect, it } from 'vitest';
import { STATE_OVERLAY_LIMITS, SlotClassView, SlotClassViewAsOf, type EvidenceState, type ObservedRecord, type SlotRef, type StateOverlay } from '../../src/domain/index.js';
import { assessStateFreshness, listSlots, listSlotsAsOf, serializeEvidenceState, serializeStateOverlay, viewSlot, viewSlotAsOf, viewSlotClass, viewSlotClassAsOf } from '../../src/evidence/index.js';
import { HOUR, ago, assess, got, policyDoc, refused, type PolicyParts } from './freshness-world.js';
import { SCOPE, codes, issuesOf, key, named, ok, overlayOn, put, remove, single, write } from './overlay-world.js';
import { AT, must, present, rec, seed, unavailable } from './state-world.js';

const OLD = ago(2 * HOUR);
const owner = (subject = 'a', subjectKind = 'item'): { subjectKind: string; subject: string } => ({ subjectKind, subject });
const X = named('a', 'label', 'x');
const Y = named('a', 'label', 'y');
/** Never bound; written only where a test says so. */
const W = named('a', 'label', 'w');

interface World { readonly base: EvidenceState; readonly overlay: StateOverlay }

/** Owner `a` with slots x and y bound; `declared` is its listing, over records l1, l2, … observed at the given times. */
function world(declared: 'complete' | 'incomplete' | null, basisAt: readonly string[] = [AT], extra: { records?: ObservedRecord[]; bindings?: unknown[] } = {}): World {
  const basis = basisAt.map((at, i) => rec(`l${String(i + 1).padStart(2, '0')}`, 'a', `listing-${String(i + 1)}`, present(true), { at }));
  const base = seed([rec('x1', 'a', 'label-x', present('red')), rec('y1', 'a', 'label-y', present('blue')), ...basis, ...(extra.records ?? [])]);
  const overlay = overlayOn(base, {
    bindings: [{ slot: X, key: key('a', 'label-x') }, { slot: Y, key: key('a', 'label-y') }, ...(extra.bindings ?? [])],
    listings: declared === null ? [] : [{ owner: owner(), slotClass: 'label', completeness: declared, basis: basis.map((r) => r.recordId) }],
  });
  return { base, overlay };
}

const query = (slotClass = 'label', of = owner()): Record<string, unknown> => ({ owner: of, slotClass });
const page = (slotClass = 'label', of = owner()): Record<string, unknown> => ({ ...query(slotClass, of), after: null, limit: 256 });
const known = (w: World, slotClass = 'label', of = owner()): SlotClassView => ok(viewSlotClass(w.overlay, w.base, query(slotClass, of)));
const knownAt = (w: World, parts: PolicyParts = {}, slotClass = 'label', of = owner()): SlotClassViewAsOf => got(viewSlotClassAsOf(w.overlay, w.base, assess(w.base, parts), query(slotClass, of)));
const after = (w: World, ...sets: readonly unknown[][]): World => ({ base: w.base, overlay: sets.reduce<StateOverlay>((o, writes, i) => write(o, `ws-${String(o.generation)}-${String(i)}`, writes), w.overlay) });
const statusOf = (w: World, slot: SlotRef): string => ok(viewSlot(w.overlay, w.base, slot)).observed.status;
/** Everything of a time-aware view that does not name the overlay it was read from. */
const content = (v: SlotClassViewAsOf): unknown => ({ ...v, assessment: null });

describe('class knowledge', () => {
  it('names each case, with the declaration it follows from', () => {
    const complete = world('complete');
    expect(known(complete)).toEqual({ owner: owner(), slotClass: 'label', cardinality: 'multi', knowledge: 'closed', reason: 'listing-complete', declared: { completeness: 'complete', origin: 'declared', basis: ['l01'] } });
    expect(known(world('incomplete'))).toEqual({ owner: owner(), slotClass: 'label', cardinality: 'multi', knowledge: 'open', reason: 'listing-incomplete', declared: { completeness: 'incomplete', origin: 'declared', basis: ['l01'] } });
    expect(known(world(null))).toEqual({ owner: owner(), slotClass: 'label', cardinality: 'multi', knowledge: 'open', reason: 'listing-undeclared', declared: { completeness: 'incomplete', origin: 'undeclared', basis: [] } });
    expect(known(complete, 'primary')).toEqual({ owner: owner(), slotClass: 'primary', cardinality: 'singleton', knowledge: 'closed', reason: 'singleton', declared: { completeness: 'complete', origin: 'singleton', basis: [] } });
    // An owner the overlay says nothing about, and a class of another subject kind.
    expect(known(complete, 'label', owner('nobody'))).toMatchObject({ knowledge: 'open', reason: 'listing-undeclared' });
    expect(known(complete, 'tag', owner('s1', 'service'))).toMatchObject({ knowledge: 'open', reason: 'listing-undeclared' });
    for (const v of [known(complete), known(world(null)), known(complete, 'primary')]) expect(SlotClassView.parse(v)).toEqual(v);
  });

  it('agrees with the slot views and the listing, whose declaration it reads', () => {
    for (const [declared, status] of [['complete', 'known-absent'], ['incomplete', 'unknown'], [null, 'unknown']] as const) {
      const w = world(declared);
      const listed = ok(listSlots(w.overlay, w.base, page()));
      expect(known(w).declared).toEqual({ completeness: listed.completeness, origin: listed.completenessOrigin, basis: listed.basis });
      expect(statusOf(w, W)).toBe(status);
      expect(known(w).knowledge).toBe(status === 'known-absent' ? 'closed' : 'open');
    }
  });

  it('reads the declaration of the class that is asked for, not of another class of the owner', () => {
    const { base } = world('complete');
    const scope = { ...SCOPE, slotClasses: [...SCOPE.slotClasses, { slotClass: 'mark', subjectKind: 'item', cardinality: 'multi' }] };
    for (const [declared, other] of [['label', 'mark'], ['mark', 'label']] as const) {
      const w = { base, overlay: overlayOn(base, { scope, bindings: [], listings: [{ owner: owner(), slotClass: declared, completeness: 'complete', basis: ['l01'] }] }) };
      expect([known(w, declared).reason, known(w, other).reason, known(w, declared, owner('b')).reason]).toEqual(['listing-complete', 'listing-undeclared', 'listing-undeclared']);
      expect([statusOf(w, named('a', declared, 'w')), statusOf(w, named('a', other, 'w'))]).toEqual(['known-absent', 'unknown']);
      expect(knownAt(w, {}, other).reason).toBe('listing-undeclared');
    }
  });

  it('knows the position of a singleton class, not its content', () => {
    const records = [rec('p1', 'a', 'primary', unavailable())];
    for (const w of [world(null), world(null, [], { records, bindings: [{ slot: single('a'), key: key('a', 'primary') }] })]) {
      expect(known(w, 'primary')).toMatchObject({ knowledge: 'closed', reason: 'singleton' });
      expect(ok(viewSlot(w.overlay, w.base, single('a')))).toMatchObject({ observed: { status: 'unknown' }, resolved: { status: 'unknown' } });
    }
    const w = world(null, [], { records: [rec('p1', 'a', 'primary', present('one'))], bindings: [{ slot: single('a'), key: key('a', 'primary') }] });
    expect(known(w, 'primary')).toMatchObject({ knowledge: 'closed', reason: 'singleton' });
  });

  it('refuses what the other views refuse', () => {
    const { base, overlay } = world('complete');
    expect(issuesOf(viewSlotClass(overlay, base, query('nothing')))).toMatchObject([{ code: 'out-of-scope-slot-class', pointer: '/query/slotClass' }]);
    expect(issuesOf(viewSlotClass(overlay, base, query('tag')))).toMatchObject([{ code: 'out-of-scope-subject-kind', pointer: '/query/owner/subjectKind' }]);
    for (const q of [null, {}, { ...query(), after: null }, { ...query(), slotClass: 7 }, { ...query(), owner: { subject: 'a' } }]) expect(codes(viewSlotClass(overlay, base, q))).toEqual(['malformed']);
    expect(codes(viewSlotClass({ ...overlay }, base, query()))).toEqual(['unvalidated-state']);
    expect(codes(viewSlotClass(overlay, { ...base }, query()))).toEqual(['unvalidated-base']);
    expect(codes(viewSlotClass(overlay, world('incomplete', [AT, AT]).base, query()))).toEqual(['base-mismatch']);
    // The listing gives the same answers for the same queries.
    expect(issuesOf(listSlots(overlay, base, page('tag')))).toEqual(issuesOf(viewSlotClass(overlay, base, query('tag'))));
    expect(issuesOf(listSlots(overlay, base, page('nothing')))).toEqual(issuesOf(viewSlotClass(overlay, base, query('nothing'))));
  });

  it('is frozen, equal on every call, and changes no input', () => {
    const w = world('complete');
    const [state, overlay] = [must(serializeEvidenceState(w.base)), ok(serializeStateOverlay(w.overlay))];
    const v = known(w);
    expect(Object.isFrozen(v) && Object.isFrozen(v.owner) && Object.isFrozen(v.declared) && Object.isFrozen(v.declared.basis)).toBe(true);
    expect(known(w)).toEqual(v);
    knownAt(w);
    expect(must(serializeEvidenceState(w.base))).toEqual(state);
    expect(ok(serializeStateOverlay(w.overlay))).toEqual(overlay);
  });
});

describe('class knowledge at the analysis time', () => {
  it('keeps a class closed only while every basis record is fresh', () => {
    const fresh = world('complete', [AT, ago(HOUR)]);
    expect(knownAt(fresh)).toMatchObject({ knowledge: 'closed', reason: 'listing-complete', observed: { knowledge: 'closed', reason: 'listing-complete' }, listing: { completeness: 'complete', downgradedBy: [] } });
    for (const [time, freshness] of [[OLD, 'stale'], ['unknown', 'time-unknown'], [ago(-61), 'after-analysis-time']] as const) {
      const w = world('complete', [AT, time]);
      const v = knownAt(w);
      expect(v).toMatchObject({ knowledge: 'open', reason: 'listing-not-fresh', observed: { knowledge: 'closed', reason: 'listing-complete' } });
      expect(v.listing).toEqual({ declared: { completeness: 'complete', origin: 'declared', basis: ['l01', 'l02'] }, basis: [{ recordId: 'l01', freshness: 'fresh' }, { recordId: 'l02', freshness }], completeness: 'incomplete', downgradedBy: [{ recordId: 'l02', freshness }] });
      expect(known(w)).toMatchObject({ knowledge: 'closed' });
      expect(SlotClassViewAsOf.parse(v)).toEqual(v);
    }
  });

  it('never closes an open class, whatever the age of its evidence', () => {
    for (const at of [AT, OLD]) {
      expect(knownAt(world('incomplete', [at]))).toMatchObject({ knowledge: 'open', reason: 'listing-incomplete', observed: { knowledge: 'open', reason: 'listing-incomplete' }, listing: { downgradedBy: [] } });
    }
    expect(knownAt(world(null))).toMatchObject({ knowledge: 'open', reason: 'listing-undeclared' });
    // Observations against the listing expire; the declaration does not change.
    const stale = world('incomplete', [AT], { records: [rec('x2', 'a', 'label-x', present('green'), { at: OLD, source: 'src-b' })] });
    expect(statusOf(stale, X)).toBe('conflicting');
    expect(got(viewSlotAsOf(stale.overlay, stale.base, assess(stale.base), X)).current.status).toBe('present');
    expect(knownAt(stale)).toMatchObject({ knowledge: 'open', reason: 'listing-incomplete' });
  });

  it('keeps the position of a singleton class when the evidence about its content expired', () => {
    const w = world(null, [], { records: [rec('p1', 'a', 'primary', present('one'), { at: OLD })], bindings: [{ slot: single('a'), key: key('a', 'primary') }] });
    expect(knownAt(w, {}, 'primary')).toMatchObject({ knowledge: 'closed', reason: 'singleton', observed: { knowledge: 'closed', reason: 'singleton' } });
    expect(got(viewSlotAsOf(w.overlay, w.base, assess(w.base), single('a'))).current).toMatchObject({ status: 'unknown', unknownReason: 'not-fresh' });
  });

  it('agrees with the slot views and the listing at the same time', () => {
    for (const [declared, at] of [['complete', AT], ['complete', OLD], ['incomplete', AT], [null, AT]] as const) {
      const w = world(declared, [at]);
      const a = assess(w.base);
      const v = got(viewSlotClassAsOf(w.overlay, w.base, a, query()));
      expect(v.listing).toEqual(got(listSlotsAsOf(w.overlay, w.base, a, page())).listing);
      const slot = got(viewSlotAsOf(w.overlay, w.base, a, W));
      expect(slot.current.status).toBe(v.knowledge === 'closed' ? 'known-absent' : 'unknown');
      expect(slot.current.listing).toEqual(v.listing);
      expect(v.assessment).toEqual(slot.assessment);
      if (v.reason === 'listing-not-fresh') expect(slot.current.unknownReason).toBe('listing-not-fresh');
    }
  });

  it('needs an assessment of the same state, computed by its module', () => {
    const w = world('complete');
    const foreign = assess(world('complete', [AT, AT]).base);
    expect(refused(viewSlotClassAsOf(w.overlay, w.base, foreign, query()))).toEqual(['state-mismatch']);
    expect(refused(viewSlotClassAsOf(w.overlay, w.base, { ...assess(w.base) }, query()))).toEqual(['unvalidated-assessment']);
    expect(refused(viewSlotClassAsOf(w.overlay, w.base, assess(w.base), query('nothing')))).toEqual(['out-of-scope-slot-class']);
    expect(refused(viewSlotClassAsOf({ ...w.overlay }, w.base, assess(w.base), query()))).toEqual(['unvalidated-state']);
    // Another policy, another answer: the assessment decides, no clock does.
    const old = world('complete', [OLD]);
    const wide = assessStateFreshness(old.base, policyDoc({ defaultMaxAgeSeconds: 3 * HOUR }));
    expect(got(viewSlotClassAsOf(old.overlay, old.base, got(wide), query())).knowledge).toBe('closed');
    expect(knownAt(old).knowledge).toBe('open');
  });

  it('judges the largest basis a listing can have', () => {
    const times = Array.from({ length: STATE_OVERLAY_LIMITS.maxBasis }, (_, i) => (i === STATE_OVERLAY_LIMITS.maxBasis - 1 ? OLD : AT));
    const v = knownAt(world('complete', times));
    expect([v.listing.basis.length, v.listing.downgradedBy.length, v.knowledge]).toEqual([STATE_OVERLAY_LIMITS.maxBasis, 1, 'open']);
    expect(codes(viewSlotClass(world('complete').overlay, world('complete').base, { ...query(), slotClass: 'x'.repeat(5000) }))).not.toEqual([]);
  });
});

describe('frame: writes and class knowledge', () => {
  it('leaves an open class open, and an unwritten slot unknown, after puts and removals', () => {
    for (const w of [world('incomplete'), world(null), world('complete', [OLD])]) {
      const [before, beforeAt] = [known(w), content(knownAt(w))];
      const n = after(w, [put(W, 'new')], [remove(X)], [remove(W), put(Y, 'other')]);
      expect(known(n)).toEqual(before);
      expect(content(knownAt(n))).toEqual(beforeAt);
      const other = named('a', 'label', 'other');
      expect(got(viewSlotAsOf(n.overlay, n.base, assess(n.base), other)).resolved).toEqual({ status: 'unknown', value: null, origin: 'none' });
    }
  });

  it('does not close an open class when every enumerated slot is removed', () => {
    const w = world('incomplete');
    const listed = ok(listSlots(w.overlay, w.base, page())).entries.map((e) => e.slot);
    expect(listed).toHaveLength(2);
    const n = after(w, listed.map(remove));
    expect(ok(listSlots(n.overlay, n.base, page())).entries.map((e) => e.resolved)).toEqual(listed.map(() => ({ status: 'known-absent', value: null, origin: 'modelled' })));
    expect(known(n)).toEqual(known(w));
    expect(ok(listSlots(n.overlay, n.base, page()))).toMatchObject({ completeness: 'incomplete', total: 2 });
    expect(ok(viewSlot(n.overlay, n.base, W)).resolved.status).toBe('unknown');
    // Also when nothing was enumerated in the first place.
    expect(known(after(w, listed.map(remove)), 'label', owner('b'))).toMatchObject({ knowledge: 'open', reason: 'listing-undeclared' });
  });

  it('leaves a closed class closed after additions and removals', () => {
    const w = world('complete');
    const n = after(w, [put(W, 'new'), put(named('a', 'label', 'v'), 'more')], [remove(X), remove(W)], [put(X, 'back')]);
    expect(known(n)).toEqual(known(w));
    expect(content(knownAt(n))).toEqual(content(knownAt(w)));
    expect(ok(viewSlot(n.overlay, n.base, named('a', 'label', 'other'))).observed).toMatchObject({ status: 'known-absent', origin: 'listing' });
  });

  it('models the removal of a singleton as its own absence, and nothing else', () => {
    const w = world(null, [AT], { records: [rec('p1', 'a', 'primary', unavailable())], bindings: [{ slot: single('a'), key: key('a', 'primary') }] });
    const n = after(w, [remove(single('a'))]);
    const v = ok(viewSlot(n.overlay, n.base, single('a')));
    // The content was unknown and stays unknown as an observation: the removal is a hypothesis, not a fact about the account.
    expect(v.observed).toEqual(ok(viewSlot(w.overlay, w.base, single('a'))).observed);
    expect(v.observed.status).toBe('unknown');
    expect(v.modelled).toMatchObject({ status: 'known-absent', authority: 'hypothetical' });
    expect(v.resolved).toEqual({ status: 'known-absent', value: null, origin: 'modelled' });
    expect(known(n, 'primary')).toEqual(known(w, 'primary'));
    expect(ok(viewSlot(n.overlay, n.base, single('b'))).resolved.status).toBe('unknown');
    expect(known(n)).toEqual(known(w));
  });

  it('leaves every other slot, owner and class as it was', () => {
    const w = world('incomplete', [AT], { records: [rec('b1', 'b', 'label-x', present('green'))], bindings: [{ slot: named('b', 'label', 'x'), key: key('b', 'label-x') }] });
    const n = after(w, [put(W, 'new'), remove(X)]);
    for (const slot of [Y, named('b', 'label', 'x'), named('b', 'label', 'w'), single('a'), named('s1', 'tag', 'q', 'service')]) expect(ok(viewSlot(n.overlay, n.base, slot))).toEqual(ok(viewSlot(w.overlay, w.base, slot)));
    expect(ok(viewSlot(n.overlay, n.base, X)).observed).toEqual(ok(viewSlot(w.overlay, w.base, X)).observed);
    expect(n.overlay.listings).toEqual(w.overlay.listings);
    expect(n.overlay.base).toEqual(w.overlay.base);
  });

  it('gives each branch its own hypothetical slots and the same knowledge', () => {
    const w = world('incomplete');
    const left = after(w, [remove(X), put(W, 'left')]);
    const right = after(w, [put(X, 'right')]);
    expect(ok(viewSlot(right.overlay, right.base, W))).toEqual(ok(viewSlot(w.overlay, w.base, W)));
    expect(ok(viewSlot(left.overlay, left.base, X)).resolved.status).toBe('known-absent');
    expect(ok(viewSlot(right.overlay, right.base, X)).resolved).toMatchObject({ status: 'present', value: 'right' });
    for (const n of [left, right]) expect(known(n)).toEqual(known(w));
  });

  it('has no write for slots that nobody identified', () => {
    // An effect on unidentified slots cannot be written down: whoever finds one has to refuse it.
    const w = world('incomplete');
    const anything = { subjectKind: 'item', subject: 'a', slotClass: 'label' };
    for (const bad of [{ op: 'remove', slot: anything }, { op: 'remove', slot: { ...anything, slotKey: { by: 'any' } } }, { op: 'clear', slot: anything }, { op: 'remove', slot: { ...anything, slotKey: { by: 'singleton' } } }]) expect(() => write(w.overlay, 'bad', [bad])).toThrow(/malformed|singleton-violation/);
    expect(SCOPE.slotClasses.find((c) => c.slotClass === 'label')?.cardinality).toBe('multi');
  });
});
