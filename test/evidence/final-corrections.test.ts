// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Regression tests for the M1 final targeted corrections:
 *  - M1-R1.1 observed presence versus current applicability of slots and
 *    listings, for current, unknown, unresolved, superseded and
 *    evidenced-absent owners; the consistency window after analysisAsOf;
 *  - M1-R2.1 direct slot evidence contradicting a complete listing.
 */
import { describe, expect, it } from 'vitest';
import { currentListingCompleteness, currentSlotStatus } from '../../src/evidence/index.js';
import { ListingCoverage, PolicySlot, type Snapshot } from '../../src/domain/index.js';
import { T0, obs, roleOwner, roleSubject, snapshotOf } from './helpers.js';

const POLICY = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}';
const ID = 'AROAEXAMPLEEXAMPLE01';
const OLD = 'AROAOLDOLDOLDOLDOLD1';
const NEW = 'AROANEWNEWNEWNEWNEW1';
const STALE = '2026-10-01T00:00:00Z';
/** AS_OF is 2026-12-01T00:00:00Z with a 300 s consistency window. */
const WITHIN_WINDOW = '2026-12-01T00:04:00Z';
const AFTER_WINDOW = '2026-12-01T00:10:00Z';

const roleObs = (uniqueId: string, at: string): Record<string, unknown> => obs({ subject: roleSubject('app'), at, content: { uniqueId, name: 'app', path: '/' } });
const absent = (at: string): Record<string, unknown> => obs({ subject: roleSubject('app'), outcome: 'not-found', code: 'NoSuchEntity', at });
const slotObs = (name: string, at: string = T0, owner = roleOwner('app')): Record<string, unknown> =>
  obs({ subject: { kind: 'policy-slot', owner, slotClass: 'identity-inline', slotKey: { by: 'name', name } }, at, content: { documentFile: 'p.json', attachedPolicy: null } });
const deniedSlot = (name: string, at: string = T0): Record<string, unknown> =>
  obs({ subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'identity-inline', slotKey: { by: 'name', name } }, at, outcome: 'access-denied', code: 'AccessDenied' });
const listing = (items: string[], at: string = T0): Record<string, unknown> =>
  obs({
    subject: { kind: 'slot-listing', owner: roleOwner('app'), slotClass: 'identity-inline' },
    at,
    content: { pagination: { pagesFetched: 1, truncated: false }, filters: [], partialResults: false, items: items.map((name) => ({ by: 'name', name })) },
  });

const slotNamed = (s: Snapshot, name: string): Snapshot['policySlots'][number] => {
  const found = s.policySlots.filter((p) => p.slotKey.by === 'name' && p.slotKey.name === name);
  if (found.length !== 1 || found[0] === undefined) throw new Error(`expected one slot ${name}, found ${String(found.length)}`);
  return found[0];
};
const listingCoverage = (s: Snapshot): Snapshot['coverage'][number] | undefined => s.coverage.find((c) => c.evidenceClass === 'slot-listing');

/** A complete listing {a}, a direct slot a and a denied slot c, for an owner described by `ownerEvidence`. */
function scenario(ownerEvidence: Record<string, unknown>[], at: string = T0): Snapshot {
  return snapshotOf([...ownerEvidence, listing(['a'], at), slotObs('a', at), deniedSlot('c', at)], { 'p.json': POLICY });
}

describe('M1-R1.1 observed presence versus current applicability', () => {
  it('a current owner with fresh evidence: observed states apply now', () => {
    const s = scenario([roleObs(ID, T0)]);
    expect(slotNamed(s, 'a')).toMatchObject({ status: 'present', ownerExistence: 'current', applicability: { state: 'current', reason: null } });
    expect(slotNamed(s, 'c')).toMatchObject({ status: 'known-absent', applicability: { state: 'current' } });
    expect(s.listings[0]).toMatchObject({ completeness: 'complete', ownerExistence: 'current', applicability: { state: 'current' } });
    expect(currentSlotStatus(slotNamed(s, 'c'))).toBe('known-absent');
    expect(listingCoverage(s)?.completeness).toBe('complete');
    expect(s.blockers.map((b) => b.code)).not.toContain('not-currently-applicable');
  });

  it.each([
    ['unknown (stale-only owner evidence)', [roleObs(ID, STALE)], 'unknown', 'unknown'],
    ['unresolved (owner never observed)', [], 'unresolved', 'unknown'],
    ['superseded (owner recreated later)', [roleObs(OLD, '2026-11-25T00:00:00Z'), absent('2026-11-27T00:00:00Z'), roleObs(NEW, '2026-11-29T00:00:00Z')], 'superseded', 'historical'],
    ['evidenced-absent (owner deleted later)', [roleObs(ID, '2026-11-25T00:00:00Z'), absent('2026-11-28T00:00:00Z')], 'evidenced-absent', 'historical'],
  ] as const)('an owner whose existence is %s keeps the observations but establishes nothing current', (_name, ownerEvidence, existence, state) => {
    // Slot and listing observations of the superseded and absent cases are made during the owner's lifetime.
    const at = existence === 'superseded' || existence === 'evidenced-absent' ? '2026-11-25T12:00:00Z' : T0;
    const s = scenario([...ownerEvidence], at);
    const a = slotNamed(s, 'a');
    const c = slotNamed(s, 'c');
    const [l] = s.listings;
    // Observed states are preserved.
    expect(a.status).toBe('present');
    expect(c).toMatchObject({ status: 'known-absent', absenceJustification: { kind: 'complete-listing' } });
    expect(l?.completeness).toBe('complete');
    // Current applicability is separate and not current.
    for (const x of [a, c]) expect(x).toMatchObject({ ownerExistence: existence, applicability: { state } });
    expect(l).toMatchObject({ ownerExistence: existence, applicability: { state } });
    expect(currentSlotStatus(a)).toBe('unknown');
    expect(currentSlotStatus(c)).toBe('unknown');
    if (l !== undefined) expect(currentListingCompleteness(l)).toBe('unknown');
    expect(listingCoverage(s)?.completeness).toBe('unknown');
    expect(s.blockers.find((b) => b.code === 'not-currently-applicable')?.evidence).toEqual(expect.arrayContaining([a.slotId, c.slotId, l?.listingId]));
  });

  it('current owner but stale slot evidence: not current', () => {
    const s = snapshotOf([roleObs(ID, T0), slotObs('a', STALE)], { 'p.json': POLICY });
    expect(slotNamed(s, 'a')).toMatchObject({ ownerExistence: 'current', freshness: 'stale', applicability: { state: 'unknown' } });
  });

  it('the schema enforces the contract: a current applicability needs a current owner and fresh evidence', () => {
    const s = scenario([roleObs(ID, STALE)]);
    const a = slotNamed(s, 'a');
    expect(PolicySlot.safeParse(a).success).toBe(true);
    expect(PolicySlot.safeParse({ ...a, applicability: { state: 'current', reason: null } }).success).toBe(false);
    expect(PolicySlot.safeParse({ ...a, applicability: { state: 'historical', reason: 'x' } }).success).toBe(false);
    const [l] = s.listings;
    expect(ListingCoverage.safeParse({ ...l, applicability: { state: 'current', reason: null } }).success).toBe(false);
  });

  describe('consistency window after analysisAsOf', () => {
    it('evidence within the window is fresh: treated as concurrent with the analysis time, it can establish current existence and applicability', () => {
      const s = scenario([roleObs(ID, WITHIN_WINDOW)], WITHIN_WINDOW);
      expect(s.observations.every((o) => o.freshness === 'fresh')).toBe(true);
      expect(s.identities[0]?.existence).toBe('current');
      expect(slotNamed(s, 'a').applicability.state).toBe('current');
    });

    it('evidence beyond the window is after-analysis-time: kept, never current', () => {
      const s = scenario([roleObs(ID, AFTER_WINDOW)], AFTER_WINDOW);
      expect(s.observations.every((o) => o.freshness === 'after-analysis-time')).toBe(true);
      expect(s.identities[0]?.existence).toBe('unknown');
      expect(slotNamed(s, 'a').applicability.state).toBe('unknown');
      expect(s.listings[0]).toMatchObject({ completeness: 'unknown', applicability: { state: 'unknown' } });
    });

    it('an absence within the window after fresh presence evidences absence at the analysis time', () => {
      const s = snapshotOf([roleObs(ID, T0), absent(WITHIN_WINDOW)]);
      expect(s.identities[0]?.existence).toBe('evidenced-absent');
    });
  });
});

describe('M1-R2.1 direct slot evidence contradicting a complete listing', () => {
  it('a complete listing {a} with a fresh direct observation of b loses completeness; unlisted c is not known absent', () => {
    const s = snapshotOf([roleObs(ID, T0), listing(['a']), slotObs('b'), deniedSlot('c')], { 'p.json': POLICY });
    const [l] = s.listings;
    expect(l).toMatchObject({ completeness: 'unknown', items: [{ by: 'name', name: 'a' }] });
    expect(l?.reasons).toContain('contradicted by direct slot evidence');
    const conflict = s.conflicts.find((c) => c.predicate === 'listing.completeness');
    expect(conflict).toMatchObject({ subject: l?.listingId, material: true, resolution: { state: 'unresolved' } });
    expect(conflict?.values).toHaveLength(2);
    expect(slotNamed(s, 'a').status).toBe('present-content-unknown');
    expect(slotNamed(s, 'b').status).toBe('present');
    expect(slotNamed(s, 'c')).toMatchObject({ status: 'unknown', absenceJustification: null });
    expect(s.policySlots.some((p) => p.status === 'known-absent')).toBe(false);
    expect(listingCoverage(s)?.completeness).toBe('unknown');
    expect(s.blockers.map((b) => b.code)).toEqual(expect.arrayContaining(['listing-incomplete', 'unresolved-conflict']));
    // Every original observation is kept.
    expect(s.observations).toHaveLength(4);
    expect(l?.parts[0]).toMatchObject({ usable: true, completeness: 'complete', itemCount: 1 });
  });

  it('a stale direct observation of an unlisted slot does not contradict a fresh complete listing', () => {
    const s = snapshotOf([roleObs(ID, T0), listing(['a']), slotObs('b', STALE), deniedSlot('c')], { 'p.json': POLICY });
    expect(s.listings[0]?.completeness).toBe('complete');
    expect(slotNamed(s, 'c').status).toBe('known-absent');
    expect(s.conflicts.some((c) => c.predicate === 'listing.completeness')).toBe(false);
  });

  it('a direct observation of a listed slot does not contradict the listing', () => {
    const s = snapshotOf([roleObs(ID, T0), listing(['a']), slotObs('a'), deniedSlot('c')], { 'p.json': POLICY });
    expect(s.listings[0]?.completeness).toBe('complete');
    expect(slotNamed(s, 'c').status).toBe('known-absent');
  });
});
