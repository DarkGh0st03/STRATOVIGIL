// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A complete listing observed at t says nothing of an incarnation created after
 * t. The time-bound membership view keeps a listing absence only for parties
 * described, with their unique id, no later than the listing and current at
 * the analysis time. Synthetic evidence only.
 */
import fc from 'fast-check';
import { describe, expect, it, vi } from 'vitest';
import { GroupMembershipViewAt as ViewAtSchema, type GroupEvidence, type GroupMembershipViewAt, type GroupOverlayAdapterOutput, type StateFreshnessAssessment } from '../../src/domain/index.js';
import { assessAdapterFreshness, assessStateFreshness, bindGroupMembershipEvidence, viewGroupMembershipAsOf, viewGroupMembershipAt, type GroupMembershipEvidence } from '../../src/evidence/index.js';
import { adapted } from './adapted-world.js';
import { policyDoc } from './freshness-world.js';
import { G, OTHER, U, World, gid, uid } from './group-world.js';
import { AS_OF } from './helpers.js';

vi.setConfig({ testTimeout: 60_000 });

type Side = 'group-membership' | 'user-group-membership';
type Type = 'group' | 'user';
/** Times of one day before the analysis time; the listings are observed at `LISTING`. */
const T = { first: '2026-11-30T00:30:00Z', deleted: '2026-11-30T01:00:00Z', before: '2026-11-30T06:00:00Z', listing: '2026-11-30T12:00:00Z', after: '2026-11-30T18:00:00Z' } as const;
const unique = (type: Type, n: number | null): string => (n === null ? 'unknown' : type === 'group' ? gid(n) : uid(n));
const id = (type: Type, name: string, n: number | null, account = '111111111111', partition = 'aws'): string => `aws:${partition}:${account}:-:${type}:${type}/${name}#${unique(type, n)}`;
const unresolved = (type: Type, name: string, pin = 'unpinned'): string => `unresolved:aws:${type}:arn:aws:iam::111111111111:${type}/${name}#${pin}`;

type Ref = readonly [name: string, n: number | null];

/** One identity of `type` in a listing of the fixed other party, seen from both directions. */
const SIDES = [
  {
    side: 'group-membership',
    type: 'user',
    list: (w: World, items: readonly Ref[], at: string = T.listing) => w.members(G('ops'), items.map(([name, n]) => ({ arn: U(name), userId: unique('user', n) })), { groupId: gid(1), at }),
    query: (key: string) => ({ group: id('group', 'ops', 1), user: key }),
    see: (w: World, name: string, n: number | null, at: string, gone = false) => w.user(U(name), unique('user', n), { at, outcome: gone ? 'not-found' : 'success' }),
  },
  {
    side: 'user-group-membership',
    type: 'group',
    list: (w: World, items: readonly Ref[], at: string = T.listing) => w.userGroups(U('henry'), items.map(([name, n]) => ({ arn: G(name), groupId: unique('group', n) })), { userId: uid(3), at }),
    query: (key: string) => ({ group: key, user: id('user', 'henry', 3) }),
    see: (w: World, name: string, n: number | null, at: string, gone = false) => w.group(G(name), unique('group', n), { at, outcome: gone ? 'not-found' : 'success' }),
  },
] as const;

const start = (): World => {
  const w = new World();
  w.group(G('ops'), gid(1), { at: T.first });
  w.user(U('henry'), uid(3), { at: T.first });
  return w;
};

interface Bound {
  readonly output: GroupOverlayAdapterOutput;
  readonly evidence: GroupEvidence;
  readonly bound: GroupMembershipEvidence;
  readonly assessment: StateFreshnessAssessment;
}

function bind(w: World): Bound {
  const { output, evidence } = adapted(w);
  const b = bindGroupMembershipEvidence(output, evidence);
  if (!b.ok) throw new Error(JSON.stringify(b.issues));
  const f = assessAdapterFreshness(output, policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: 7 * 86_400 }));
  if (!f.ok) throw new Error(JSON.stringify(f.issues));
  return { output, evidence, bound: b.value, assessment: f.value.assessment };
}

function at(b: Bound, query: unknown): GroupMembershipViewAt {
  const r = viewGroupMembershipAt(b.output, b.bound, b.assessment, query);
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  expect(ViewAtSchema.safeParse(r.value).success).toBe(true);
  return r.value;
}

const brief = (v: GroupMembershipViewAt): unknown[] => [v.status, v.unknownReason, v.slot.current.status];

describe.each(SIDES)('$side: a listing absence and the time of the parties', ({ side, type, list, query, see }) => {
  const of = (b: Bound, key: string): GroupMembershipViewAt => at(b, { observedBy: side, ...query(key) });
  const asOf = (b: Bound, key: string): unknown => {
    const r = viewGroupMembershipAsOf(b.output, b.assessment, { observedBy: side, ...query(key) });
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    return [r.value.status, r.value.unknownReason];
  };

  it('keeps the absence of parties described no later than the listing, and says when each was described', () => {
    const w = start();
    see(w, 'erin', 50, T.before);
    see(w, 'kim', 60, T.listing);
    see(w, 'lea', 70, T.before);
    list(w, [['lea', 70]]);
    const b = bind(w);
    for (const [name, n, when] of [['erin', 50, T.before], ['kim', 60, T.listing]] as const) {
      const v = of(b, id(type, name, n));
      expect(brief(v)).toEqual(['known-absent', null, 'known-absent']);
      expect(v.listing).toEqual({ inventoryId: b.output.group.listings.find((l) => l.slotClass === side)?.inventoryId, firstObservedAt: T.listing });
      const self = { existence: 'current', firstDescribedAt: when, describedByListingTime: true };
      const other = { existence: 'current', firstDescribedAt: T.first, describedByListingTime: true };
      expect(v.timing).toEqual(type === 'user' ? { group: other, user: self } : { group: self, user: other });
    }
    // A listed membership is what the time-aware view says, with nothing compared.
    expect(of(b, id(type, 'lea', 70))).toMatchObject({ status: 'present', unknownReason: null, listing: null, timing: null });
  });

  it('gives no absence for an incarnation described only after the listing', () => {
    const w = start();
    see(w, 'erin', 50, T.after);
    see(w, 'kim', 60, T.before);
    see(w, 'kim', 60, T.after);
    list(w, []);
    const b = bind(w);
    const v = of(b, id(type, 'erin', 50));
    expect(brief(v)).toEqual(['unknown', 'observed-after-listing', 'known-absent']);
    expect(v.timing?.[type]).toEqual({ existence: 'current', firstDescribedAt: T.after, describedByListingTime: false });
    // The view that ignores time still reads the key as absent: the difference is what this view adds.
    expect(asOf(b, id(type, 'erin', 50))).toEqual(['known-absent', null]);
    // One description before the listing is enough, whatever came after.
    expect(brief(of(b, id(type, 'kim', 60)))).toEqual(['known-absent', null, 'known-absent']);
  });

  it('gives no absence for a later incarnation under the name of a deleted one', () => {
    const w = start();
    see(w, 'erin', 50, T.first);
    see(w, 'erin', 50, T.deleted, true);
    see(w, 'erin', 51, T.after);
    list(w, []);
    const b = bind(w);
    const [old, recreated] = [of(b, id(type, 'erin', 50)), of(b, id(type, 'erin', 51))];
    expect(brief(recreated)).toEqual(['unknown', 'observed-after-listing', 'known-absent']);
    expect(brief(old)).toEqual(['unknown', 'party-not-current', 'known-absent']);
    expect(old.timing?.[type]).toEqual({ existence: 'superseded', firstDescribedAt: T.first, describedByListingTime: null });
    for (const key of [id(type, 'erin', 50), id(type, 'erin', 51)]) expect(asOf(b, key)).toEqual(['known-absent', null]);
  });

  it('gives no absence for a party never described, deleted, or out of scope', () => {
    const w = start();
    see(w, 'erin', 50, T.first);
    see(w, 'erin', 50, T.before, true);
    if (type === 'user') w.user(U('omar', OTHER), uid(80), { at: T.before });
    else w.group(G('omar', OTHER), gid(80), { at: T.before });
    list(w, []);
    const b = bind(w);
    expect(brief(of(b, id(type, 'zoe', 91)))).toEqual(['unknown', 'party-not-observed', 'known-absent']);
    expect(of(b, id(type, 'zoe', 91)).timing?.[type]).toEqual({ existence: 'not-observed', firstDescribedAt: null, describedByListingTime: null });
    const deleted = of(b, id(type, 'erin', 50));
    expect(brief(deleted)).toEqual(['unknown', 'party-not-current', 'known-absent']);
    expect(deleted.timing?.[type].existence).toBe('evidenced-absent');
    // Another account or partition: not an identity of this evidence, even when an out-of-scope observation describes it.
    for (const key of [id(type, 'omar', 80, OTHER), id(type, 'erin', 50, '111111111111', 'aws-cn')]) expect(brief(of(b, key))).toEqual(['unknown', 'party-not-observed', 'known-absent']);
  });

  it('gives no absence when no description of known time precedes the listing', () => {
    const w = start();
    see(w, 'erin', 50, 'unknown');
    see(w, 'erin', 50, T.after);
    see(w, 'kim', 60, 'unknown');
    see(w, 'kim', 60, T.before);
    list(w, []);
    const b = bind(w);
    const v = of(b, id(type, 'erin', 50));
    expect(brief(v)).toEqual(['unknown', 'observation-time-unknown', 'known-absent']);
    expect(v.timing?.[type]).toEqual({ existence: 'current', firstDescribedAt: T.after, describedByListingTime: false });
    expect(brief(of(b, id(type, 'kim', 60)))).toEqual(['known-absent', null, 'known-absent']);
  });

  it('dates a listing of several parts by its first part, and gives a party its earliest description', () => {
    const between = '2026-11-30T09:00:00Z';
    const w = start();
    see(w, 'erin', 50, T.first);
    see(w, 'erin', 50, T.after);
    see(w, 'kim', 60, T.after);
    see(w, 'kim', 60, between);
    list(w, [], T.before);
    list(w, [], T.listing);
    const b = bind(w);
    const erin = of(b, id(type, 'erin', 50));
    expect(brief(erin)).toEqual(['known-absent', null, 'known-absent']);
    expect(erin.listing?.firstObservedAt).toBe(T.before);
    expect(erin.timing?.[type]).toEqual({ existence: 'current', firstDescribedAt: T.first, describedByListingTime: true });
    // Described between the two parts: after the first observation of the listing.
    const kim = of(b, id(type, 'kim', 60));
    expect(brief(kim)).toEqual(['unknown', 'observed-after-listing', 'known-absent']);
    expect(kim.timing?.[type]).toEqual({ existence: 'current', firstDescribedAt: between, describedByListingTime: false });
  });

  it('gives a listing with a part of unknown time an unknown time, even when that part is not usable', () => {
    const w = start();
    see(w, 'erin', 50, T.before);
    list(w, [], 'unknown');
    list(w, [], T.listing);
    const b = bind(w);
    const v = of(b, id(type, 'erin', 50));
    expect(brief(v)).toEqual(['unknown', 'observation-time-unknown', 'known-absent']);
    expect(v.listing?.firstObservedAt).toBe('unknown');
    expect(v.timing?.[type]).toEqual({ existence: 'current', firstDescribedAt: T.before, describedByListingTime: null });
  });

  it('keeps the reasons of the identity view, and compares no time for them', () => {
    const w = start();
    see(w, 'erin', 50, T.before);
    see(w, 'erica', 50, T.before);
    list(w, [['erica', 50]]);
    const b = bind(w);
    const renamed = of(b, id(type, 'erin', 50));
    expect(brief(renamed)).toEqual(['unknown', 'possible-match', 'known-absent']);
    expect(renamed).toMatchObject({ listing: null, timing: null, possibleTotal: 1 });
    for (const key of [id(type, 'erin', null), unresolved(type, 'erin'), unresolved(type, 'erin', unique(type, 50))]) expect(of(b, key)).toMatchObject({ status: 'unknown', unknownReason: 'party-not-identified', listing: null, timing: null });
  });

  it('reads the listing of the asked direction only, and an expired listing establishes nothing', () => {
    const w = start();
    see(w, 'erin', 50, T.before);
    list(w, [], T.listing);
    const b = bind(w);
    const f = assessAdapterFreshness(b.output, policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: 3600 }));
    if (!f.ok) throw new Error(JSON.stringify(f.issues));
    const r = viewGroupMembershipAt(b.output, b.bound, f.value.assessment, { observedBy: side, ...query(id(type, 'erin', 50)) });
    expect(r.ok && [r.value.status, r.value.unknownReason, r.value.listing]).toEqual(['unknown', 'slot-unknown', null]);
    // The other direction has no listing of erin: nothing is known, and no time is compared.
    const otherSide: Side = side === 'group-membership' ? 'user-group-membership' : 'group-membership';
    expect(at(b, { observedBy: otherSide, ...query(id(type, 'erin', 50)) })).toMatchObject({ status: 'unknown', unknownReason: 'slot-unknown', listing: null, timing: null });
  });
});

describe('time-bound membership view: contract', () => {
  const world = (): World => {
    const w = start();
    w.user(U('erin'), uid(50), { at: T.before });
    w.members(G('ops'), [], { groupId: gid(1), at: T.listing });
    return w;
  };
  const b = bind(world());
  const q = { observedBy: 'group-membership', group: id('group', 'ops', 1), user: id('user', 'erin', 50) };

  it('binds only the group evidence the output was made from', () => {
    const codes = (r: ReturnType<typeof bindGroupMembershipEvidence>): unknown => (r.ok ? 'ok' : r.issues.map((i) => `${i.code} ${i.pointer}`));
    expect(codes(bindGroupMembershipEvidence(b.output, b.evidence))).toBe('ok');
    expect(codes(bindGroupMembershipEvidence(JSON.parse(JSON.stringify(b.output)) as GroupOverlayAdapterOutput, b.evidence))).toEqual(['unvalidated-output ']);
    expect(codes(bindGroupMembershipEvidence(b.output, { ...b.evidence, schema: 'other' }))).toEqual(['malformed /evidence/schema']);
    expect(codes(bindGroupMembershipEvidence(b.output, null))).toEqual(['malformed /evidence']);
    // Valid group evidence, but not the one of this output: a later description of erin, or a time changed and nothing else.
    const other = world();
    other.user(U('erin'), uid(50), { at: T.after });
    expect(codes(bindGroupMembershipEvidence(b.output, adapted(other).evidence))).toEqual(['evidence-mismatch /evidence']);
    const moved = JSON.parse(JSON.stringify(b.evidence)) as { observations: { observedAt: string }[] };
    moved.observations[0] = { ...moved.observations[0], observedAt: T.after };
    expect(codes(bindGroupMembershipEvidence(b.output, moved))).toEqual(['evidence-mismatch /evidence']);
  });

  it('refuses evidence it did not bind, evidence of another output, and what the other views refuse', () => {
    const codes = (r: ReturnType<typeof viewGroupMembershipAt>): unknown => (r.ok ? 'ok' : r.issues.map((i) => `${i.code} ${i.pointer}`));
    expect(codes(viewGroupMembershipAt(b.output, b.bound, b.assessment, q))).toBe('ok');
    expect(codes(viewGroupMembershipAt(b.output, { ...b.bound }, b.assessment, q))).toEqual(['adapter-rejected /evidence']);
    const w = world();
    w.user(U('kim'), uid(60), { at: T.before });
    const other = bind(w);
    expect(codes(viewGroupMembershipAt(b.output, other.bound, b.assessment, q))).toEqual(['adapter-rejected /evidence']);
    expect(codes(viewGroupMembershipAt(JSON.parse(JSON.stringify(b.output)) as GroupOverlayAdapterOutput, b.bound, b.assessment, q))).toEqual(['adapter-rejected ']);
    expect(codes(viewGroupMembershipAt(b.output, b.bound, b.assessment, { ...q, user: 'erin' }))).toEqual(['malformed /query/user']);
    expect(codes(viewGroupMembershipAt(b.output, b.bound, b.assessment, { ...q, user: id('group', 'ops', 1) }))).toEqual(['malformed /query/user']);
    const state = assessStateFreshness(b.output.m1.state, policyDoc({ asOf: AS_OF }));
    if (!state.ok) throw new Error('freshness of another state');
    expect(codes(viewGroupMembershipAt(b.output, b.bound, state.value, q))).toEqual(['state-mismatch /state']);
  });

  it('gives equal frozen answers and changes neither the output nor the evidence', () => {
    const before = [JSON.stringify(b.output), JSON.stringify(b.evidence)];
    const [x, y] = [at(b, q), at(bind(world()), q)];
    expect(x).toEqual(y);
    expect(Object.isFrozen(x) && Object.isFrozen(x.timing) && Object.isFrozen(x.timing?.user) && Object.isFrozen(x.listing) && Object.isFrozen(b.bound)).toBe(true);
    expect([JSON.stringify(b.output), JSON.stringify(b.evidence)]).toEqual(before);
  });
});

describe('time-bound membership view: property', () => {
  /** Random users described at random times, some deleted, and one complete listing of ops observed at `LISTING`. */
  const worlds = fc.record({
    users: fc.array(
      fc.record({
        descriptions: fc.array(fc.constantFrom(T.first, T.before, T.listing, T.after, 'unknown'), { minLength: 0, maxLength: 3 }),
        deletedAfterLast: fc.boolean(),
        listed: fc.boolean(),
      }),
      { minLength: 0, maxLength: 6 },
    ),
  });

  it('keeps an absence exactly when the party is current and described with a known time no later than the listing', () => {
    const seen = new Set<string>();
    fc.assert(
      fc.property(worlds, ({ users: drawn }) => {
        // Each world also holds one user of every outcome, so that the run covers them all whatever is drawn.
        const users = [
          { descriptions: [T.before], deletedAfterLast: false, listed: false },
          { descriptions: [T.after], deletedAfterLast: false, listed: false },
          { descriptions: ['unknown', T.after], deletedAfterLast: false, listed: false },
          { descriptions: [T.first], deletedAfterLast: true, listed: false },
          { descriptions: [], deletedAfterLast: false, listed: false },
          ...drawn,
        ];
        const w = start();
        users.forEach((u, i) => {
          for (const when of u.descriptions) w.user(U(`u${String(i)}`), uid(100 + i), { at: when });
          if (u.deletedAfterLast && u.descriptions.length > 0) w.user(U(`u${String(i)}`), uid(100 + i), { at: '2026-11-30T20:00:00Z', outcome: 'not-found' });
        });
        w.members(G('ops'), users.flatMap((u, i) => (u.listed ? [{ arn: U(`u${String(i)}`), userId: uid(100 + i) }] : [])), { groupId: gid(1), at: T.listing });
        const b = bind(w);
        users.forEach((u, i) => {
          const key = id('user', `u${String(i)}`, 100 + i);
          const v = at(b, { observedBy: 'group-membership', group: id('group', 'ops', 1), user: key });
          const time = viewGroupMembershipAsOf(b.output, b.assessment, { observedBy: 'group-membership', group: id('group', 'ops', 1), user: key });
          if (!time.ok) throw new Error('time-aware view');
          // Oracle: the bundle itself, not the code under test.
          const identity = b.evidence.identities.find((x) => x.identityId === key);
          const witnessed = w.observations.some((o) => (o['subject'] as { kind: string; arn?: string }).arn === U(`u${String(i)}`) && (o['subject'] as { kind: string }).kind === 'user' && (o['transport'] as { outcome: string }).outcome === 'success' && o['observedAt'] !== 'unknown' && Date.parse(o['observedAt'] as string) <= Date.parse(T.listing));
          if (time.value.status !== 'known-absent' || time.value.unknownReason !== null) {
            // Only a listing absence is compared with times; everything else is the time-aware answer.
            expect([v.status, v.unknownReason, v.timing]).toEqual([time.value.status, time.value.unknownReason, null]);
            return;
          }
          expect(u.listed).toBe(false);
          const expected = identity?.existence === 'current' && witnessed ? 'known-absent' : 'unknown';
          expect(v.status).toBe(expected);
          seen.add(v.unknownReason ?? v.status);
          if (identity === undefined) expect(v.unknownReason).toBe('party-not-observed');
          else if (identity.existence !== 'current') expect(v.unknownReason).toBe('party-not-current');
        });
      }),
      { numRuns: 60 },
    );
    // The generated worlds reach every outcome of a listing absence.
    expect([...seen].sort()).toEqual(['known-absent', 'observation-time-unknown', 'observed-after-listing', 'party-not-current', 'party-not-observed']);
  });
});
