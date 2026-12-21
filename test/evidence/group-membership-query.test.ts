// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a complete membership listing says of an identity, as opposed to a key:
 * the absence of a key without a unique id, or of an old name of a listed
 * identity, is not the absence of a membership. Synthetic evidence only.
 */
import fc from 'fast-check';
import { describe, expect, it, vi } from 'vitest';
import { GROUP_SUBJECT_KIND, type GroupEvidence, type GroupMembershipView, type GroupOverlayAdapterOutput } from '../../src/domain/index.js';
import { assessAdapterFreshness, assessStateFreshness, encodeGroupSlotKey, encodeM1Subject, viewGroupMembership, viewGroupMembershipAsOf, viewSlot } from '../../src/evidence/index.js';
import { adapted } from './adapted-world.js';
import { policyDoc } from './freshness-world.js';
import { FRESH, G, STALE, U, World, gid, uid } from './group-world.js';
import { AS_OF } from './helpers.js';

vi.setConfig({ testTimeout: 60_000 });

type Side = 'group-membership' | 'user-group-membership';
type Type = 'group' | 'user';
const T = { first: '2026-11-30T00:30:00Z', deleted: '2026-11-30T01:00:00Z', gap: '2026-11-30T02:00:00Z', later: FRESH } as const;
const unique = (type: Type, n: number | null): string => (n === null ? 'unknown' : type === 'group' ? gid(n) : uid(n));
const id = (type: Type, name: string, n: number | null): string => `aws:aws:111111111111:-:${type}:${type}/${name}#${unique(type, n)}`;
const unresolved = (type: Type, name: string, pin = 'unpinned'): string => `unresolved:aws:${type}:arn:aws:iam::111111111111:${type}/${name}#${pin}`;

type Ref = readonly [name: string, n: number | null];
const members = (w: World, group: Ref, users: readonly Ref[], at: string = FRESH, truncated = false): string => w.members(G(group[0]), users.map(([name, n]) => ({ arn: U(name), userId: unique('user', n) })), { groupId: unique('group', group[1]), at, truncated });
const groupsOf = (w: World, user: Ref, groups: readonly Ref[], at: string = FRESH, truncated = false): string => w.userGroups(U(user[0]), groups.map(([name, n]) => ({ arn: G(name), groupId: unique('group', n) })), { userId: unique('user', user[1]), at, truncated });

function ask(o: GroupOverlayAdapterOutput, observedBy: Side, group: string, user: string): GroupMembershipView {
  const r = viewGroupMembership(o, { observedBy, group, user });
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
}
const brief = (v: GroupMembershipView): unknown[] => [v.status, v.unknownReason, v.slot.observed.status, v.possibleTotal];

/** One identity of `type` in a listing of the fixed other party, seen from both directions. */
const SIDES = [
  { side: 'group-membership', type: 'user', list: (w: World, items: readonly Ref[], at?: string, truncated?: boolean) => members(w, ['ops', 1], items, at, truncated), query: (key: string) => [id('group', 'ops', 1), key] as const, see: (w: World, name: string, n: number | null, at: string, gone = false) => w.user(U(name), unique('user', n), { at, outcome: gone ? 'not-found' : 'success' }) },
  { side: 'user-group-membership', type: 'group', list: (w: World, items: readonly Ref[], at?: string, truncated?: boolean) => groupsOf(w, ['henry', 3], items, at, truncated), query: (key: string) => [key, id('user', 'henry', 3)] as const, see: (w: World, name: string, n: number | null, at: string, gone = false) => w.group(G(name), unique('group', n), { at, outcome: gone ? 'not-found' : 'success' }) },
] as const;

const start = (): World => {
  const w = new World();
  w.group(G('ops'), gid(1));
  w.user(U('henry'), uid(3));
  return w;
};

describe.each(SIDES)('$side: membership of an identity', ({ side, type, list, query, see }) => {
  const of = (o: GroupOverlayAdapterOutput, key: string): GroupMembershipView => ask(o, side, ...query(key));

  it('gives no absence for a key without a recorded unique id', () => {
    const w = start();
    see(w, 'erin', 50, FRESH);
    see(w, 'erin', null, FRESH);
    list(w, [['erin', 50]]);
    const { output } = adapted(w);
    expect(brief(of(output, id(type, 'erin', 50)))).toEqual(['present', null, 'present', 0]);
    // The key is absent from a complete listing, and it may be the identity the listing names.
    expect(brief(of(output, id(type, 'erin', null)))).toEqual(['unknown', 'party-not-identified', 'known-absent', 1]);
    // Without a possible match it still names no incarnation; the same holds for a reference nobody could attribute, also with an id.
    for (const key of [id(type, 'zoe', null), unresolved(type, 'zoe'), unresolved(type, 'zoe', unique(type, 77))]) expect(brief(of(output, key))).toEqual(['unknown', 'party-not-identified', 'known-absent', 0]);
  });

  it('gives no absence for another name of a listed unique id, and does not make it a member', () => {
    const w = start();
    see(w, 'erin', 50, T.first);
    see(w, 'erica', 50, FRESH);
    list(w, [['erica', 50]]);
    const { output } = adapted(w);
    const [former, today] = [of(output, id(type, 'erin', 50)), of(output, id(type, 'erica', 50))];
    expect(brief(today)).toEqual(['present', null, 'present', 0]);
    expect(brief(former)).toEqual(['unknown', 'possible-match', 'known-absent', 1]);
    const [group, user] = query(id(type, 'erica', 50));
    expect(former.possible).toEqual([{ observedBy: side, group, user, inventoryId: output.group.listings.find((l) => l.slotClass === side)?.inventoryId }]);
    // The exact slot is what the overlay says, unchanged.
    expect(former.slot.observed).toEqual({ status: 'known-absent', origin: 'listing', value: null, records: [], truncated: false });
  });

  it('gives the absence that the evidence supports', () => {
    const w = start();
    see(w, 'erin', 50, T.first);
    see(w, 'erin', 50, T.deleted, true);
    see(w, 'erin', 51, FRESH);
    list(w, [['erin', 50]], T.gap);
    const { output } = adapted(w);
    // The same name with another unique id is another identity, and so is somebody nobody observed.
    for (const key of [id(type, 'erin', 51), id(type, 'zoe', 91)]) expect(brief(of(output, key))).toEqual(['known-absent', null, 'known-absent', 0]);
    expect(of(output, id(type, 'erin', 50)).status).toBe('present');
  });

  it('keeps what an observed or an open slot says', () => {
    const w = start();
    see(w, 'erin', 50, FRESH);
    list(w, [['erin', 50], ['zoe', null]]);
    const { output } = adapted(w);
    // The reference that nobody could attribute was observed under its own key.
    expect(brief(of(output, unresolved(type, 'zoe')))).toEqual(['present', null, 'present', 0]);
    // It keeps the listing open: every other identity is unknown, and the reason is the slot.
    expect(brief(of(output, id(type, 'amy', 60)))).toEqual(['unknown', 'slot-unknown', 'unknown', 0]);
    expect(brief(of(output, id(type, 'zoe', 91)))).toEqual(['unknown', 'slot-unknown', 'unknown', 1]);
  });

  it('says nothing about an owner without a listing', () => {
    const { output } = adapted(start());
    expect(brief(of(output, id(type, 'erin', 50)))).toEqual(['unknown', 'slot-unknown', 'unknown', 0]);
  });
});

describe('membership of an identity: evidence of other listings', () => {
  it('finds the membership that the other direction names under another name', () => {
    // ops was renamed: the listing of erin names the group by its former name, the listing of the group omits erin.
    const w = new World();
    w.group(G('ops-old'), gid(1), { at: T.first });
    w.group(G('ops'), gid(1), { at: FRESH });
    w.user(U('erin'), uid(50));
    members(w, ['ops', 1], []);
    groupsOf(w, ['erin', 50], [['ops-old', 1]]);
    const { output } = adapted(w);
    const v = ask(output, 'group-membership', id('group', 'ops', 1), id('user', 'erin', 50));
    expect(brief(v)).toEqual(['unknown', 'possible-match', 'known-absent', 1]);
    expect(v.possible[0]).toMatchObject({ observedBy: 'user-group-membership', group: id('group', 'ops-old', 1), user: id('user', 'erin', 50) });
    // Nobody names erin and another group: that absence stands.
    expect(ask(output, 'user-group-membership', id('group', 'dev', 9), id('user', 'erin', 50)).status).toBe('known-absent');
  });

  it('finds it in the listing of the same owner under its other name', () => {
    const w = new World();
    w.group(G('ops-old'), gid(1), { at: T.first });
    w.group(G('ops'), gid(1), { at: FRESH });
    w.user(U('erin'), uid(50));
    members(w, ['ops-old', 1], [['erin', 50]], T.first);
    members(w, ['ops', 1], [], FRESH);
    const { output } = adapted(w);
    expect(output.group.listings.filter((l) => l.applicability.state === 'current')).toHaveLength(2);
    expect(brief(ask(output, 'group-membership', id('group', 'ops', 1), id('user', 'erin', 50)))).toEqual(['unknown', 'possible-match', 'known-absent', 1]);
  });

  it('counts a party without a unique id as possible only under the same name', () => {
    const w = start();
    w.user(U('erin'), uid(50));
    w.group(G('dev'), 'unknown');
    members(w, ['ops', 1], []);
    // dev was never seen with an id, and its listing names erin.
    members(w, ['dev', null], [['erin', 50]]);
    const { output } = adapted(w);
    expect(ask(output, 'group-membership', id('group', 'ops', 1), id('user', 'erin', 50)).status).toBe('known-absent');
    expect(brief(ask(output, 'group-membership', id('group', 'dev', null), id('user', 'henry', 3)))).toEqual(['unknown', 'party-not-identified', 'known-absent', 0]);
  });

  it('does not count a listing that is not current', () => {
    const w = start();
    w.group(G('dev'), gid(50), { at: T.first });
    w.group(G('dev'), gid(50), { at: T.deleted, outcome: 'not-found' });
    w.group(G('dev-new'), gid(50), { at: FRESH });
    w.user(U('erin'), uid(50));
    members(w, ['dev', 50], [['erin', 50]], T.first);
    members(w, ['dev-new', 50], []);
    const { output } = adapted(w);
    expect(output.group.listings.find((l) => l.inventoryId.includes('group/dev#'))?.applicability.state).toBe('historical');
    expect(brief(ask(output, 'group-membership', id('group', 'dev-new', 50), id('user', 'erin', 50)))).toEqual(['known-absent', null, 'known-absent', 0]);
  });

  it('names at most 64 possible matches, in order, and always their number', () => {
    const w = start();
    const names = Array.from({ length: 70 }, (_, i) => `n${String(i).padStart(2, '0')}`);
    names.forEach((n) => { w.user(U(n), uid(50)); groupsOf(w, [n, 50], [['ops', 1]]); });
    w.user(U('erin'), uid(50));
    const { output } = adapted(w);
    const v = ask(output, 'group-membership', id('group', 'ops', 1), id('user', 'erin', 50));
    expect([v.possible.length, v.possibleTotal]).toEqual([64, 70]);
    expect(v.possible.map((p) => p.user)).toEqual(names.slice(0, 64).map((n) => id('user', n, 50)));
  });
});

describe('membership of an identity: contract', () => {
  const world = (): World => {
    const w = start();
    w.user(U('erin'), uid(50), { at: T.first });
    w.user(U('erica'), uid(50), { at: FRESH });
    members(w, ['ops', 1], [['erica', 50]]);
    return w;
  };
  const { output } = adapted(world());
  const q = (user: string, group = id('group', 'ops', 1)): unknown => ({ observedBy: 'group-membership', group, user });

  it('reads at the analysis time: an expired listing establishes nothing, a possible match stays one', () => {
    const at = (seconds: number) => {
      const f = assessAdapterFreshness(output, policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: seconds }));
      if (!f.ok) throw new Error(JSON.stringify(f.issues));
      return (user: string) => {
        const v = viewGroupMembershipAsOf(output, f.value.assessment, q(user));
        if (!v.ok) throw new Error(JSON.stringify(v.issues));
        return [v.value.status, v.value.unknownReason, v.value.slot.current.status, v.value.slot.observed.status, v.value.possibleTotal];
      };
    };
    const [week, hour] = [at(7 * 86_400), at(3600)];
    expect(week(id('user', 'erica', 50))).toEqual(['present', null, 'present', 'present', 0]);
    expect(week(id('user', 'erin', 50))).toEqual(['unknown', 'possible-match', 'known-absent', 'known-absent', 1]);
    expect(week(id('user', 'zoe', 91))).toEqual(['known-absent', null, 'known-absent', 'known-absent', 0]);
    expect(hour(id('user', 'erica', 50))).toEqual(['unknown', 'slot-unknown', 'unknown', 'present', 0]);
    expect(hour(id('user', 'erin', 50))).toEqual(['unknown', 'slot-unknown', 'unknown', 'known-absent', 1]);
    expect(hour(id('user', 'zoe', 91))).toEqual(['unknown', 'slot-unknown', 'unknown', 'known-absent', 0]);
  });

  it('refuses unvalidated outputs, malformed queries and keys of the wrong type', () => {
    const copy = JSON.parse(JSON.stringify(output)) as GroupOverlayAdapterOutput;
    const user = id('user', 'erin', 50);
    const codes = (r: ReturnType<typeof viewGroupMembership>): unknown => (r.ok ? 'ok' : r.issues.map((i) => `${i.code} ${i.pointer}`));
    expect(codes(viewGroupMembership(copy, q(user)))).toEqual(['unvalidated-output ']);
    expect(codes(viewGroupMembership(output, { observedBy: 'group-membership', user }))).toEqual(['malformed /query/group']);
    expect(codes(viewGroupMembership(output, q('x'.repeat(5000))))).toEqual(['bounds /query/user']);
    expect(codes(viewGroupMembership(output, q('erin')))).toEqual(['malformed /query/user']);
    expect(codes(viewGroupMembership(output, q(id('group', 'ops', 1), user)))).toEqual(['malformed /query/group', 'malformed /query/user']);
    expect(codes(viewGroupMembership(output, q(unresolved('group', 'ops'))))).toEqual(['malformed /query/user']);
    const f = assessAdapterFreshness(output, policyDoc({ asOf: AS_OF }));
    if (!f.ok) throw new Error('freshness');
    expect(viewGroupMembershipAsOf(copy, f.value.assessment, q(user))).toMatchObject({ ok: false, issues: [{ code: 'adapter-rejected' }] });
    expect(viewGroupMembershipAsOf(output, f.value.assessment, q('erin'))).toMatchObject({ ok: false, issues: [{ code: 'malformed' }] });
    const other = assessStateFreshness(output.m1.state, policyDoc({ asOf: AS_OF }));
    if (!other.ok) throw new Error('freshness of another state');
    expect(viewGroupMembershipAsOf(output, other.value, q(user))).toMatchObject({ ok: false, issues: [{ code: 'state-mismatch' }] });
  });

  it('gives equal frozen answers and changes nothing', () => {
    const before = JSON.stringify(output);
    const [a, b] = [ask(output, 'group-membership', id('group', 'ops', 1), id('user', 'erin', 50)), ask(adapted(world()).output, 'group-membership', id('group', 'ops', 1), id('user', 'erin', 50))];
    expect(a).toEqual(b);
    expect(Object.isFrozen(a) && Object.isFrozen(a.possible) && Object.isFrozen(a.possible[0]) && Object.isFrozen(a.slot)).toBe(true);
    expect(JSON.stringify(output)).toBe(before);
  });
});

/** Every membership a current inventory of the normalized evidence names, with the name and the unique id of both parties. */
function facts(e: GroupEvidence): { group: string; user: string }[] {
  const key = (r: { identity: string | null; alias: string; pinnedUniqueId: string | null }): string => r.identity ?? `unresolved:${r.alias}#${r.pinnedUniqueId ?? 'unpinned'}`;
  const now = <I extends { applicability: { state: string } }>(l: readonly I[]): I[] => l.filter((i) => i.applicability.state === 'current');
  const all = [
    ...now(e.memberships).flatMap((m) => m.members.map((x) => ({ inventory: m.inventoryId, group: key(m.owner), user: key(x.user) }))),
    ...now(e.userGroups).flatMap((m) => m.groups.map((x) => ({ inventory: m.inventoryId, group: key(x.group), user: key(m.owner) }))),
  ];
  // Entries of one inventory that were attributed to one identity are one membership.
  return [...new Map(all.map((n) => [JSON.stringify(n), n])).values()];
}

const NAMES = [0, 1, 2] as const;
const entity = fc.record({ name: fc.constantFrom(...NAMES), n: fc.constantFrom(50, 51, null), at: fc.constantFrom(T.first, FRESH) });
const listing = fc.record({ owner: fc.nat({ max: 7 }), items: fc.array(fc.nat({ max: 7 }), { maxLength: 3 }), at: fc.constantFrom(T.first, FRESH, FRESH, STALE), truncated: fc.constantFrom(false, false, false, true) });
const worlds = fc.record({ groups: fc.array(entity, { minLength: 1, maxLength: 4 }), users: fc.array(entity, { minLength: 1, maxLength: 4 }), byGroup: fc.array(listing, { maxLength: 4 }), byUser: fc.array(listing, { maxLength: 4 }) });

describe('membership of an identity: property', () => {
  it('is absent only when no current listing names, under any key, what may be the same membership', () => {
    const seen = { absent: 0, present: 0, unidentified: 0, possible: 0, unknown: 0 };
    fc.assert(
      fc.property(worlds, (m) => {
        const w = new World();
        for (const g of m.groups) w.group(G(`g${String(g.name)}`), unique('group', g.n), { at: g.at });
        for (const u of m.users) w.user(U(`u${String(u.name)}`), unique('user', u.n), { at: u.at });
        const pick = (l: readonly { name: number; n: number | null }[], i: number, prefix: string): Ref => [`${prefix}${String(l[i % l.length]?.name ?? 0)}`, l[i % l.length]?.n ?? null];
        const items = (l: readonly { name: number; n: number | null }[], picked: readonly number[], prefix: string): Ref[] => [...new Map(picked.map((i) => pick(l, i, prefix)).map((r) => [r[0], r])).values()];
        for (const l of m.byGroup) members(w, pick(m.groups, l.owner, 'g'), items(m.users, l.items, 'u'), l.at, l.truncated);
        for (const l of m.byUser) groupsOf(w, pick(m.users, l.owner, 'u'), items(m.groups, l.items, 'g'), l.at, l.truncated);
        const { evidence, output } = adapted(w);
        const named = facts(evidence);
        const parts = (k: string): [string, string] => [k.slice(0, k.lastIndexOf('#')).split(/[:/]/).at(-1) ?? '', k.slice(k.lastIndexOf('#') + 1)];
        const hasId = (i: string): boolean => i !== 'unknown' && i !== 'unpinned';
        const alike = (a: string, b: string): boolean => {
          const [[an, ai], [bn, bi]] = [parts(a), parts(b)];
          return hasId(ai) && hasId(bi) ? ai === bi : an === bn;
        };
        for (const observedBy of ['group-membership', 'user-group-membership'] as const) {
          for (const gn of NAMES) for (const g of [50, 51, null]) for (const un of NAMES) for (const u of [50, 51, null]) {
            const [group, user] = [id('group', `g${String(gn)}`, g), id('user', `u${String(un)}`, u)];
            const v = ask(output, observedBy, group, user);
            const owner = observedBy === 'group-membership' ? group : user;
            const exact = viewSlot(output.overlay, output.state, { subjectKind: GROUP_SUBJECT_KIND, subject: encodeM1Subject(owner), slotClass: observedBy, slotKey: { by: 'name', name: encodeGroupSlotKey(observedBy === 'group-membership' ? { by: 'member', member: user } : { by: 'group', group }) } });
            if (!exact.ok) throw new Error('exact');
            expect(v.slot).toEqual(exact.value);
            const others = named.filter((n) => alike(n.group, group) && alike(n.user, user) && !(n.group === group && n.user === user));
            expect(v.possibleTotal).toBe(others.length);
            const { status } = exact.value.observed;
            const expected = status !== 'known-absent' ? [status, status === 'unknown' ? 'slot-unknown' : null] : g === null || u === null ? ['unknown', 'party-not-identified'] : others.length > 0 ? ['unknown', 'possible-match'] : ['known-absent', null];
            expect([v.status, v.unknownReason]).toEqual(expected);
            if (v.status === 'known-absent') seen.absent += 1;
            else if (v.status === 'present') seen.present += 1;
            else if (v.unknownReason === 'party-not-identified') seen.unidentified += 1;
            else if (v.unknownReason === 'possible-match') seen.possible += 1;
            else seen.unknown += 1;
          }
        }
      }),
      { numRuns: 60 },
    );
    expect(Object.values(seen).every((n) => n > 0), JSON.stringify(seen)).toBe(true);
  });
});
