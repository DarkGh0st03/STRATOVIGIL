// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Bounded synthetic membership worlds and a naive oracle of the contradictions
 * between the two membership directions. The oracle is written from the rule
 * in IAM_GROUP_EVIDENCE_MODEL.md over the generated world: it reads no
 * normalized evidence, shares no code with the normalizer or the adapter, and
 * compares every group with every user.
 */
import fc from 'fast-check';
import type { GroupEvidence } from '../../src/domain/index.js';
import { G, STALE, U, World, gid, uid } from './group-world.js';

/**
 * How an entity exists. `recreated`: a first incarnation, then a deletion,
 * then a second one, all in fresh evidence. `stale`: only stale presence, so
 * its existence is unknown. `unobserved`: never observed itself.
 */
export type Life = 'current' | 'recreated' | 'stale' | 'unobserved';
/** The unique id a reference carries: the latest, the one before a deletion, one that nothing observed, or none. */
export type Pin = 'latest' | 'first' | 'foreign' | 'none';
/** When a listing was observed: before the deletion, between deletion and recreation, after it, or long ago. */
export type When = 'before' | 'gap' | 'after' | 'long-ago';

export interface Listing {
  /** Index of the owner. */
  readonly owner: number;
  readonly ownerPin: Pin;
  readonly when: When;
  readonly outcome: 'success' | 'access-denied';
  readonly truncated: boolean | 'unknown';
  readonly items: readonly { readonly entity: number; readonly pin: Pin }[];
}

export interface MembershipWorld {
  readonly groups: readonly Life[];
  readonly users: readonly Life[];
  readonly groupListings: readonly Listing[];
  readonly userListings: readonly Listing[];
}

const TIMES = { first: '2026-11-30T02:00:00Z', before: '2026-11-30T04:00:00Z', deleted: '2026-11-30T06:00:00Z', gap: '2026-11-30T08:00:00Z', latest: '2026-11-30T10:00:00Z', after: '2026-11-30T12:00:00Z' } as const;
const timeOf = (w: When): string => (w === 'long-ago' ? STALE : TIMES[w]);
const NAME = { group: (i: number): string => `g${String(i)}`, user: (i: number): string => `u${String(i)}` };
const uniqueIdOf = (type: 'group' | 'user', i: number, which: 'latest' | 'first' | 'foreign'): string => (type === 'group' ? gid : uid)(i + (which === 'latest' ? 100 : which === 'first' ? 200 : 300));
const arnOf = (type: 'group' | 'user', i: number): string => (type === 'group' ? G : U)(NAME[type](i));
const pinned = (type: 'group' | 'user', i: number, pin: Pin): string => (pin === 'none' ? 'unknown' : uniqueIdOf(type, i, pin));

/** Observation id of a listing: `g3` is the fourth group listing. */
export const listingId = (side: 'g' | 'u', n: number): string => `${side}${String(n).padStart(4, '0')}`;

/** The bundle of a world. */
export function buildWorld(m: MembershipWorld): World {
  const w = new World();
  const observe = (type: 'group' | 'user', lives: readonly Life[]): void => {
    lives.forEach((life, i) => {
      const arn = arnOf(type, i);
      const seen = (which: 'latest' | 'first', at: string): void => { if (type === 'group') w.group(arn, uniqueIdOf(type, i, which), { at }); else w.user(arn, uniqueIdOf(type, i, which), { at }); };
      if (life === 'current') seen('latest', TIMES.first);
      if (life === 'stale') seen('latest', STALE);
      if (life === 'recreated') {
        seen('first', TIMES.first);
        if (type === 'group') w.group(arn, gid(1), { outcome: 'not-found', at: TIMES.deleted });
        else w.user(arn, uid(1), { outcome: 'not-found', at: TIMES.deleted });
        seen('latest', TIMES.latest);
      }
    });
  };
  observe('group', m.groups);
  observe('user', m.users);
  m.groupListings.forEach((l, n) => {
    w.members(G(NAME.group(l.owner)), l.items.map((x) => ({ arn: U(NAME.user(x.entity)), userId: pinned('user', x.entity, x.pin) })), { id: listingId('g', n), at: timeOf(l.when), outcome: l.outcome, truncated: l.truncated, groupId: pinned('group', l.owner, l.ownerPin) });
  });
  m.userListings.forEach((l, n) => {
    w.userGroups(U(NAME.user(l.owner)), l.items.map((x) => ({ arn: G(NAME.group(x.entity)), groupId: pinned('group', x.entity, x.pin) })), { id: listingId('u', n), at: timeOf(l.when), outcome: l.outcome, truncated: l.truncated, userId: pinned('user', l.owner, l.ownerPin) });
  });
  return w;
}

// ---------------------------------------------------------------------------
// Oracle

/** What a reference denotes: an incarnation, or nothing certain, with the unique id that is known in either case. */
interface Denoted {
  readonly incarnation: 'latest' | 'first' | null;
  readonly uniqueId: string | null;
}

function denotes(life: Life, type: 'group' | 'user', i: number, pin: Pin, when: When): Denoted {
  const which = ((): 'latest' | 'first' | null => {
    if (life === 'unobserved' || pin === 'foreign') return null;
    if (pin === 'latest') return 'latest';
    if (pin === 'first') return life === 'recreated' ? 'first' : null;
    if (life !== 'recreated') return 'latest';
    return when === 'gap' ? null : when === 'after' ? 'latest' : 'first';
  })();
  return { incarnation: which, uniqueId: which !== null ? uniqueIdOf(type, i, which) : pin === 'none' ? null : uniqueIdOf(type, i, pin) };
}

export interface ExpectedPair {
  readonly group: number;
  readonly user: number;
  readonly observedBy: 'group' | 'user';
  readonly observing: readonly string[];
  readonly omitting: readonly string[];
}

export interface Expected {
  readonly pairs: readonly ExpectedPair[];
  /** Final completeness of the inventory of the latest incarnation, for owners that have usable evidence. */
  readonly groups: ReadonlyMap<number, string>;
  readonly users: ReadonlyMap<number, string>;
}

interface Row { readonly id: string; readonly complete: boolean; readonly truncated: boolean | 'unknown'; readonly items: { readonly entity: number; readonly pin: Pin; readonly to: Denoted }[] }
const usable = (l: Listing): boolean => l.outcome === 'success' && l.when !== 'long-ago';
/** The usable listings of the latest incarnation of one owner. */
function rowsOf(side: 'g' | 'u', listings: readonly Listing[], owners: readonly Life[], entities: readonly Life[], owner: number): Row[] {
  const [ownerType, itemType] = side === 'g' ? (['group', 'user'] as const) : (['user', 'group'] as const);
  const rows = listings
    .map((l, n) => ({ l, id: listingId(side, n) }))
    .filter(({ l }) => l.owner === owner && usable(l) && denotes(owners[owner] ?? 'unobserved', ownerType, owner, l.ownerPin, l.when).incarnation === 'latest')
    .map(({ l, id }) => ({ id, complete: l.truncated === false, truncated: l.truncated, items: l.items.map((x) => ({ ...x, to: denotes(entities[x.entity] ?? 'unobserved', itemType, x.entity, x.pin, l.when) })) }));
  // One name without a unique id, attributed to two incarnations by listings of different times: attributed to none.
  return rows.map((r) => ({
    ...r,
    items: r.items.map((x) => {
      const others = rows.flatMap((o) => o.items).filter((y) => y.entity === x.entity && y.pin === x.pin);
      return others.some((y) => y.to.incarnation !== x.to.incarnation) ? { ...x, to: { incarnation: null, uniqueId: x.pin === 'none' ? null : x.to.uniqueId } } : x;
    }),
  }));
}

/** The contradictions of a world and the completeness they leave, by comparing every group with every user. */
export function expectedOf(m: MembershipWorld): Expected {
  const own = (rows: readonly Row[]): string => {
    const complete = rows.filter((r) => r.complete);
    if (complete.length === 0) return rows.some((r) => r.truncated === true) ? 'incomplete' : 'unknown';
    const all = rows.flatMap((r) => r.items);
    const missing = all.some((x) => complete.some((c) => !c.items.some((y) => y.entity === x.entity)));
    const different = all.some((x) => all.some((y) => x.entity === y.entity && x.to.uniqueId !== null && y.to.uniqueId !== null && x.to.uniqueId !== y.to.uniqueId));
    return missing || different ? 'contradicted' : 'complete';
  };
  const present = (l: Life | undefined): boolean => l === 'current' || l === 'recreated';
  const pairs: ExpectedPair[] = [];
  const inventories = {
    group: m.groups.map((_, g) => rowsOf('g', m.groupListings, m.groups, m.users, g)),
    user: m.users.map((_, u) => rowsOf('u', m.userListings, m.users, m.groups, u)),
  };
  const contradicted = { group: new Set<number>(), user: new Set<number>() };
  m.groups.forEach((groupLife, g) => {
    m.users.forEach((userLife, u) => {
      if (!present(groupLife) || !present(userLife)) return;
      const byGroup = inventories.group[g] ?? [];
      const byUser = inventories.user[u] ?? [];
      if (byGroup.length === 0 || byUser.length === 0) return;
      const naming = (rows: readonly Row[], entity: number): Row[] => rows.filter((r) => r.items.some((x) => x.entity === entity && x.to.incarnation === 'latest'));
      const mayName = (rows: readonly Row[], entity: number): boolean => rows.some((r) => r.items.some((x) => x.entity === entity && x.to.incarnation === null && x.to.uniqueId === null));
      const ids = (rows: readonly Row[]): string[] => rows.map((r) => r.id).sort();
      const add = (observedBy: 'group' | 'user', observing: readonly Row[], omitting: readonly Row[]): void => {
        pairs.push({ group: g, user: u, observedBy, observing: ids(observing), omitting: ids(omitting.filter((r) => r.complete)) });
        contradicted.group.add(g);
        contradicted.user.add(u);
      };
      const inGroup = naming(byGroup, u);
      const inUser = naming(byUser, g);
      if (inGroup.length > 0 && inUser.length === 0 && own(byUser) === 'complete' && !mayName(byUser, g)) add('group', inGroup, byUser);
      if (inUser.length > 0 && inGroup.length === 0 && own(byGroup) === 'complete' && !mayName(byGroup, u)) add('user', inUser, byGroup);
    });
  });
  const final = (type: 'group' | 'user', lives: readonly Life[]): Map<number, string> => {
    const out = new Map<number, string>();
    lives.forEach((life, i) => {
      const rows = inventories[type][i] ?? [];
      if (present(life) && rows.length > 0) out.set(i, contradicted[type].has(i) ? 'contradicted' : own(rows));
    });
    return out;
  };
  return { pairs, groups: final('group', m.groups), users: final('user', m.users) };
}

/**
 * The owners whose current listing establishes which identified members it
 * omits: complete in the end, and every entry of every usable part denotes
 * one incarnation. What an entry excludes does not count.
 */
export function establishedOf(m: MembershipWorld): { readonly groups: ReadonlySet<number>; readonly users: ReadonlySet<number> } {
  const { groups, users } = expectedOf(m);
  const known = (rows: readonly Row[]): boolean => rows.every((r) => r.items.every((x) => x.to.incarnation !== null));
  const pick = (completeness: ReadonlyMap<number, string>, rows: (i: number) => Row[]): Set<number> => new Set([...completeness].filter(([i, c]) => c === 'complete' && known(rows(i))).map(([i]) => i));
  return { groups: pick(groups, (g) => rowsOf('g', m.groupListings, m.groups, m.users, g)), users: pick(users, (u) => rowsOf('u', m.userListings, m.users, m.groups, u)) };
}

/** Whether a usable current listing of the owner names the latest incarnation of the entity. */
export function namesLatest(m: MembershipWorld, side: 'g' | 'u', owner: number, entity: number): boolean {
  const rows = side === 'g' ? rowsOf('g', m.groupListings, m.groups, m.users, owner) : rowsOf('u', m.userListings, m.users, m.groups, owner);
  return rows.some((r) => r.items.some((x) => x.entity === entity && x.to.incarnation === 'latest'));
}

/** The membership conflicts and the completeness of the current inventories of normalized evidence, in the terms of the oracle. */
export function observedOf(e: GroupEvidence): Expected {
  const index = (arn: string): number => Number(/[gu](\d+)$/.exec(arn)?.[1]);
  const byIdentity = new Map(e.identities.map((i) => [i.identityId, index(i.arn ?? '')] as const));
  const pairs = e.conflicts.filter((c) => c.predicate === 'group-membership').map((c): ExpectedPair => {
    const [group = '', user = ''] = c.subject.split('|');
    const evidence = (text: string): string[] => c.values.find((v) => v.value === text)?.evidence ?? [];
    const byUser = c.values.some((v) => v.value === 'member (user-side listing)');
    return {
      group: byIdentity.get(group) ?? -1,
      user: byIdentity.get(user) ?? -1,
      observedBy: byUser ? 'user' : 'group',
      observing: evidence(byUser ? 'member (user-side listing)' : 'member (group listing)'),
      omitting: evidence(byUser ? 'not listed by a complete group listing' : 'not listed by a complete user-side listing'),
    };
  });
  pairs.sort((a, b) => a.group - b.group || a.user - b.user);
  const final = (list: readonly { readonly owner: { readonly arn: string }; readonly applicability: { readonly state: string }; readonly completeness: string }[]): Map<number, string> =>
    new Map(list.filter((i) => i.applicability.state === 'current').map((i) => [index(i.owner.arn), i.completeness] as const).sort((a, b) => a[0] - b[0]));
  return { pairs, groups: final(e.memberships), users: final(e.userGroups) };
}

// ---------------------------------------------------------------------------
// Generators

const COUNT = 3;
const life = fc.oneof({ weight: 6, arbitrary: fc.constant<Life>('current') }, { weight: 3, arbitrary: fc.constant<Life>('recreated') }, { weight: 1, arbitrary: fc.constantFrom<Life>('stale', 'unobserved') });
const pin = fc.oneof({ weight: 6, arbitrary: fc.constant<Pin>('latest') }, { weight: 3, arbitrary: fc.constant<Pin>('none') }, { weight: 1, arbitrary: fc.constantFrom<Pin>('first', 'foreign') });
const when = fc.oneof({ weight: 7, arbitrary: fc.constant<When>('after') }, { weight: 3, arbitrary: fc.constantFrom<When>('before', 'gap', 'long-ago') });
const listing = fc.record({
  owner: fc.nat({ max: COUNT - 1 }),
  ownerPin: pin,
  when,
  outcome: fc.oneof({ weight: 9, arbitrary: fc.constant<'success' | 'access-denied'>('success') }, { weight: 1, arbitrary: fc.constant<'success' | 'access-denied'>('access-denied') }),
  truncated: fc.oneof({ weight: 6, arbitrary: fc.constant<boolean | 'unknown'>(false) }, { weight: 2, arbitrary: fc.constant<boolean | 'unknown'>(true) }, { weight: 1, arbitrary: fc.constant<boolean | 'unknown'>('unknown') }),
  items: fc.uniqueArray(fc.record({ entity: fc.nat({ max: COUNT - 1 }), pin }), { selector: (x) => x.entity, maxLength: COUNT }),
});
const lives = fc.array(life, { minLength: COUNT, maxLength: COUNT });
const listings = fc.array(listing, { minLength: 1, maxLength: 5 });

/** Three groups and three users, with up to five listings for each direction. */
export const membershipWorlds: fc.Arbitrary<MembershipWorld> = fc.record({ groups: lives, users: lives, groupListings: listings, userListings: listings });
