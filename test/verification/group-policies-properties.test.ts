// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The two readings of the groups of a user, the one of the engine over the
 * views of the group adapter and the one of the verifier over the evidence
 * itself, compared on generated membership worlds: listings of both
 * directions, truncated, stale or denied, and groups and users that were
 * deleted, made again or never described. Synthetic evidence only.
 */
import fc from 'fast-check';
import { describe, expect, it, vi } from 'vitest';
import type { ArtifactRef } from '../../src/domain/index.js';
import { prepareGroupSources } from '../../src/validation/index.js';
import { EvidenceView } from '../../src/verification/evidence-view.js';
import { groupPolicies } from '../../src/verification/group-policies.js';
import { G, U, uid } from '../evidence/group-world.js';
import { world as m1World } from '../evidence/m1-adapter-world.js';
import { buildWorld as membershipWorld, membershipWorlds, type Life, type Listing, type MembershipWorld, type Pin, type When } from '../evidence/membership-world.js';
import { MemoryStore } from '../validation/memory-store.js';
import { MEMBER, buildWorld } from '../validation/world.js';
import { allow, deny, doc } from './request-world.js';
import { joined } from './group-request-world.js';

vi.setConfig({ testTimeout: 120_000 });

const USERS = [0, 1, 2];
const built = buildWorld({ accounts: [{ id: MEMBER, membership: 'not-member' }], principals: USERS.map((i) => ({ arn: U(`u${String(i)}`), type: 'user' as const, uniqueId: uid(100 + i), boundary: null })) });
const m1 = m1World(built.observations, built.files, built.config);
const ev = new EvidenceView(m1.snapshot);

interface Reading {
  readonly engine: string[] | null;
  readonly verifier: string[] | null;
}
/** What each side takes for the complete set of policies of every user; null when it does not take it for complete. */
async function readings(m: MembershipWorld, bare: ReadonlySet<number>): Promise<Reading[]> {
  const w = membershipWorld(m);
  m.groups.forEach((life, i) => {
    if (bare.has(i) || (life !== 'current' && life !== 'recreated')) return;
    const name = G(`g${String(i)}`);
    const at = '2026-11-30T12:00:00Z';
    w.inlineListing(name, [`p${String(i)}`], { at });
    w.inlinePolicy(name, `p${String(i)}`, w.doc(`p${String(i)}.json`, JSON.stringify(doc(i === 0 ? deny() : allow(undefined, { Sid: `g${String(i)}` })))), { at });
    w.managedListing(name, [], { at });
  });
  const supply = joined(m1, w);
  const store = MemoryStore.of(Object.fromEntries([...w.documents].map(([n, b]) => [n, new TextDecoder().decode(b)])));
  const read = async (ref: ArtifactRef): Promise<Uint8Array | null> => {
    const r = await store.read(ref);
    return r.ok ? r.value : null;
  };
  const sources = prepareGroupSources(supply, m1.snapshot);
  if (!sources.ok) throw new Error(sources.issues.join('; '));
  return Promise.all(USERS.map(async (i) => {
    const user = ev.current('principal', U(`u${String(i)}`));
    if (user === null) throw new Error('no user');
    const found = sources.value.policiesOf(user);
    const own = await groupPolicies(supply.evidence, ev, user, read);
    return { engine: found.reasons.length > 0 ? null : found.policies.map((p) => p.document.canonical.sha256).sort(), verifier: own.ok ? own.policies.map((p) => p.sha256).sort() : null };
  }));
}

/** Both directions listed in full and in agreement, and then at most two changes. */
const listingOf = (owner: number, members: readonly boolean[]): Listing => ({ owner, ownerPin: 'latest', when: 'after', outcome: 'success', truncated: false, items: members.flatMap((m, entity) => (m ? [{ entity, pin: 'latest' as const }] : [])) });
type Change = { readonly side: 'group' | 'user'; readonly at: number } & ({ readonly what: 'life'; readonly to: Life } | { readonly what: 'pin'; readonly to: Pin } | { readonly what: 'when'; readonly to: When } | { readonly what: 'drop' | 'leave-out' | 'truncate' | 'add' });
function changed(m: MembershipWorld, c: Change): MembershipWorld {
  const [lives, listings] = c.side === 'group' ? (['groups', 'groupListings'] as const) : (['users', 'userListings'] as const);
  if (c.what === 'life') return { ...m, [lives]: m[lives].map((l, i) => (i === c.at ? c.to : l)) };
  if (c.what === 'leave-out') return { ...m, [listings]: m[listings].filter((l) => l.owner !== c.at) };
  const edit = (l: Listing): Listing => {
    switch (c.what) {
      case 'pin':
        return { ...l, items: l.items.map((x, i) => (i === 0 ? { ...x, pin: c.to } : x)) };
      case 'when':
        return { ...l, when: c.to };
      case 'drop':
        return { ...l, items: l.items.slice(1) };
      case 'truncate':
        return { ...l, truncated: true };
      default:
        return { ...l, items: l.items.some((x) => x.entity === 0) ? l.items : [...l.items, { entity: 0, pin: 'latest' }] };
    }
  };
  return { ...m, [listings]: m[listings].map((l) => (l.owner === c.at ? edit(l) : l)) };
}
const place = { side: fc.constantFrom<'group' | 'user'>('group', 'user'), at: fc.constantFrom(...USERS) };
const change: fc.Arbitrary<Change> = fc.oneof(
  fc.record({ ...place, what: fc.constant('life' as const), to: fc.constantFrom<Life>('recreated', 'stale', 'unobserved') }),
  fc.record({ ...place, what: fc.constant('pin' as const), to: fc.constantFrom<Pin>('none', 'first', 'foreign') }),
  fc.record({ ...place, what: fc.constant('when' as const), to: fc.constantFrom<When>('before', 'gap', 'long-ago') }),
  fc.record({ ...place, what: fc.constantFrom('drop' as const, 'leave-out' as const, 'truncate' as const, 'add' as const) }),
);
const nearlyComplete: fc.Arbitrary<MembershipWorld> = fc
  .tuple(fc.array(fc.array(fc.boolean(), { minLength: 3, maxLength: 3 }), { minLength: 3, maxLength: 3 }), fc.array(change, { maxLength: 2 }))
  .map(([in_, changes]) =>
    changes.reduce(changed, {
      groups: USERS.map((): Life => 'current'),
      users: USERS.map((): Life => 'current'),
      groupListings: USERS.map((g) => listingOf(g, USERS.map((u) => in_[g]?.[u] === true))),
      userListings: USERS.map((u) => listingOf(u, USERS.map((g) => in_[g]?.[u] === true))),
    }),
  );

describe('the groups of a user, read twice', () => {
  it('the verifier takes no set for complete that the engine does not, and finds the same policies', async () => {
    const seen = { both: 0, neither: 0, engineOnly: 0, nonEmpty: 0 };
    await fc.assert(
      fc.asyncProperty(fc.oneof(membershipWorlds, { weight: 2, arbitrary: nearlyComplete }), fc.oneof({ weight: 3, arbitrary: fc.constant([]) }, fc.subarray(USERS)), async (m, bare) => {
        for (const { engine, verifier } of await readings(m, new Set(bare))) {
          if (verifier !== null) expect(engine).toEqual(verifier);
          if (engine === null) seen.neither += 1;
          else if (verifier === null) seen.engineOnly += 1;
          else {
            seen.both += 1;
            if (verifier.length > 0) seen.nonEmpty += 1;
          }
        }
      }),
      { numRuns: 300, seed: 20261223 },
    );
    // The generator reaches both sides of the comparison.
    expect(seen.both).toBeGreaterThan(20);
    expect(seen.nonEmpty).toBeGreaterThan(5);
    expect(seen.neither).toBeGreaterThan(100);
  });
});
