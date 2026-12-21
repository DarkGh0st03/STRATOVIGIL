// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Properties of what membership listings establish, over generated worlds and
 * against the naive oracle of membership-world.ts: a listing is declared
 * complete exactly when it is complete and every entry denotes one
 * incarnation, and an absence is never read from any other listing. Each
 * property also has deterministic cases in group-slot-completeness.test.ts.
 */
import fc from 'fast-check';
import { describe, expect, it, vi } from 'vitest';
import { GROUP_SUBJECT_KIND, type GroupListingEntry } from '../../src/domain/index.js';
import { assessAdapterFreshness, encodeGroupSlotKey, validateGroupAdapterOutput, viewSlot, viewSlotAsOf, viewSlotClass } from '../../src/evidence/index.js';
import { adapted } from './adapted-world.js';
import { policyDoc } from './freshness-world.js';
import { gid, uid } from './group-world.js';
import { AS_OF } from './helpers.js';
import { buildWorld, establishedOf, membershipWorlds, namesLatest, type Life } from './membership-world.js';

vi.setConfig({ testTimeout: 60_000 });

const index = (identity: string): number => Number(/\/[gu](\d+)#/.exec(identity)?.[1]);
/** The latest incarnation of an entity of a generated world, as an identity id. */
const latest = (type: 'group' | 'user', i: number): string => `aws:aws:111111111111:-:${type}:${type}/${type === 'group' ? 'g' : 'u'}${String(i)}#${type === 'group' ? gid(100 + i) : uid(100 + i)}`;
const observedNow = (l: Life): boolean => l === 'current' || l === 'recreated';

describe('membership listings: properties of the declaration', () => {
  it('are declared complete exactly when every entry is attributed, and no other listing gives an absence', () => {
    const seen = { complete: 0, unattributed: 0, absent: 0, unknown: 0 };
    fc.assert(
      fc.property(membershipWorlds, (m) => {
        const { evidence, output } = adapted(buildWorld(m));
        const established = establishedOf(m);
        const fresh = assessAdapterFreshness(output, policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: 7 * 86_400 }));
        if (!fresh.ok) throw new Error(JSON.stringify(fresh.issues));
        for (const [side, slotClass, inventories, entityType, entities] of [
          ['g', 'group-membership', evidence.memberships, 'user', m.users],
          ['u', 'user-group-membership', evidence.userGroups, 'group', m.groups],
        ] as const) {
          for (const inventory of inventories) {
            const listing = output.group.listings.find((l): l is GroupListingEntry => l.inventoryId === inventory.inventoryId);
            if (listing === undefined) throw new Error(inventory.inventoryId);
            // What was observed stays as the group evidence has it.
            expect([listing.observedCompleteness, listing.state]).toEqual([inventory.completeness, inventory.state]);
            const current = inventory.applicability.state === 'current';
            const owner = index(inventory.inventoryId);
            const complete = current && (side === 'g' ? established.groups : established.users).has(owner);
            expect([inventory.inventoryId, listing.declared]).toEqual([inventory.inventoryId, complete ? 'complete' : 'incomplete']);
            if (complete) seen.complete += 1;
            else if (current && inventory.completeness === 'complete') seen.unattributed += 1;
            const at = { subjectKind: GROUP_SUBJECT_KIND, subject: listing.subject };
            const known = viewSlotClass(output.overlay, output.state, { owner: at, slotClass });
            expect(known.ok && known.value.knowledge).toBe(complete ? 'closed' : 'open');
            if (!current) continue;
            entities.forEach((life, e) => {
              if (!observedNow(life)) return;
              const member = latest(entityType, e);
              const slot = { ...at, slotClass, slotKey: { by: 'name', name: encodeGroupSlotKey(side === 'g' ? { by: 'member', member } : { by: 'group', group: member }) } };
              const expected = namesLatest(m, side, owner, e) ? 'present' : complete ? 'known-absent' : 'unknown';
              const [v, t] = [viewSlot(output.overlay, output.state, slot), viewSlotAsOf(output.overlay, output.state, fresh.value.assessment, slot)];
              expect([member, v.ok && v.value.observed.status, t.ok && t.value.current.status]).toEqual([member, expected, expected]);
              if (expected === 'known-absent') seen.absent += 1;
              if (expected === 'unknown') seen.unknown += 1;
            });
          }
        }
        // The reader applies the same rule to the stored form.
        expect(validateGroupAdapterOutput(JSON.parse(JSON.stringify(output))).ok).toBe(true);
      }),
      { numRuns: 120 },
    );
    // The worlds reach every case that matters.
    expect(Object.values(seen).every((n) => n > 0), JSON.stringify(seen)).toBe(true);
  });
});
