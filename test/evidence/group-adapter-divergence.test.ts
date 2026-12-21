// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The adapter against a normalizer that disagrees with it. The normalizer is
 * replaced by one with the defect of group evidence 0.2.1: it records one
 * pair of an omitting inventory and leaves the others complete. The adapter
 * reproduces that evidence byte for byte, so only its own comparison of the
 * two membership directions can find the difference.
 */
import { describe, expect, it, vi } from 'vitest';
import type { GroupEvidence } from '../../src/domain/index.js';
import type * as GroupNormalize from '../../src/evidence/group-normalize.js';
import { adaptGroupEvidence } from '../../src/evidence/index.js';
import { roleObs, world as m1World } from './m1-adapter-world.js';
import { CONFIG, G, U, World, gid, review, uid } from './group-world.js';

const defect = vi.hoisted(() => ({ on: false }));

vi.mock('../../src/evidence/group-normalize.js', async (importOriginal) => {
  const actual = await importOriginal<typeof GroupNormalize>();
  const isBob = (text: string): boolean => text.includes(':user:user/bob#');
  return {
    ...actual,
    normalizeGroupEvidence: (input: Parameters<typeof actual.normalizeGroupEvidence>[0]): GroupEvidence => {
      const e = actual.normalizeGroupEvidence(input);
      if (!defect.on) return e;
      return {
        ...e,
        conflicts: e.conflicts.filter((c) => !isBob(c.subject)),
        userGroups: e.userGroups.map((i) => (isBob(i.inventoryId) ? { ...i, completeness: 'complete', state: 'complete-non-empty', stateReason: 'complete listing' } : i)),
      };
    },
  };
});

function adapt(): ReturnType<typeof adaptGroupEvidence> {
  const w = new World();
  w.group(G('ops'), gid(1));
  w.members(G('ops'), [], { groupId: gid(1) });
  for (const [name, n] of [['alice', 1], ['bob', 2]] as const) {
    w.user(U(name), uid(n));
    w.userGroups(U(name), [{ arn: G('ops'), groupId: gid(1) }], { userId: uid(n) });
  }
  const bundle = w.bundle();
  const { evidence } = review(w, CONFIG, bundle);
  return adaptGroupEvidence({ m1: m1World([roleObs()]), group: { evidence, bundleBytes: new TextEncoder().encode(JSON.stringify(bundle)), config: CONFIG, documents: w.documents } });
}

describe('group adapter against a diverging normalizer', () => {
  it('rejects the output instead of compensating for the difference', () => {
    defect.on = false;
    expect(adapt().ok).toBe(true);
    defect.on = true;
    expect(adapt()).toMatchObject({
      ok: false,
      issues: [{ code: 'derivation-mismatch', pointer: '/group/evidence', message: expect.stringMatching(/user\/bob#\S+ is recorded as complete; its parts and the other membership direction give contradicted$/) as string }],
    });
  });
});
