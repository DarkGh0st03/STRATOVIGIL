// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Properties of the contradictions between the two membership directions:
 * the recorded set is exactly that of a naive, independent oracle, and
 * neither the observation ids nor the order of the bundle change it. Each
 * property also has deterministic cases in
 * group-membership-conflicts.test.ts and group-adapter-conflicts.test.ts.
 */
import fc from 'fast-check';
import { describe, expect, it, vi } from 'vitest';
import type { GroupEvidence } from '../../src/domain/index.js';
import { adaptGroupEvidence, groupMembershipContradictionsOf, validateGroupAdapterOutput } from '../../src/evidence/index.js';
import { CONFIG, review } from './group-world.js';
import { roleObs, world as m1World } from './m1-adapter-world.js';
import { buildWorld, expectedOf, membershipWorlds, observedOf } from './membership-world.js';

vi.setConfig({ testTimeout: 60_000 });

/** The evidence without raw provenance, ids mapped by `rename`, and every list in an order that does not depend on ids. */
function semantic(e: GroupEvidence, rename: ReadonlyMap<string, string> = new Map()): unknown {
  const visit = (value: unknown, key: string): unknown => {
    if (key === 'rawPointer' || key === 'bundleRaw') return null;
    if (typeof value === 'string') return key === 'observationId' || key === 'evidence' ? (rename.get(value) ?? value) : value;
    if (Array.isArray(value)) return value.map((x) => visit(x, key)).sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
    if (typeof value === 'object' && value !== null) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, visit(v, k)]));
    return value;
  };
  return visit(e, '');
}

describe('membership contradictions: properties', () => {
  it('are exactly those of a naive oracle, with their evidence and the completeness they leave', () => {
    let pairs = 0;
    let shared = 0;
    fc.assert(
      fc.property(membershipWorlds, (m) => {
        const expected = expectedOf(m);
        expect(observedOf(review(buildWorld(m)).evidence)).toEqual(expected);
        pairs += expected.pairs.length;
        if (new Set(expected.pairs.map((p) => `${p.observedBy}${String(p.observedBy === 'user' ? p.group : p.user)}`)).size < expected.pairs.length) shared += 1;
      }),
      { numRuns: 400 },
    );
    // The worlds do reach the case that matters: several pairs of one omitting inventory.
    expect(pairs).toBeGreaterThan(100);
    expect(shared).toBeGreaterThan(10);
  });

  it('do not depend on observation ids or on the order of the bundle', () => {
    fc.assert(
      fc.property(membershipWorlds, fc.infiniteStream(fc.nat({ max: 1_000_000 })), (m, numbers) => {
        const w = buildWorld(m);
        const before = review(w);
        const next = (): number => numbers.next().value as number;
        const ids = w.observations.map((o) => String(o['observationId']));
        const shuffled = ids.map((id) => ({ id, at: next() })).sort((a, b) => a.at - b.at || (a.id < b.id ? -1 : 1)).map((x) => x.id);
        const renamed = new Map(ids.map((id, i) => [id, `x${String(shuffled.indexOf(id)).padStart(4, '0')}-${String(i % 3)}`] as const));
        const observations = w.observations.map((o) => ({ o: { ...o, observationId: renamed.get(String(o['observationId'])) }, at: next() })).sort((a, b) => a.at - b.at).map((x) => x.o);
        const after = review(w, CONFIG, { ...w.bundle(), observations });
        const back = new Map([...renamed].map(([from, to]) => [to, from] as const));
        expect(semantic(after.evidence, back)).toEqual(semantic(before.evidence));
      }),
      { numRuns: 200 },
    );
  });

  it('are found again by the adapter from its own tables, with the same completeness', () => {
    const m1 = m1World([roleObs()]);
    fc.assert(
      fc.property(membershipWorlds, (m) => {
        const w = buildWorld(m);
        const bundle = w.bundle();
        const { evidence } = review(w, CONFIG, bundle);
        const adapted = adaptGroupEvidence({ m1, group: { evidence, bundleBytes: new TextEncoder().encode(JSON.stringify(bundle)), config: CONFIG, documents: w.documents } });
        if (!adapted.ok) throw new Error(JSON.stringify(adapted.issues));
        const pairs = groupMembershipContradictionsOf(adapted.value);
        if (!pairs.ok) throw new Error(JSON.stringify(pairs.issues));
        const name = (identity: string): number => Number(/[gu](\d+)#/.exec(identity)?.[1]);
        const found = pairs.value.map((p) => `${String(name(p.group))}|${String(name(p.user))}|${p.observedBy === 'group-membership' ? 'group' : 'user'}`).sort();
        expect(found).toEqual(expectedOf(m).pairs.map((p) => `${String(p.group)}|${String(p.user)}|${p.observedBy}`).sort());
        const { listings } = adapted.value.group;
        for (const inventory of [...evidence.memberships, ...evidence.userGroups]) {
          const listing = listings.find((l) => l.inventoryId === inventory.inventoryId);
          if (listing !== undefined) expect([listing.observedCompleteness, listing.state]).toEqual([inventory.completeness, inventory.state]);
        }
        // The reader checks the same rule again on the stored form.
        expect(validateGroupAdapterOutput(JSON.parse(JSON.stringify(adapted.value))).ok).toBe(true);
      }),
      { numRuns: 100 },
    );
  });
});
