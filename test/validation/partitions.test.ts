// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Partitions over one request (M4b), compared with brute force:
 * every state of a small universe that the key may take falls in exactly one
 * region, the provenance of that region is the truth value of every atom on
 * the state, and every region has a witness of its own vector.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PARTITION_LIMITS, contains, extractAtoms, fragmentOf, partitionRequest, regionOf, type KeyContext, type KeyPartition, type RequestValue } from '../../src/validation/index.js';

const policy = (condition: Record<string, unknown>, effect = 'Allow') => extractAtoms({ Statement: [{ Effect: effect, Action: '*', Resource: '*', Condition: condition }] });
const complete = (p: KeyPartition) => {
  if (p.status !== 'complete' || p.valued !== 'single') throw new Error(p.status);
  return p;
};

const STRINGS = ['a', 'b', 'c', 'd'];
const NUMBERS = ['-1', '0', '0.5', '1', '2', '3'];
const universe = (family: 'string' | 'numeric'): RequestValue[] => [{ kind: 'absent' }, ...(family === 'string' ? STRINGS : NUMBERS).map((value) => ({ kind: 'value' as const, value }))];

describe('one request', () => {
  it('splits a key into disjoint regions that cover its states, with their provenance', () => {
    const e = policy({ StringEquals: { 'aws:PrincipalTag/team': ['ops'] }, StringNotEqualsIfExists: { 'aws:PrincipalTag/team': ['dev', 'ops'] } });
    const r = partitionRequest([e], {});
    expect(r.completeness).toBe('complete');
    const k = complete(r.keys[0] as KeyPartition);
    expect(k.key).toBe('aws:principaltag/team');
    expect(k.classification).toBe('U');
    expect(k.regions.map((x) => [x.presence, x.provenance])).toEqual([
      ['present', [true, false]],
      ['absent', [false, true]],
      ['present', [false, true]],
      ['present', [false, false]],
    ]);
    expect(regionOf(k, { kind: 'value', value: 'ops' })?.provenance).toEqual([true, false]);
    expect(regionOf(k, { kind: 'value', value: 'dev' })?.provenance).toEqual([false, false]);
    expect(regionOf(k, { kind: 'value', value: 'qa' })?.provenance).toEqual([false, true]);
    expect(regionOf(k, { kind: 'absent' })?.presence).toBe('absent');
    expect(Object.isFrozen(r) && Object.isFrozen(k.regions)).toBe(true);
  });

  it('keeps only the regions a known state, a domain of choices or an environment domain allows', () => {
    const e = policy({ NumericLessThan: { n: '2' } });
    const known = complete(partitionRequest([e], { n: { classification: 'D', state: { kind: 'value', value: '1' } } }).keys[0] as KeyPartition);
    expect(known.regions.map((x) => [x.presence, x.provenance, x.selectable])).toEqual([['present', [true], false]]);
    const absent = complete(partitionRequest([e], { n: { classification: 'D', state: { kind: 'absent' } } }).keys[0] as KeyPartition);
    expect(absent.regions.map((x) => [x.presence, x.provenance])).toEqual([['absent', [false]]]);
    const domain = fragmentOf(policy({ NumericGreaterThanEquals: { n: '0' } }).atoms[0] ?? (null as never));
    const chosen = complete(partitionRequest([e], { n: { classification: 'A', domain } }).keys[0] as KeyPartition);
    expect(chosen.regions.map((x) => [x.presence, x.provenance, x.selectable])).toEqual([['present', [true], true], ['present', [false], true]]);
    const env = complete(partitionRequest([e], { n: { classification: 'V', domain } }).keys[0] as KeyPartition);
    expect(env.regions.every((x) => !x.selectable)).toBe(true);
  });

  it('is unsupported for constructs outside the fragment and for mixed families, never a missing region', () => {
    const r = partitionRequest([policy({ StringLike: { k: '${aws:username}*' }, StringEquals: { j: 'x' } })], {});
    expect(r.completeness).toBe('unsupported');
    expect(r.keys.map((k) => [k.key, k.status])).toEqual([['j', 'complete'], ['k', 'unsupported']]);
    const mixed = partitionRequest([policy({ StringEquals: { k: 'a' }, NumericEquals: { k: '1' } })], {});
    expect(mixed.keys[0]).toMatchObject({ status: 'unsupported', reasons: ['family-mismatch'] });
    const notOfFamily = partitionRequest([policy({ NumericEquals: { k: '1' } })], { k: { classification: 'D', state: { kind: 'value', value: 'one' } } });
    expect(notOfFamily.keys[0]).toMatchObject({ status: 'unsupported', reasons: ['value-not-of-family'] });
    const malformed = partitionRequest([extractAtoms({ Statement: ['x'] })], {});
    expect([malformed.completeness, malformed.unattributed.length]).toEqual(['unsupported', 1]);
  });

  it('is incomplete when a budget stops it, and says which', () => {
    const atoms = policy({ StringEquals: { k: ['a'] }, StringNotEquals: { k: ['b'] }, StringEqualsIfExists: { k: ['c'] } });
    expect(atoms.atoms).toHaveLength(3);
    expect(partitionRequest([atoms], {}, { ...DEFAULT_PARTITION_LIMITS, maxAtomsPerKey: 2 }).keys[0]).toMatchObject({ status: 'incomplete', budget: 'atoms-per-key' });
    expect(partitionRequest([atoms], {}, { ...DEFAULT_PARTITION_LIMITS, maxAtomsPerKey: 3 }).keys[0]?.status).toBe('complete');
    expect(partitionRequest([atoms], {}, { ...DEFAULT_PARTITION_LIMITS, maxRegionsPerKey: 2 }).keys[0]).toMatchObject({ status: 'incomplete', budget: 'regions-per-key' });
    // One atom: two cells fit a budget of two, its three regions do not.
    const one = policy({ StringEquals: { k: ['a'] } });
    expect(partitionRequest([one], {}, { ...DEFAULT_PARTITION_LIMITS, maxRegionsPerKey: 2 }).keys[0]).toMatchObject({ status: 'incomplete', budget: 'regions-per-key' });
    expect(partitionRequest([one], {}, { ...DEFAULT_PARTITION_LIMITS, maxRegionsPerKey: 3 }).keys[0]?.status).toBe('complete');
    // A determined key: empty cells are dropped as they appear, so one region fits a budget of one.
    const determined = { k: { classification: 'D', state: { kind: 'value', value: 'a' } } } as const;
    const d = partitionRequest([atoms], determined, { ...DEFAULT_PARTITION_LIMITS, maxRegionsPerKey: 1 }).keys[0];
    expect(d?.status === 'complete' ? d.regions.map((x) => x.provenance) : d).toEqual([[true, true, false]]);
    const two = policy({ StringEquals: { a: 'x', b: 'y' } });
    const r = partitionRequest([two], {}, { ...DEFAULT_PARTITION_LIMITS, maxKeys: 1 });
    expect([r.completeness, r.keys.map((k) => k.status)]).toEqual(['incomplete', ['complete', 'incomplete']]);
    // A truncated extraction makes the request incomplete, whatever its keys.
    const truncated = extractAtoms({ Statement: [{ Effect: 'Allow', Condition: { StringEquals: { a: 'x' } } }, { Effect: 'Allow', Condition: { StringEquals: { a: 'y' } } }] }, { maxStatements: 1, maxAtoms: 10, maxValuesPerAtom: 4 });
    expect(partitionRequest([truncated], {}).completeness).toBe('incomplete');
  });
});

describe('against brute force', () => {
  const op = (family: 'string' | 'numeric'): fc.Arbitrary<{ o: string; v: string[] }> =>
    family === 'string'
      ? fc.record({ o: fc.constantFrom('StringEquals', 'StringNotEquals', 'StringEqualsIfExists', 'StringNotEqualsIfExists', 'Null'), v: fc.uniqueArray(fc.constantFrom(...STRINGS), { minLength: 1, maxLength: 2 }) })
      : fc.record({ o: fc.constantFrom('NumericEquals', 'NumericLessThan', 'NumericGreaterThanEquals', 'NumericNotEqualsIfExists', 'Null'), v: fc.uniqueArray(fc.constantFrom(...NUMBERS), { minLength: 1, maxLength: 2 }) });

  it.each(['string', 'numeric'] as const)('%s: coverage, disjointness, provenance and witnesses', (family) => {
    const ctxArb: fc.Arbitrary<KeyContext> = fc.oneof(
      fc.constant<KeyContext>({ classification: 'U' }),
      fc.constantFrom(...universe(family)).map((state): KeyContext => ({ classification: 'D', state })),
    );
    fc.assert(
      fc.property(fc.array(op(family), { minLength: 1, maxLength: 4 }), ctxArb, (ops, ctx) => {
        const conditions = ops.map(({ o, v }) => ({ Effect: 'Allow', Condition: { [o]: { k: o === 'Null' ? [v[0] === STRINGS[0] || v[0] === NUMBERS[0] ? 'true' : 'false'] : v } } }));
        const e = extractAtoms({ Statement: conditions });
        const fragments = e.atoms.map(fragmentOf);
        const p = partitionRequest([e], { k: ctx });
        const k = complete(p.keys[0] as KeyPartition);
        const allowed = ctx.classification === 'D' ? [ctx.state] : universe(family);
        for (const s of universe(family)) {
          const holding = k.regions.filter((r) => contains(r.fragment, s));
          if (!allowed.some((x) => JSON.stringify(x) === JSON.stringify(s))) {
            expect(holding).toEqual([]);
            continue;
          }
          expect(holding).toHaveLength(1);
          expect(holding[0]?.provenance).toEqual(fragments.map((f) => contains(f, s)));
          expect(holding[0]?.presence).toBe(s.kind === 'absent' ? 'absent' : 'present');
        }
        for (const r of k.regions) {
          expect(contains(r.fragment, r.witness)).toBe(true);
          expect(fragments.map((f) => contains(f, r.witness))).toEqual(r.provenance);
        }
        const vectors = k.regions.map((r) => `${r.presence}:${r.provenance.join()}`);
        expect(new Set(vectors).size).toBe(vectors.length);
      }),
      { numRuns: 200 },
    );
  });
});
