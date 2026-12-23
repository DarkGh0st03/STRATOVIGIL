// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Multivalued context keys (M4b, FR13, FR16), compared with brute force: an
 * oracle written from the reading of each set operator decides absence, the
 * empty set and every subset of a small universe; the region of each state
 * must have that truth vector. The pinned evaluator is compared on the same
 * states; an agreement there is evidence of a common reading, not a proof.
 */
import { runSimulation } from '@actsecurity/iam-simulate';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PARTITION_LIMITS, FamilyMismatch, MAX_ELEMENT_CELLS, MAX_SET_SIZE, extractAtoms, fragmentOf, partitionRequest, regionOf, setRegionOf, type KeyContext, type KeyPartition, type SetValue } from '../../src/validation/index.js';

const KEY = 'aws:TagKeys';
const K = 'aws:tagkeys';
type Test = readonly [quantifier: 'ForAnyValue' | 'ForAllValues', operator: 'StringEquals' | 'StringNotEquals' | 'StringLike' | 'StringNotLike', values: readonly string[]];
const conditionOf = ([q, o, v]: Test): Record<string, unknown> => ({ [`${q}:${o}`]: { [KEY]: [...v] } });
const policies = (...ts: Test[]) => [extractAtoms({ Statement: ts.map((t) => ({ Effect: 'Allow', Condition: conditionOf(t) })) })];
const partition = (ctx: KeyContext | undefined, ...ts: Test[]): KeyPartition => {
  const k = partitionRequest(policies(...ts), ctx === undefined ? {} : { [K]: ctx }).keys[0];
  if (k === undefined) throw new Error('no key');
  return k;
};
const sets = (k: KeyPartition) => {
  if (k.status !== 'complete' || k.valued !== 'multi') throw new Error(k.status);
  return k;
};
const ANY: KeyContext = { valued: 'multi', classification: 'U' };
const known = (...values: string[]): KeyContext => ({ valued: 'multi', classification: 'D', state: { kind: 'set', values } });

/** The oracle. */
const matches = (p: string, s: string): boolean => (p.endsWith('*') ? s.startsWith(p.slice(0, -1)) : p === s);
function holds([q, o, vs]: Test, s: SetValue): boolean {
  if (s.kind === 'absent') return q === 'ForAllValues';
  const one = (v: string): boolean => vs.some((p) => (o.endsWith('Like') ? matches(p, v) : p === v)) !== o.includes('Not');
  return q === 'ForAllValues' ? s.values.every(one) : s.values.some(one);
}
const UNIVERSE = ['a', 'ab', 'b', 'c'];
const STATES: SetValue[] = [{ kind: 'absent' }, ...Array.from({ length: 2 ** UNIVERSE.length }, (_, m) => ({ kind: 'set' as const, values: UNIVERSE.filter((_, i) => (m >> i) % 2 === 1) }))];

const test: fc.Arbitrary<Test> = fc.tuple(fc.constantFrom('ForAnyValue' as const, 'ForAllValues' as const), fc.constantFrom('StringEquals' as const, 'StringNotEquals' as const, 'StringLike' as const, 'StringNotLike' as const), fc.uniqueArray(fc.constantFrom('a', 'b', 'c', 'z', 'a*', '*'), { minLength: 1, maxLength: 3 })).map(([q, o, v]) => [q, o, o.endsWith('Like') ? v : v.map((x) => (x.includes('*') ? 'a' : x))] as const);

describe('the states of a multivalued key', () => {
  it('are absent, empty or a set, and every state has the truth vector of the oracle', () => {
    fc.assert(fc.property(fc.array(test, { minLength: 1, maxLength: 3 }), (ts) => {
      const k = sets(partition(ANY, ...ts));
      expect(k.regions.filter((r) => r.presence === 'absent')).toHaveLength(1);
      expect(k.regions.filter((r) => r.presence === 'empty')).toHaveLength(1);
      for (const s of STATES) expect(setRegionOf(k, s)?.provenance).toEqual(ts.map((t) => holds(t, s)));
      // Each region has its own vector within its presence, and a witness of it.
      const vectors = k.regions.map((r) => `${r.presence}${r.provenance.map(Number).join('')}`);
      expect(new Set(vectors).size).toBe(vectors.length);
      for (const r of k.regions) {
        expect(setRegionOf(k, r.witness)).toBe(r);
        expect(ts.map((t) => holds(t, r.witness))).toEqual(r.provenance);
      }
      // Every combination of cells is in exactly one region.
      expect(k.regions.flatMap((r) => r.touches)).toHaveLength(2 ** k.cells.length - 1);
    }), { numRuns: 150 });
  });

  it('are the known one when the set is known', () => {
    const t: Test = ['ForAllValues', 'StringEquals', ['a', 'b']];
    for (const [ctx, presence, truth] of [
      [known('a', 'b', 'a'), 'set', true],
      [known('a', 'c'), 'set', false],
      [known(), 'empty', true],
      [{ valued: 'multi', classification: 'D', state: { kind: 'absent' } }, 'absent', true],
    ] as const) expect(sets(partition(ctx, t)).regions.map((r) => [r.presence, r.provenance, r.selectable])).toEqual([[presence, [truth], false]]);
    fc.assert(fc.property(fc.array(test, { minLength: 1, maxLength: 3 }), fc.constantFrom(...STATES), (ts, state) => {
      const k = sets(partition({ valued: 'multi', classification: 'D', state }, ...ts));
      expect(k.regions.map((r) => r.provenance)).toEqual([ts.map((x) => holds(x, state))]);
    }), { numRuns: 100 });
  });

  it('are those of the domain when elements, absence and the empty set are bounded', () => {
    const t: Test = ['ForAnyValue', 'StringEquals', ['a']];
    const domain = (classification: 'A' | 'V', absent: boolean, empty: boolean, ...values: string[]): KeyContext => ({ valued: 'multi', classification, absent, empty, elements: values.length === 0 ? { kind: 'none' } : { kind: 'finite', values } });
    const shape = (c: KeyContext) => sets(partition(c, t)).regions.map((r) => [r.presence, r.provenance[0], r.selectable]);
    expect(shape(domain('A', false, false, 'a', 'b'))).toEqual([['set', true, true], ['set', false, true]]);
    expect(shape(domain('V', true, false, 'b'))).toEqual([['absent', false, false], ['set', false, false]]);
    expect(shape(domain('V', false, true))).toEqual([['empty', false, false]]);
    expect(setRegionOf(sets(partition(domain('V', false, false, 'a'), t)), { kind: 'set', values: ['a', 'b'] })).toBeNull();
    expect(setRegionOf(sets(partition(domain('V', false, false, 'a'), t)), { kind: 'absent' })).toBeNull();
    expect(setRegionOf(sets(partition(domain('V', false, false, 'a'), t)), { kind: 'set', values: [] })).toBeNull();
  });

  it('cover the other families', () => {
    const e = extractAtoms({ Statement: [{ Effect: 'Allow', Condition: { 'ForAnyValue:NumericLessThan': { k: '5' }, 'ForAllValues:NumericGreaterThan': { k: '1' }, 'ForAllValues:NotIpAddress': { ip: '10.0.0.0/8' } } }] });
    const r = partitionRequest([e], { k: { valued: 'multi', classification: 'D', state: { kind: 'set', values: ['3', '9'] } }, ip: { valued: 'multi', classification: 'D', state: { kind: 'set', values: ['11.0.0.1', '10.1.1.1'] } } });
    expect(r.keys.map((k) => sets(k).regions.map((x) => x.provenance))).toEqual([[[false]], [[true, true]]]);
    const bad = partitionRequest([e], { k: { valued: 'multi', classification: 'D', state: { kind: 'set', values: ['3', 'x'] } } }).keys[1];
    expect(bad).toMatchObject({ status: 'unsupported', reasons: ['value-not-of-family'] });
  });
});

describe('what is not decided', () => {
  const t: Test = ['ForAnyValue', 'StringEquals', ['a']];
  const reasons = (k: KeyPartition | undefined) => (k?.status === 'unsupported' ? k.reasons : k?.status);

  it('is unsupported: valuedness that does not fit, IfExists, Null over a possible empty set, ARN patterns outside six components', () => {
    expect(reasons(partition(undefined, t))).toEqual(['valuedness']);
    expect(reasons(partition({ classification: 'U' }, t))).toEqual(['valuedness']);
    expect(reasons(partition({ classification: 'D', state: { kind: 'value', value: 'a' } }, t))).toEqual(['valuedness']);
    const plain = (key: string) => [extractAtoms({ Statement: { Effect: 'Allow', Condition: { StringEquals: { [key]: 'a' } } } })];
    expect(reasons(partitionRequest(plain('x:list'), { 'x:list': ANY }).keys[0])).toEqual(['valuedness']);
    // From extraction 0.6.0 a documented list is known as one, whatever the caller says.
    expect(reasons(partitionRequest(plain(KEY), { [K]: ANY }).keys[0])).toEqual(['set-operator-missing']);
    const ifExists = extractAtoms({ Statement: { Effect: 'Allow', Condition: { 'ForAllValues:StringEqualsIfExists': { [KEY]: 'a' } } } });
    expect(ifExists.atoms).toEqual([]);
    expect(reasons(partitionRequest([ifExists], { [K]: ANY }).keys[0])).toEqual(['set-operator-ifexists']);
    expect(extractAtoms({ Statement: { Effect: 'Allow', Condition: { 'ForAnyValue:Null': { k: 'true' } } } }).unsupported.map((u) => u.reason)).toEqual(['unknown-operator']);
    const nul = extractAtoms({ Statement: { Effect: 'Allow', Condition: { Null: { [KEY]: 'false' }, 'ForAllValues:StringEquals': { [KEY]: 'a' } } } });
    expect(reasons(partitionRequest([nul], { [K]: ANY }).keys[0])).toEqual(['null-empty-set']);
    expect(reasons(partitionRequest([nul], { [K]: known() }).keys[0])).toEqual(['null-empty-set']);
    // Where the empty set is excluded, Null is presence: the documented guard of ForAllValues.
    const guarded = sets(partitionRequest([nul], { [K]: { valued: 'multi', classification: 'V', absent: true, empty: false, elements: { kind: 'all' } } }).keys[0] as KeyPartition);
    expect(guarded.regions.map((r) => [r.presence, r.provenance])).toEqual([['absent', [false, true]], ['set', [true, true]], ['set', [true, false]]]);
    const arn = extractAtoms({ Statement: { Effect: 'Allow', Condition: { 'ForAnyValue:ArnLike': { k: 'arn:aws:iam::*:role/x' } } } });
    expect(reasons(partitionRequest([arn], { k: ANY }).keys[0])).toEqual(['arn-components']);
    expect(partitionRequest([arn], { k: known('arn:aws:iam::1:role/x') }).keys[0]?.status).toBe('complete');
  });

  it('has no fragment of single states', () => {
    const atom = policies(t)[0]?.atoms[0];
    if (atom === undefined) throw new Error('no atom');
    expect(atom.quantifier).toBe('any');
    expect(() => fragmentOf(atom)).toThrow(FamilyMismatch);
    const k = partition(ANY, t);
    expect(regionOf(k, { kind: 'value', value: 'a' })).toBeNull();
  });
});

describe('bounds', () => {
  it('stop at the cells, the set size and the regions, and say which', () => {
    const letters = Array.from('abcdefghij');
    const n = (count: number): Test[] => letters.slice(0, count).map((c) => ['ForAnyValue', 'StringEquals', [c]] as const);
    // n distinct values and everything else: n + 1 cells.
    expect(MAX_ELEMENT_CELLS).toBe(10);
    expect(partition(ANY, ...n(10))).toMatchObject({ status: 'incomplete', budget: 'element-cells' });
    // Nine cells of values, one of the rest: within the cells, past the regions.
    expect(partition(ANY, ...n(9))).toMatchObject({ status: 'incomplete', budget: 'regions-per-key' });
    // The same atom again and again: two cells, and only the number of atoms grows.
    const same = (count: number) => partition(ANY, ...Array.from({ length: count }, (): Test => ['ForAnyValue', 'StringEquals', ['a']]));
    expect(same(DEFAULT_PARTITION_LIMITS.maxAtomsPerKey).status).toBe('complete');
    expect(same(DEFAULT_PARTITION_LIMITS.maxAtomsPerKey + 1)).toMatchObject({ status: 'incomplete', budget: 'atoms-per-key' });
    const wide = { ...DEFAULT_PARTITION_LIMITS, maxRegionsPerKey: 2000 };
    expect(partitionRequest(policies(...n(9)), { [K]: ANY }, wide).keys[0]?.status).toBe('complete');
    const many = (count: number) => known(...Array.from({ length: count }, (_, i) => `v${String(i)}`));
    expect(partition(many(MAX_SET_SIZE), ['ForAnyValue', 'StringEquals', ['v0']]).status).toBe('complete');
    expect(partition(many(MAX_SET_SIZE + 1), ['ForAnyValue', 'StringEquals', ['v0']])).toMatchObject({ status: 'incomplete', budget: 'set-size' });
    // The bound is on the values of the set, not on how often each is written.
    const repeated = known(...Array.from({ length: MAX_SET_SIZE + 1 }, (_, i) => `v${String(i % 2)}`));
    expect(partition(repeated, ['ForAnyValue', 'StringEquals', ['v0']]).status).toBe('complete');
    const big: Test = ['ForAnyValue', 'StringLike', [`*a${'?'.repeat(12)}`]];
    expect(partition(ANY, big)).toMatchObject({ status: 'incomplete', budget: 'automaton-states' });
    expect(partition(ANY, ['ForAnyValue', 'StringLike', [`*a${'?'.repeat(11)}`]], ['ForAnyValue', 'StringLike', ['*a']])).toMatchObject({ status: 'incomplete', budget: 'automaton-states' });
  });
});

describe('the pinned evaluator', () => {
  it('decides every set operator, value list and state as the reading does', async () => {
    const differences: string[] = [];
    let compared = 0;
    const lists = [['a'], ['a', 'b'], ['a*']];
    for (const q of ['ForAnyValue', 'ForAllValues'] as const)
      for (const o of ['StringEquals', 'StringNotEquals', 'StringLike', 'StringNotLike'] as const)
        for (const vs of lists) {
          if (!o.endsWith('Like') && vs.includes('a*')) continue;
          const t: Test = [q, o, vs];
          const k = sets(partition(ANY, t));
          for (const s of STATES) {
            const r = await runSimulation(
              {
                request: { principal: 'arn:aws:iam::111111111111:user/alice', action: 'sqs:SendMessage', resource: { resource: 'arn:aws:sqs:us-east-1:111111111111:q', accountId: '111111111111' }, contextVariables: s.kind === 'absent' ? {} : { [KEY]: [...s.values] } },
                identityPolicies: [{ name: 'p', policy: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 'sqs:SendMessage', Resource: '*', Condition: conditionOf(t) }] } }],
                serviceControlPolicies: [],
                resourceControlPolicies: [],
              },
              { simulationMode: 'Strict' },
            );
            const observed = r.resultType === 'single' ? r.result.analysis.result : r.resultType;
            compared++;
            if ((observed === 'Allowed') !== (setRegionOf(k, s)?.provenance[0] ?? null)) differences.push(`${q}:${o} ${vs.join()} at ${s.kind === 'absent' ? 'absent' : `{${s.values.join()}}`}: evaluator ${observed}`);
          }
        }
    expect(compared).toBe(20 * 17);
    expect(differences).toEqual([]);
  }, 120_000);
});
