// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The verifier of condition region proofs (M4c, MC4): proofs of the engine's
 * partitions are VERIFIED, and every alteration of a proof is refused. The
 * alterations are the negative corpus of this proof type, written before the
 * engine made such proofs.
 */
import { readFileSync, readdirSync } from 'node:fs';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { ConditionKeyProof, ConditionRegionProof, PossibleStates } from '../../src/domain/index.js';
import { canonicalBytes } from '../../src/foundation/index.js';
import { REGION_VERIFIER_VERSION, verifyConditionRegions, verifyConditionRegionsBytes, type RegionVerification } from '../../src/verification/index.js';
import { PROFILE_DIGEST, engineProof, policy, states } from './region-proof-world.js';

type By = Readonly<Record<string, PossibleStates>>;
const verify = (proof: unknown, policies: readonly unknown[], by: By = {}, profileDigest = PROFILE_DIGEST): RegionVerification => verifyConditionRegions({ proof, policies, profileDigest, states: new Map(Object.entries(by)) });
const failed = (v: RegionVerification): string[] => v.checks.filter((c) => c.status !== 'pass').map((c) => c.id);
const details = (v: RegionVerification): string => v.checks.filter((c) => c.status !== 'pass').map((c) => c.detail).join('; ');
const outcome = (v: RegionVerification): unknown => (v.status === 'VERIFIED' ? v.status : [v.status, ...failed(v)]);

const P = [policy({ StringLike: { 'aws:x': ['a*', 'b'] }, NumericLessThan: { 'app:n': '10' } }, { StringNotEquals: { 'AWS:X': 'ab' } }), policy({ NumericGreaterThanEqualsIfExists: { 'app:n': 5 }, Null: { 'aws:x': 'false' } })];
const BY: By = { 'app:n': states({ classification: 'V', absent: false, values: ['3', '7', '12'] }) };
const PROOF = engineProof(P, BY);
type Split = Extract<ConditionKeyProof, { status: 'split' }>;
/** A copy of a proof with one change. */
function altered(change: (p: ConditionRegionProof, key: (name: string) => Split) => void, from: ConditionRegionProof = PROOF): ConditionRegionProof {
  const copy = JSON.parse(JSON.stringify(from)) as ConditionRegionProof;
  change(copy, (name) => copy.keys.find((k) => k.key === name) as Split);
  return copy;
}

describe('a proof of the engine', () => {
  it('is VERIFIED, with the regions written out by hand', () => {
    const v = verify(PROOF, P, BY);
    expect(outcome(v)).toBe('VERIFIED');
    expect(v.verifierVersion).toBe(REGION_VERIFIER_VERSION);
    const regions = (name: string) => v.keys.find((k) => k.key === name)?.regions.map((r) => `${r.presence} ${r.truths.map(Number).join('')}`).sort();
    // like a*|b, not ab, present: other text, `ab`, `a` or `b`; absent satisfies the negated test only.
    expect(regions('aws:x')).toEqual(['absent 010', 'present 011', 'present 101', 'present 111']);
    // < 10, >= 5.
    expect(regions('app:n')).toEqual(['present 01', 'present 10', 'present 11']);
    expect([v.unread, v.unsplit]).toEqual([[], []]);
    expect(Object.isFrozen(v) && Object.isFrozen(v.checks)).toBe(true);
  });

  it('is VERIFIED for random policies over every type, and never INCONCLUSIVE for what the engine splits', () => {
    const text = fc.constantFrom('a', 'ab', 'a*', '*b', '?', 'b?', '*', '');
    const number = fc.constantFrom('0', '1', '-1', '1.5', '10', '0.000001');
    const date = fc.constantFrom('2026-01-01', '2026-01-01T00:00:00.001Z', '2025-12-31T23:00:00-01:00', '1969-12-31');
    const ip = fc.constantFrom('10.0.0.0/8', '10.1.0.0/16', '10.1.2.3', '::/0', 'fe80::/10', '0.0.0.0/0', '::1');
    const values = <T>(v: fc.Arbitrary<T>) => fc.array(v, { minLength: 1, maxLength: 3 });
    const compare = fc.constantFrom('Equals', 'NotEquals', 'LessThan', 'LessThanEquals', 'GreaterThan', 'GreaterThanEquals', 'EqualsIfExists', 'LessThanIfExists');
    const atom = fc.oneof(
      fc.tuple(fc.constantFrom('StringLike', 'StringNotLike', 'StringEquals', 'StringNotEqualsIfExists'), fc.constant('k:text'), values(text)),
      fc.tuple(compare.map((c) => `Numeric${c}`), fc.constant('k:number'), values(number)),
      fc.tuple(compare.map((c) => `Date${c}`), fc.constant('k:date'), values(date)),
      fc.tuple(fc.constantFrom('IpAddress', 'NotIpAddress', 'NotIpAddressIfExists', 'IpAddressIfExists'), fc.constant('k:ip'), values(ip)),
      fc.tuple(fc.constantFrom('Bool', 'BoolIfExists'), fc.constant('k:bool'), values(fc.constantFrom('true', 'false'))),
      fc.tuple(fc.constant('Null'), fc.constantFrom('k:text', 'k:number', 'k:date', 'k:ip', 'k:bool'), fc.constantFrom('true', 'false').map((v) => [v])),
      fc.tuple(fc.constantFrom('ForAnyValue:StringLike', 'ForAllValues:StringEquals', 'ForAllValues:StringNotLike'), fc.constant('k:set'), values(text)),
    );
    const some = <T>(v: fc.Arbitrary<T>) => fc.uniqueArray(v, { minLength: 1, maxLength: 3 });
    const possible = fc.record({
      'k:text': fc.option(fc.record({ absent: fc.boolean(), values: some(fc.constantFrom('a', 'ab', 'bb', 'q', '*')) }), { nil: null }),
      'k:number': fc.option(fc.record({ absent: fc.boolean(), values: some(fc.constantFrom('0', '1', '1.25', '11')) }), { nil: null }),
      'k:ip': fc.option(fc.record({ absent: fc.boolean(), values: some(fc.constantFrom('10.0.0.1', '10.1.2.3', '::1', 'fe80::1')) }), { nil: null }),
    });
    fc.assert(
      fc.property(fc.array(atom, { minLength: 1, maxLength: 6 }), possible, fc.boolean(), (atoms, given, emptySet) => {
        const policies = [policy(...atoms.map(([op, key, v]) => ({ [op]: { [key]: v } })))];
        const by: Record<string, PossibleStates> = { 'k:set': states({ valued: 'multi', empty: emptySet, classification: emptySet ? 'U' : 'V' }) };
        for (const [k, g] of Object.entries(given)) if (g !== null) by[k] = states({ classification: 'V', ...g });
        const proof = engineProof(policies, by);
        const v = verify(proof, policies, by);
        expect(outcome(v), JSON.stringify([policies, by, v.checks.filter((c) => c.status !== 'pass')])).toBe('VERIFIED');
        expect(proof.keys.every((k) => k.status === 'split')).toBe(true);
      }),
      { numRuns: 400 },
    );
  });

  it('is VERIFIED for known states: a value, an absence, a set', () => {
    const p = [policy({ StringEquals: { k: 'a' }, 'ForAllValues:StringLike': { s: 'a*' }, 'ForAnyValue:StringEquals': { S: 'b' } })];
    for (const [k, s, regions] of [
      [states({ classification: 'D', absent: false, values: ['a'] }), states({ valued: 'multi', classification: 'D', absent: false, values: ['ab', 'b'] }), ['present 1', 'present 01']],
      [states({ classification: 'D', values: [] }), states({ valued: 'multi', classification: 'D', absent: false, empty: true, values: [] }), ['absent 0', 'empty 10']],
      [states({ classification: 'D', values: [] }), states({ valued: 'multi', classification: 'D', values: [] }), ['absent 0', 'absent 10']],
    ] as const) {
      const v = verify(engineProof(p, { k, s }), p, { k, s });
      expect(outcome(v)).toBe('VERIFIED');
      expect(v.keys.flatMap((x) => x.regions.map((r) => `${r.presence} ${r.truths.map(Number).join('')}`))).toEqual(regions);
    }
  });

  it('is read from bytes under bounds', () => {
    const b = canonicalBytes(PROOF);
    if (!b.ok) throw new Error(b.error);
    const input = { policies: P, profileDigest: PROFILE_DIGEST, states: new Map(Object.entries(BY)) };
    expect(verifyConditionRegionsBytes(b.value, input).status).toBe('VERIFIED');
    expect(outcome(verifyConditionRegionsBytes(b.value.slice(1), input))).toEqual(['FAILED', 'proof:read']);
    expect(outcome(verifyConditionRegionsBytes(new TextEncoder().encode(`"${'x'.repeat(9_000)}"`), input))).toEqual(['INCONCLUSIVE', 'proof:read']);
  });
});

describe('an altered proof is never VERIFIED', () => {
  const index = (name: string): number => PROOF.keys.findIndex((k) => k.key === name);
  const regionsOf = (name: string): string => `key:${String(index(name))}:regions`;

  it('omitted regions: any one of them, and all but one', () => {
    for (const k of PROOF.keys) {
      const n = k.status === 'split' ? k.regions.length : 0;
      for (let i = 0; i < n; i++) expect(outcome(verify(altered((_p, key) => key(k.key).regions.splice(i, 1)), P, BY))).toEqual(['FAILED', regionsOf(k.key)]);
      expect(outcome(verify(altered((_p, key) => key(k.key).regions.splice(1)), P, BY))).toEqual(['FAILED', regionsOf(k.key)]);
    }
  });

  it('repeated regions, also in place of a missing one', () => {
    expect(outcome(verify(altered((_p, key) => key('aws:x').regions.push(key('aws:x').regions[0] as never)), P, BY))).toEqual(['FAILED', regionsOf('aws:x')]);
    expect(outcome(verify(altered((_p, key) => (key('aws:x').regions[1] = key('aws:x').regions[0] as never)), P, BY))).toEqual(['FAILED', regionsOf('aws:x')]);
  });

  it('fabricated regions: a truth vector no state has, and a presence that is not possible', () => {
    expect(outcome(verify(altered((_p, key) => key('app:n').regions.push({ presence: 'present', truths: [false, false], witness: { kind: 'value', value: '7' } })), P, BY))).toEqual(['FAILED', regionsOf('app:n')]);
    expect(outcome(verify(altered((_p, key) => key('app:n').regions.push({ presence: 'absent', truths: [false, true], witness: { kind: 'absent' } })), P, BY))).toEqual(['FAILED', regionsOf('app:n')]);
    expect(outcome(verify(altered((_p, key) => key('aws:x').regions.push({ presence: 'empty', truths: [false, true, false], witness: { kind: 'set', values: [] } })), P, BY))).toEqual(['FAILED', regionsOf('aws:x')]);
  });

  it('says which rule a fabricated or incomplete region breaks', () => {
    const invented = altered((_p, key) => key('app:n').regions.push({ presence: 'present', truths: [false, false], witness: { kind: 'value', value: '7' } }));
    expect(details(verify(invented, P, BY))).toContain('region 3 holds no possible state');
    expect(details(verify(altered((_p, key) => key('app:n').regions[1]?.truths.pop()), P, BY))).toContain('region 1 does not give one truth value for each condition');
  });

  it('a changed truth value, or one too few', () => {
    for (const k of ['aws:x', 'app:n']) {
      const n = (PROOF.keys[index(k)] as Split).regions.length;
      for (let i = 0; i < n; i++) {
        expect(outcome(verify(altered((_p, key) => { const r = key(k).regions[i]; if (r !== undefined) r.truths[0] = r.truths[0] !== true; }), P, BY))).toEqual(['FAILED', regionsOf(k)]);
        expect(outcome(verify(altered((_p, key) => key(k).regions[i]?.truths.pop()), P, BY))).toEqual(['FAILED', regionsOf(k)]);
      }
    }
  });

  it('a witness of another region, of another kind, or that is not possible', () => {
    for (const witness of [{ kind: 'value', value: 'zz' }, { kind: 'absent' }, { kind: 'set', values: ['ab'] }] as const)
      expect(outcome(verify(altered((_p, key) => { const r = key('aws:x').regions.find((x) => x.truths.join() === 'true,false,true'); if (r !== undefined) r.witness = witness as never; }), P, BY)), JSON.stringify(witness)).toEqual(['FAILED', regionsOf('aws:x')]);
    // 4 has the truth values of 3, and is not one of the possible values.
    expect(outcome(verify(altered((_p, key) => { const r = key('app:n').regions.find((x) => x.truths.join() === 'true,false'); if (r !== undefined) r.witness = { kind: 'value', value: '4' }; }), P, BY))).toEqual(['FAILED', regionsOf('app:n')]);
  });

  it('other possible states than the established ones, also when the regions are right for them', () => {
    const narrow = { 'app:n': states({ classification: 'V', absent: false, values: ['7'] }) };
    expect(outcome(verify(engineProof(P, narrow), P, BY))).toEqual(['FAILED', `key:${String(index('app:n'))}:states`]);
    for (const change of [{ classification: 'A' }, { absent: true }, { values: 'any' }, { valued: 'multi' }, { empty: true }] as const)
      expect(outcome(verify(altered((_p, key) => Object.assign(key('app:n').states, change)), P, BY)), JSON.stringify(change)).toEqual(['FAILED', `key:${String(index('app:n'))}:states`]);
    // An unknown key said to be known absent.
    const absent = { ...BY, 'aws:x': states({ classification: 'D', values: [] }) };
    expect(outcome(verify(engineProof(P, absent), P, BY))).toEqual(['FAILED', `key:${String(index('aws:x'))}:states`]);
  });

  it('other conditions: left out, exchanged, or of another policy', () => {
    const bad = `key:${String(index('aws:x'))}:conditions`;
    expect(outcome(verify(altered((_p, key) => { key('aws:x').atoms.pop(); for (const r of key('aws:x').regions) r.truths.pop(); }), P, BY))).toEqual(['FAILED', bad]);
    expect(outcome(verify(altered((_p, key) => key('aws:x').atoms.reverse()), P, BY))).toEqual(['FAILED', bad]);
    expect(outcome(verify(altered((_p, key) => { const a = key('aws:x').atoms[0]; if (a !== undefined) a.policy = 1; }), P, BY))).toEqual(['FAILED', bad]);
  });

  it('a known set stands for itself: a witness that holds a part of it is another state', () => {
    const S = [policy({ 'ForAnyValue:StringLike': { 'k:set': 'z*' } })];
    const known = { 'k:set': states({ valued: 'multi', classification: 'D', absent: false, empty: false, values: ['a', 'b'] }) };
    const proof = engineProof(S, known);
    // No condition tells the two values apart, and the engine lists both.
    expect(outcome(verify(proof, S, known))).toBe('VERIFIED');
    // The same truth vector as the whole set, so only the witness is wrong.
    for (const values of [['a'], ['b'], []]) expect(outcome(verify(altered((_p, key) => Object.assign(key('k:set').regions[0] ?? {}, { witness: { kind: 'set', values } }), proof), S, known)), values.join()).toEqual(['FAILED', 'key:0:regions']);
  });

  it('keys left out, invented, repeated or in another order', () => {
    expect(outcome(verify(altered((p) => p.keys.pop()), P, BY))).toEqual(['FAILED', 'keys']);
    expect(outcome(verify(altered((p) => p.keys.reverse()), P, BY))).toEqual(['FAILED', 'keys']);
    expect(outcome(verify(altered((p) => p.keys.push(p.keys[0] as never)), P, BY))).toEqual(['FAILED', 'keys']);
    expect(outcome(verify(altered((_p, key) => (key('aws:x').key = 'aws:y')), P, BY))).toEqual(['FAILED', 'keys']);
  });

  it('another profile, other policies, another schema or a field of its own', () => {
    expect(outcome(verify(PROOF, P, BY, 'f'.repeat(64)))).toEqual(['FAILED', 'binding:profile']);
    expect(outcome(verify(PROOF, [...P].reverse(), BY))).toEqual(['FAILED', 'binding:policies']);
    expect(outcome(verify(PROOF, [P[0]], BY))).toEqual(['FAILED', 'binding:policies']);
    for (const change of [{ schema: 'stratovigil.condition-region-proof/v0.2' }, { extra: 1 }, { keys: 'all' }]) expect(outcome(verify({ ...PROOF, ...change }, P, BY))).toEqual(['FAILED', 'proof:structure']);
    expect(outcome(verify(null, P, BY))).toEqual(['FAILED', 'proof:structure']);
  });
});

describe('what is not read or not split', () => {
  const Q = [policy({ StringEqualsIgnoreCase: { 'aws:x': 'a' }, StringEquals: { 'aws:x': 'a', 'aws:y': 'b' } })];
  const q = engineProof(Q);

  it('is declared, and stays unknown', () => {
    expect(q.unread).toEqual([{ policy: 0, pointer: '/Statement/0/Condition/StringEqualsIgnoreCase' }]);
    const v = verify(q, Q);
    expect([v.status, v.unread.map((u) => u.pointer), v.keys.map((k) => k.key)]).toEqual(['VERIFIED', ['/Statement/0/Condition/StringEqualsIgnoreCase/aws:x'], ['aws:x', 'aws:y']]);
  });

  it('may not be hidden', () => {
    expect(outcome(verify(altered((p) => p.unread.pop(), q), Q))).toEqual(['FAILED', 'unread:declared']);
    expect(outcome(verify(altered((p) => (p.unread[0] = { policy: 0, pointer: '/Statement/0/Condition/String' }), q), Q))).toEqual(['FAILED', 'unread:named', 'unread:declared']);
  });

  it('may be more than the verifier needs: the proof then claims less', () => {
    const less = altered((p) => {
      p.unread.push({ policy: 0, pointer: '/Statement/0/Condition/StringEquals/aws:y' });
      p.keys.pop();
    }, q);
    const v = verify(less, Q);
    expect([v.status, v.keys.map((k) => k.key), v.unread.length]).toEqual(['VERIFIED', ['aws:x'], 2]);
    expect(outcome(verify(altered((p) => p.unread.push({ policy: 0, pointer: '/Statement/0/Condition/StringEquals/aws:y' }), q), Q))).toEqual(['FAILED', 'keys']);
  });

  it('may be a key declared unsplit, whatever the reason', () => {
    const v = verify(altered((p) => {
      const { key, states: possible, atoms } = p.keys[0] as Split;
      p.keys[0] = { key, states: possible, atoms, status: 'unsplit', reason: 'a budget' };
    }), P, BY);
    expect([v.status, v.unsplit, v.keys.length]).toEqual(['VERIFIED', [PROOF.keys[0]?.key], PROOF.keys.length - 1]);
  });

  it('gives INCONCLUSIVE when the proof splits what the verifier cannot decide', () => {
    const arn = [policy({ ArnLike: { k: 'a:b:c:d:e:*' } })];
    const split = altered((p) => {
      const { key, states: possible, atoms } = p.keys[0] as ConditionKeyProof;
      p.keys[0] = { key, states: possible, atoms, status: 'split', regions: [{ presence: 'absent', truths: [false], witness: { kind: 'absent' } }, { presence: 'present', truths: [true], witness: { kind: 'value', value: 'a:b:c:d:e:f' } }, { presence: 'present', truths: [false], witness: { kind: 'value', value: 'z' } }] };
    }, engineProof(arn));
    const v = verify(split, arn);
    expect(outcome(v)).toEqual(['INCONCLUSIVE', 'key:0:regions']);
    expect([v.keys, v.unread]).toEqual([[], []]);
    // An exact ARN against a value that is none: the engine does not split, and a proof that does is not confirmed.
    for (const operator of ['ArnEquals', 'ArnNotEquals']) {
      const exact = [policy({ [operator]: { k: 'arn:aws:iam::1:role/x' } })];
      const known = { k: states({ classification: 'D', absent: false, values: ['plain'] }) };
      const honest = engineProof(exact, known);
      expect([outcome(verify(honest, exact, known)), honest.keys[0]?.status]).toEqual(['VERIFIED', 'unsplit']);
      const claimed = altered((p) => {
        const { key, states: possible, atoms } = p.keys[0] as ConditionKeyProof;
        p.keys[0] = { key, states: possible, atoms, status: 'split', regions: [{ presence: 'present', truths: [operator === 'ArnNotEquals'], witness: { kind: 'value', value: 'plain' } }] };
      }, honest);
      expect(outcome(verify(claimed, exact, known))).toEqual(['INCONCLUSIVE', 'key:0:regions']);
    }
    // Beside a key that is right nothing is given, and beside one that is wrong the proof is FAILED.
    const two = [policy({ ArnLike: { k: 'a:b:c:d:e:*' }, StringEquals: { m: 'x' } })];
    const both = altered((p) => (p.keys[0] = structuredClone(split.keys[0] as ConditionKeyProof)), engineProof(two));
    const open = verify(both, two);
    expect([outcome(open), open.keys]).toEqual([['INCONCLUSIVE', 'key:0:regions'], []]);
    expect(outcome(verify(altered((_p, key) => key('m').regions.pop(), both), two))).toEqual(['FAILED', 'key:0:regions', 'key:1:regions']);
  });

  it('reads a date that names no day as unread, on both sides', () => {
    for (const bad of ['2026-02-30', '2026-01-01T24:00:00Z', '2026-01-01T00:00:00.0005Z']) {
      const p = [policy({ DateLessThan: { 'aws:CurrentTime': bad } })];
      const proof = engineProof(p);
      expect([proof.unread.length, proof.keys.length], bad).toEqual([1, 0]);
      expect(outcome(verify(proof, p))).toBe('VERIFIED');
    }
  });
});

describe('independence', () => {
  it('no module of the verifier names the engine or the graph', () => {
    const dir = new URL('../../src/verification/', import.meta.url);
    for (const f of readdirSync(dir).filter((x) => x.endsWith('.ts'))) expect(readFileSync(new URL(f, dir), 'utf8'), f).not.toMatch(/from '\.\.\/(validation|graph|application)\//);
  });
});
