// SPDX-License-Identifier: AGPL-3.0-or-later
/** The engine's side of the region proof (M4c): what it declares when it did not read or split everything. */
import { describe, expect, it } from 'vitest';
import type { PossibleStates } from '../../src/domain/index.js';
import { DEFAULT_ATOM_LIMITS, DEFAULT_PARTITION_LIMITS, fragmentProfile, fragmentProfileDigest, proveConditionRegions } from '../../src/validation/index.js';
import { verifyConditionRegions } from '../../src/verification/index.js';
import { PROFILE_DIGEST, engineProof, policy, states } from './region-proof-world.js';

const check = (policies: readonly unknown[], by: Readonly<Record<string, PossibleStates>> = {}, limits?: Parameters<typeof engineProof>[2]) => {
  const proof = engineProof(policies, by, limits);
  const profileDigest = limits === undefined ? PROFILE_DIGEST : fragmentProfileDigest(fragmentProfile(limits.atoms, limits.partitions));
  return { proof, v: verifyConditionRegions({ proof, policies, profileDigest, states: new Map(Object.entries(by)) }) };
};

describe('what a proof of the engine declares', () => {
  it('a policy whose extraction was stopped is unread as a whole', () => {
    const p = [policy({ StringEquals: { a: '1', b: '2' } }), policy({ StringEquals: { c: '3' } })];
    const { proof, v } = check(p, {}, { atoms: { ...DEFAULT_ATOM_LIMITS, maxAtoms: 1 }, partitions: DEFAULT_PARTITION_LIMITS });
    expect([proof.unread, proof.keys.map((k) => k.key)]).toEqual([[{ policy: 0, pointer: '' }], ['c']]);
    expect([v.status, v.unread.map((u) => `${String(u.policy)}${u.pointer}`)]).toEqual(['VERIFIED', ['0/Statement/0/Condition/StringEquals/a', '0/Statement/0/Condition/StringEquals/b']]);
    const statements = check([policy({ StringEquals: { a: '1' } }, { StringEquals: { b: '1' } })], {}, { atoms: { ...DEFAULT_ATOM_LIMITS, maxStatements: 1 }, partitions: DEFAULT_PARTITION_LIMITS });
    expect([statements.proof.unread, statements.proof.keys, statements.v.status]).toEqual([[{ policy: 0, pointer: '' }], [], 'VERIFIED']);
  });

  it('an operator without keys, and everything malformed, is unread', () => {
    const p = [policy({ StringEquals: {}, 'x/y~z': {}, NumericEquals: 'k' }), { Statement: { Effect: 'Deny', Condition: { Bool: {} } } }, 'none', { Statement: [{ Effect: 'Maybe', Condition: { Bool: {} } }, 7, { Effect: 'Allow' }] }, {}];
    const { proof, v } = check(p);
    expect(proof.unread.map((u) => `${String(u.policy)}${u.pointer}`).sort()).toEqual(['0/Statement/0/Condition/NumericEquals', '0/Statement/0/Condition/StringEquals', '0/Statement/0/Condition/x~1y~0z', '0/Statement/0/Condition/x~1y~0z', '1/Statement/Condition/Bool', '2', '3/Statement/0/Condition', '3/Statement/1']);
    expect(v.checks.filter((c) => c.status !== 'pass')).toEqual([]);
    expect(v.status).toBe('VERIFIED');
  });

  it('a key over a budget, of mixed families, or with a value of another family is unsplit, with the reason', () => {
    const reason = (p: readonly unknown[], by = {}, limits?: Parameters<typeof engineProof>[2]): unknown => {
      const { proof, v } = check(p, by, limits);
      const k = proof.keys[0];
      return [v.status, v.unsplit, k?.status === 'unsplit' ? k.reason : k?.status];
    };
    expect(reason([policy({ StringEquals: { k: 'a' } }, { StringEquals: { k: 'b' } })], {}, { atoms: DEFAULT_ATOM_LIMITS, partitions: { ...DEFAULT_PARTITION_LIMITS, maxAtomsPerKey: 1 } })).toEqual(['VERIFIED', ['k'], 'atoms-per-key']);
    expect(reason([policy({ StringEquals: { k: 'a' }, NumericEquals: { k: 1 } })])).toEqual(['VERIFIED', ['k'], 'family-mismatch']);
    expect(reason([policy({ NumericEquals: { k: 1 }, Null: { k: 'false' } })], { k: states({ classification: 'V', values: ['x'] }) })).toEqual(['VERIFIED', ['k'], 'value-not-of-family']);
    expect(reason([policy({ 'ForAnyValue:StringEquals': { k: 'a' } })])).toEqual(['VERIFIED', ['k'], 'valuedness']);
    expect(reason([policy({ ArnLike: { k: 'a:b:c:d:e:*' } })])).toEqual(['VERIFIED', ['k'], 'arn-components']);
    expect(reason([policy({ ArnLike: { k: 'a:b:c:d:e:*' } })], { k: states({ classification: 'V', values: ['a:b:c:d:e:f'] }) })).toEqual(['VERIFIED', [], 'split']);
  });

  it('is refused for policies without a canonical form, a known state that is not one state, or beyond its bounds', () => {
    const p = [policy({ StringEquals: { k: 'a' } })];
    const refused = (policies: readonly unknown[], k?: PossibleStates): unknown => {
      const r = proveConditionRegions({ policies, states: new Map(k === undefined ? [] : [['k', k]]) });
      return r.ok ? 'made' : r.reason;
    };
    expect(refused([{ Statement: undefined }])).toBe('policies');
    for (const s of [{ values: 'any' }, { absent: true, values: ['a'] }, { absent: false, values: [] }, { absent: false, values: ['a', 'b'] }, { absent: true, values: [], empty: true }, { absent: false, values: ['a'], empty: true }, { valued: 'multi', absent: false, values: [] }, { valued: 'multi', absent: false, empty: true, values: ['a'] }] as const) expect(refused(p, states({ classification: 'D', ...s } as Partial<PossibleStates>)), JSON.stringify(s)).toBe('states');
    for (const s of [{ absent: true, values: [] }, { absent: false, values: ['a'] }] as const) expect(refused(p, states({ classification: 'D', ...s } as unknown as Partial<PossibleStates>))).toBe('made');
    expect(refused(Array.from({ length: 65 }, () => p[0]))).toBe('proof-bounds');
  });

  it('copies the possible states and the classification of the caller', () => {
    const by = { k: states({ classification: 'A', absent: false, values: ['a', 'b'] }) };
    expect(check([policy({ StringEquals: { K: 'a' } })], by).proof.keys[0]?.states).toEqual(by.k);
  });
});
