// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Profile versions and the binding of condition results (M4b; ST11, partial):
 * a stored 0.1 profile stays readable and is not current; every component of
 * a record is recomputed; a difference of identity is never reported as a
 * semantic rejection, nor the reverse.
 */
import { describe, expect, it } from 'vitest';
import { FRAGMENT_PROFILE_SCHEMA, bindConditionResult, checkConditionBinding, checkFragmentProfile, fragmentProfile, fragmentProfileDigest, isCurrentProfile, residualsOf, type AnyFragmentProfile } from '../../src/validation/index.js';

/** A 0.1 profile as the first version of the components wrote it, and its digest, both written down here. */
const STORED = {
  schema: 'stratovigil.fragment-profile/v0.1',
  versions: { atoms: '0.1.0', algebra: '0.1.0', partitions: '0.1.0' },
  limits: { atoms: { maxStatements: 256, maxAtoms: 1024, maxValuesPerAtom: 256 }, partitions: { maxAtomsPerKey: 12, maxRegionsPerKey: 256, maxKeys: 64 } },
  domains: { bool: ['0', '1'], date: ['-8640000000000000', '8640000000000000'], ip: ['0', '1'], numeric: ['-1', '1'] },
  numericScale: '1000000000000000000000000000000',
  assumptions: ['patterns: wildcards in Like and Arn operators unsupported; without wildcards an exact match'],
} as const;
const STORED_DIGEST = '0d42b7fb09e2ee47dd92f33f61432162b049ca1dfa9973b0906e85129e3aff4f';

const residual = (condition: unknown) => residualsOf({ Statement: [{ Effect: 'Allow', Condition: condition }] }, {});
const parts = { profile: fragmentProfile(), result: residual({ StringEquals: { a: 'x' } }), environment: null };
const record = (() => {
  const r = bindConditionResult('result-1', 'residual', parts);
  if (!r.ok) throw new Error(r.of);
  return r.record;
})();

describe('profile versions', () => {
  it('keep a stored 0.1 profile readable, with its own digest, and not current', () => {
    expect(checkFragmentProfile(STORED, STORED_DIGEST)).toMatchObject({ status: 'valid', digest: STORED_DIGEST });
    expect(checkFragmentProfile(STORED, 'f'.repeat(64))).toMatchObject({ status: 'invalid', reason: 'digest-mismatch', digest: STORED_DIGEST });
    expect(isCurrentProfile(STORED as unknown as AnyFragmentProfile)).toBe(false);
    // 0.1 does not take the fields of 0.2, nor the reverse.
    const p = fragmentProfile();
    expect(checkFragmentProfile({ ...STORED, budgets: p.budgets }, null).status).toBe('invalid');
    expect(checkFragmentProfile({ ...p, schema: STORED.schema }, null).status).toBe('invalid');
  });

  it('name the budgets and versions 0.1 did not', () => {
    const p = fragmentProfile();
    expect(p.schema).toBe(FRAGMENT_PROFILE_SCHEMA);
    expect(p.schema).toBe('stratovigil.fragment-profile/v0.2');
    expect(p.versions).toEqual({ atoms: '0.4.0', algebra: '0.2.0', partitions: '0.3.0', residual: '0.1.0', environmentPartition: '0.2.0' });
    expect(p.budgets).toEqual({ automatonStates: 4096, keyAutomatonStates: 8192, elementCells: 10, setSize: 256 });
    const base = fragmentProfileDigest(p);
    for (const k of ['automatonStates', 'keyAutomatonStates', 'elementCells', 'setSize'] as const) expect(fragmentProfileDigest({ ...p, budgets: { ...p.budgets, [k]: 1 } })).not.toBe(base);
  });

  it('report an unknown version of the family apart from a malformed document', () => {
    expect(checkFragmentProfile({ ...fragmentProfile(), schema: 'stratovigil.fragment-profile/v0.9' }, null)).toEqual({ status: 'unsupported-version', schema: 'stratovigil.fragment-profile/v0.9' });
    expect(checkFragmentProfile({ ...fragmentProfile(), schema: 'other/v0.2' }, null)).toMatchObject({ status: 'invalid', reason: 'malformed' });
  });
});

describe('the binding of a result', () => {
  it('holds for its parts, and says whether the profile is current', () => {
    expect(record).toMatchObject({ schema: 'stratovigil.condition-result-binding/v0.1', resultId: 'result-1', kind: 'residual', environmentDigest: null, profile: { schema: FRAGMENT_PROFILE_SCHEMA } });
    expect(Object.keys(record).sort()).toEqual(['environmentDigest', 'kind', 'profile', 'resultDigest', 'resultId', 'schema']);
    expect(checkConditionBinding(record, parts)).toEqual({ status: 'bound', current: true });
    const old = { ...parts, profile: STORED };
    const r = bindConditionResult('result-2', 'partition', { ...old, environment: { request: 'r' } });
    expect(r.ok && checkConditionBinding(r.record, { ...old, environment: { request: 'r' } })).toEqual({ status: 'bound', current: false });
  });

  it('names every component that differs', () => {
    const tight = fragmentProfile({ maxStatements: 1, maxAtoms: 1, maxValuesPerAtom: 1 });
    expect(checkConditionBinding(record, { ...parts, profile: tight })).toEqual({ status: 'mismatch', components: ['profile'] });
    expect(checkConditionBinding(record, { ...parts, profile: STORED })).toEqual({ status: 'mismatch', components: ['profile', 'profile-schema'] });
    expect(checkConditionBinding(record, { ...parts, result: residual({ StringEquals: { a: 'y' } }) })).toEqual({ status: 'mismatch', components: ['result'] });
    expect(checkConditionBinding(record, { ...parts, environment: {} })).toEqual({ status: 'mismatch', components: ['environment'] });
  });

  it('binds a semantic rejection like any result', () => {
    const rejected = { ...parts, result: residual({ BinaryEquals: { a: 'x' } }) };
    const r = bindConditionResult('result-3', 'residual', rejected);
    expect(r.ok && checkConditionBinding(r.record, rejected)).toEqual({ status: 'bound', current: true });
  });

  it('separates unknown versions from malformed parts', () => {
    expect(checkConditionBinding({ ...record, schema: 'stratovigil.condition-result-binding/v0.2' }, parts)).toEqual({ status: 'unsupported-version', of: 'record' });
    expect(checkConditionBinding(record, { ...parts, profile: { ...parts.profile, schema: 'stratovigil.fragment-profile/v0.9' } })).toEqual({ status: 'unsupported-version', of: 'profile' });
    for (const bad of [null, 'x', {}, { ...record, label: 'T6' }, { ...record, resultId: '' }, { ...record, kind: 'verdict' }]) expect(checkConditionBinding(bad, parts)).toEqual({ status: 'malformed', of: 'record' });
    expect(checkConditionBinding(record, { ...parts, profile: {} })).toEqual({ status: 'malformed', of: 'profile' });
    expect(checkConditionBinding(record, { ...parts, result: 1n })).toEqual({ status: 'malformed', of: 'result' });
    expect(checkConditionBinding(record, { ...parts, environment: 1n })).toEqual({ status: 'malformed', of: 'environment' });
    expect(bindConditionResult('', 'residual', parts)).toEqual({ ok: false, of: 'record' });
    expect(bindConditionResult('r', 'residual', { ...parts, profile: {} })).toEqual({ ok: false, of: 'profile' });
    expect(bindConditionResult('r', 'residual', { ...parts, result: 1n })).toEqual({ ok: false, of: 'result' });
    expect(bindConditionResult('r', 'residual', { ...parts, environment: 1n })).toEqual({ ok: false, of: 'environment' });
  });
});
