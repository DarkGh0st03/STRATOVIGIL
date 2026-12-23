// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Bounds and the semantic profile (M4b): a bounded result is
 * either the unbounded result or says that it is not complete; the profile
 * digest changes with every domain, budget, version and assumption, and a
 * mismatched profile is invalid.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { currentFragmentProfileDigest } from '../../src/domain/index.js';
import {
  DEFAULT_ATOM_LIMITS,
  DEFAULT_PARTITION_LIMITS,
  FRAGMENT_ASSUMPTIONS,
  checkFragmentProfile,
  extractAtoms,
  fragmentProfile,
  fragmentProfileDigest,
  isCurrentProfile,
  partitionRequest,
  type FragmentProfile,
} from '../../src/validation/index.js';

type Mutable<T> = { -readonly [K in keyof T]: Mutable<T[K]> };
const mutable = (): Mutable<FragmentProfile> => structuredClone(fragmentProfile()) as Mutable<FragmentProfile>;
const digestOf = (p: unknown): string => fragmentProfileDigest(p as FragmentProfile);

describe('bounded results', () => {
  const conditionArb = fc.dictionary(
    fc.constantFrom('StringEquals', 'StringNotEquals', 'StringEqualsIfExists', 'NumericLessThan', 'Null'),
    fc.dictionary(fc.constantFrom('a', 'b', 'c'), fc.constantFrom('1', '2', 'true'), { minKeys: 1, maxKeys: 2 }),
    { minKeys: 1, maxKeys: 3 },
  );
  const policyArb = fc.array(conditionArb, { minLength: 1, maxLength: 4 }).map((cs) => ({ Statement: cs.map((Condition) => ({ Effect: 'Allow', Condition })) }));
  const small = fc.record({ maxStatements: fc.integer({ min: 1, max: 4 }), maxAtoms: fc.integer({ min: 1, max: 8 }), maxValuesPerAtom: fc.integer({ min: 1, max: 2 }) });
  const smallP = fc.record({ maxAtomsPerKey: fc.integer({ min: 1, max: 6 }), maxRegionsPerKey: fc.integer({ min: 1, max: 12 }), maxKeys: fc.integer({ min: 1, max: 3 }) });

  it('are the unbounded result, or are marked truncated or incomplete', () => {
    fc.assert(
      fc.property(policyArb, small, smallP, (policy, al, pl) => {
        const full = extractAtoms(policy);
        const bounded = extractAtoms(policy, al);
        if (!bounded.truncated) {
          // Not truncated: the same atoms, or fewer only because a value bound made one unsupported.
          expect(bounded.atoms.length + bounded.unsupported.length).toBeGreaterThanOrEqual(full.atoms.length + full.unsupported.length);
          if (bounded.unsupported.length === full.unsupported.length) expect(bounded.atoms).toEqual(full.atoms);
        }
        const p = partitionRequest([full], {}, pl);
        const q = partitionRequest([full], {});
        if (p.completeness === 'complete') expect(p).toEqual(q);
        for (const k of p.keys) {
          if (k.status !== 'complete') continue;
          // A complete key is the unbounded key.
          expect(k).toEqual(q.keys.find((x) => x.key === k.key));
        }
        if (q.completeness === 'complete' && p.completeness !== 'complete') expect(p.keys.some((k) => k.status === 'incomplete')).toBe(true);
      }),
      { numRuns: 300 },
    );
  });

  it('never read a truncated extraction as complete', () => {
    const policy = { Statement: [{ Effect: 'Allow', Condition: { StringEquals: { a: 'x' } } }, { Effect: 'Deny', Condition: { StringEquals: { a: 'y' } } }] };
    const e = extractAtoms(policy, { ...DEFAULT_ATOM_LIMITS, maxStatements: 1 });
    expect([e.truncated, e.atoms.length]).toEqual([true, 1]);
    // The key looks complete, but the request is not: the Deny statement was never read.
    const p = partitionRequest([e], {});
    expect(p.keys[0]?.status).toBe('complete');
    expect(p.completeness).toBe('incomplete');
    expect(partitionRequest([extractAtoms(policy)], {}).completeness).toBe('complete');
  });
});

describe('the semantic profile', () => {
  it('is deterministic, frozen and current', () => {
    const p = fragmentProfile();
    expect(Object.isFrozen(p) && Object.isFrozen(p.limits.atoms) && Object.isFrozen(p.domains.ip)).toBe(true);
    expect(digestOf(p)).toBe(digestOf(fragmentProfile()));
    expect(digestOf(p)).toMatch(/^[0-9a-f]{64}$/u);
    expect(p.limits).toEqual({ atoms: DEFAULT_ATOM_LIMITS, partitions: DEFAULT_PARTITION_LIMITS });
    expect(p.assumptions).toEqual(FRAGMENT_ASSUMPTIONS);
    expect(isCurrentProfile(p)).toBe(true);
    expect(isCurrentProfile(fragmentProfile({ ...DEFAULT_ATOM_LIMITS, maxAtoms: 3 }))).toBe(true);
    // The budgets given are the budgets recorded, and they change the digest.
    const tight = fragmentProfile({ ...DEFAULT_ATOM_LIMITS, maxAtoms: 3 }, { ...DEFAULT_PARTITION_LIMITS, maxKeys: 2 });
    expect([tight.limits.atoms.maxAtoms, tight.limits.partitions.maxKeys]).toEqual([3, 2]);
    expect(digestOf(tight)).not.toBe(digestOf(p));
  });

  it('has the digest it had when its constants were part of the engine, for the engine and for a verifier', () => {
    expect(digestOf(fragmentProfile())).toBe('2a1992e770b76a02c05462af5e49995f064c923cf5dccc382e09089a870d03c5');
    expect(currentFragmentProfileDigest()).toBe(digestOf(fragmentProfile()));
  });

  it('changes its digest with every budget, domain, version, scale and assumption', () => {
    const base = digestOf(fragmentProfile());
    const changes: ((p: Mutable<FragmentProfile>) => unknown)[] = [
      (p) => (p.limits.atoms.maxStatements += 1),
      (p) => (p.limits.atoms.maxAtoms += 1),
      (p) => (p.limits.atoms.maxValuesPerAtom += 1),
      (p) => (p.limits.partitions.maxAtomsPerKey += 1),
      (p) => (p.limits.partitions.maxRegionsPerKey += 1),
      (p) => (p.limits.partitions.maxKeys += 1),
      (p) => (p.domains.numeric[0] = '0'),
      (p) => (p.domains.date[1] = '1'),
      (p) => (p.domains.bool[1] = '2'),
      (p) => (p.domains.ip[1] = '4294967295'),
      (p) => (p.versions.atoms = '0.1.1'),
      (p) => (p.versions.algebra = '0.1.1'),
      (p) => (p.versions.partitions = '0.1.1'),
      (p) => (p.numericScale = '1000'),
      (p) => p.assumptions.pop(),
      (p) => (p.assumptions[0] = 'absent-key: false'),
    ];
    const digests = changes.map((change) => {
      const p = mutable();
      change(p);
      return digestOf(p);
    });
    expect(digests.every((d) => d !== base)).toBe(true);
    expect(new Set(digests).size).toBe(changes.length);
    const changed = mutable();
    changed.versions.atoms = '9.9.9';
    expect(isCurrentProfile(changed)).toBe(false);
  });

  it('is invalid when it does not parse or does not have the expected digest', () => {
    const p = fragmentProfile();
    const d = digestOf(p);
    expect(checkFragmentProfile(p, d)).toMatchObject({ status: 'valid', digest: d });
    expect(checkFragmentProfile(JSON.parse(JSON.stringify(p)), d).status).toBe('valid');
    const other = mutable();
    other.limits.partitions.maxKeys = 1;
    // The budget changed but the old digest is supplied: the digest is recomputed, never taken.
    expect(checkFragmentProfile(other, d)).toMatchObject({ status: 'invalid', reason: 'digest-mismatch', digest: digestOf(other) });
    expect(checkFragmentProfile(other, digestOf(other)).status).toBe('valid');
    const malformed: unknown[] = [
      null,
      { ...p, extra: 1 },
      { ...p, schema: 'stratovigil.fragment-profile' },
      { ...p, limits: { ...p.limits, atoms: { ...p.limits.atoms, maxAtoms: 0 } } },
      { ...p, limits: { ...p.limits, atoms: { ...p.limits.atoms, maxAtoms: 1.5 } } },
      { ...p, domains: { ...p.domains, ip: ['0', 'x'] } },
      { ...p, domains: { ...p.domains, ip: ['01', '2'] } },
      { ...p, assumptions: [] },
      { ...p, numericScale: 1000 },
    ];
    for (const m of malformed) expect(checkFragmentProfile(m, d)).toEqual({ status: 'invalid', reason: 'malformed', digest: null });
  });
});
