// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Residuals of condition blocks (M4b, MC1). The oracle evaluates every state
 * of two keys over a small universe; removing information never turns one
 * conclusion into the other, and never makes a conclusion out of none.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { DEFAULT_ATOM_LIMITS, DEFAULT_PARTITION_LIMITS, fragmentProfile, fragmentProfileDigest, normalizeKey, residualsOf, type KeyContext, type StatementResidual } from '../../src/validation/index.js';

type Condition = Record<string, Record<string, unknown>>;
const LIMITS = { atoms: DEFAULT_ATOM_LIMITS, partitions: DEFAULT_PARTITION_LIMITS };
const known = (value: string): KeyContext => ({ classification: 'D', state: { kind: 'value', value } });
const ABSENT: KeyContext = { classification: 'D', state: { kind: 'absent' } };
function residual(condition: unknown, context: Record<string, KeyContext> = {}, limits = LIMITS): StatementResidual {
  const r = residualsOf({ Statement: [{ Effect: 'Allow', Condition: condition }] }, context, limits);
  if (!r.ok || r.residuals[0] === undefined) throw new Error('no residual');
  return r.residuals[0];
}
const says = (condition: unknown, context: Record<string, KeyContext> = {}, limits = LIMITS) => residual(condition, context, limits).applicability;

describe('applicability', () => {
  it('follows the states the context leaves possible', () => {
    const c: Condition = { StringEquals: { a: 'x' }, StringNotEquals: { b: 'y' } };
    expect(says(c, { a: known('x'), b: known('z') })).toBe('applies');
    expect(says(c, { a: known('x'), b: known('y') })).toBe('does-not-apply');
    expect(says(c, { a: known('x') })).toBe('depends');
    expect(says(c, { a: ABSENT })).toBe('does-not-apply');
    expect(says(c, { a: known('x'), b: { classification: 'V', domain: { absent: true, present: { kind: 'finite', values: ['p'] } } } })).toBe('applies');
    expect(says({})).toBe('applies');
    // True in every state, whatever the unknown key is; and never both.
    expect(says({ StringLikeIfExists: { a: '*' } })).toBe('applies');
    expect(says({ StringEquals: { a: 'x' }, StringNotEquals: { a: 'x' } })).toBe('does-not-apply');
  });

  it('describes conditions, keys, unknown facts, provenance and what is not read', () => {
    const policy = { Statement: [{ Effect: 'Deny', Condition: { StringEquals: { A: 'x', b: 'y' } } }, { Effect: 'Allow' }] };
    const r = residualsOf(policy, { b: known('y') });
    if (!r.ok) throw new Error(r.reason);
    expect(r.residuals[0]).toMatchObject({
      version: '0.1.0', statement: 0, pointer: '/Statement/0', effect: 'Deny', applicability: 'depends', completeness: 'complete', missing: [], unknownFacts: ['a'],
      profileDigest: fragmentProfileDigest(fragmentProfile()),
      conditions: [{ pointer: '/Statement/0/Condition/StringEquals/A', key: 'a', classification: 'U', state: 'depends' }, { pointer: '/Statement/0/Condition/StringEquals/b', key: 'b', classification: 'D', state: 'holds' }],
      keys: [{ key: 'a', state: 'depends' }, { key: 'b', state: 'holds' }],
      notEvaluated: ['principal', 'action', 'resource', 'other-statements', 'other-policies'],
    });
    expect(r.residuals[1]).toMatchObject({ statement: 1, effect: 'Allow', applicability: 'applies', conditions: [] });
    expect(r.residuals[0]?.policyDigest).toMatch(/^[0-9a-f]{64}$/u);
    const other = residualsOf({ Statement: [{ Effect: 'Deny' }] }, {});
    expect(other.ok && other.residuals[0]?.policyDigest).not.toBe(r.residuals[0]?.policyDigest);
    // No field states an authorization.
    expect(JSON.stringify(r).toLowerCase()).not.toMatch(/allowed|denied|authoriz|permit/u);
    // Two conditions on one key keep their own states; a key that decides nothing is not listed as an unknown fact.
    expect(residual({ StringEquals: { a: 'x' }, StringNotEquals: { a: 'x' } }, { a: known('x') }).conditions.map((c) => c.state)).toEqual(['holds', 'fails']);
    expect(residual({ StringLikeIfExists: { a: '*' } }).unknownFacts).toEqual([]);
    // An open choice is not an unknown fact.
    expect(residual({ StringEquals: { a: 'x' } }, { a: { classification: 'A', domain: { absent: false, present: { kind: 'all' } } } })).toMatchObject({ applicability: 'depends', unknownFacts: [] });
  });

  it('is the one of an oracle over every state', () => {
    const U = ['x', 'y', 'w', null] as const;
    const op = fc.constantFrom('StringEquals', 'StringNotEquals', 'StringEqualsIfExists', 'StringNotEqualsIfExists');
    const values = fc.uniqueArray(fc.constantFrom('x', 'y'), { minLength: 1, maxLength: 2 });
    const condition = fc.dictionary(op, fc.dictionary(fc.constantFrom('a', 'b'), values, { minKeys: 1, maxKeys: 2 }), { minKeys: 1, maxKeys: 3 });
    const holds = (o: string, vs: readonly string[], s: string | null): boolean => (s === null ? o !== 'StringEquals' : vs.includes(s) !== o.includes('Not'));
    const states = fc.uniqueArray(fc.constantFrom(...U), { minLength: 1, maxLength: 4 });
    fc.assert(fc.property(condition, states, states, (c, sa, sb) => {
      const domain = (s: readonly (string | null)[]): KeyContext => ({ classification: 'V', domain: { absent: s.includes(null), present: { kind: 'finite', values: s.filter((v) => v !== null) } } });
      const truths = sa.flatMap((a) => sb.map((b) => Object.entries(c).every(([o, block]) => Object.entries(block).every(([k, vs]) => holds(o, vs, k === 'a' ? a : b)))));
      expect(says(c, { a: domain(sa), b: domain(sb) })).toBe(truths.every((t) => t) ? 'applies' : truths.some((t) => t) ? 'depends' : 'does-not-apply');
      // Less information: a conclusion stays or is lost, and none appears.
      const wider = says(c, { b: domain(sb) });
      const exact = says(c, { a: domain(sa), b: domain(sb) });
      expect(wider === 'depends' || wider === exact).toBe(true);
    }), { numRuns: 300 });
  });
});

describe('missing information', () => {
  const HOLDS: Condition = { StringEquals: { a: 'x' } };
  const FAILS: Condition = { StringEquals: { a: 'q' } };
  const ctx = { a: known('x') };
  const small = (part: Partial<typeof DEFAULT_PARTITION_LIMITS>, atoms: Partial<typeof DEFAULT_ATOM_LIMITS> = {}) => ({ atoms: { ...DEFAULT_ATOM_LIMITS, ...atoms }, partitions: { ...DEFAULT_PARTITION_LIMITS, ...part } });

  it('never makes a block apply, and never hides a condition that fails', () => {
    for (const [extra, reason] of [
      [{ StringEqualsIgnoreCase: { b: 'x' } }, 'ignore-case'],
      [{ StringLike: { b: '${aws:username}' } }, 'policy-variable'],
      [{ StringLike: { a: '${aws:username}' } }, 'policy-variable'],
      [{ Unheard: { b: 'x' } }, 'unknown-operator'],
      [{ NumericEquals: { b: 'one' } }, 'value-type'],
      [{ Bool: {} }, 'empty-block: Bool'],
      [{ Bool: 'true' }, 'malformed'],
      [{ 'ForAnyValue:StringEquals': { b: 'x' } }, 'valuedness'],
    ] as const) {
      const open = residual({ ...HOLDS, ...extra }, ctx);
      expect([open.applicability, open.completeness, open.missing.map((m) => [m.kind, m.reason])]).toEqual(['undetermined', 'incomplete', [['unsupported', reason]]]);
      const decided = residual({ ...FAILS, ...extra }, ctx);
      expect([decided.applicability, decided.completeness, decided.missing.length]).toEqual(['does-not-apply', 'incomplete', 1]);
    }
  });

  it('includes budgets, truncation and a key without a possible state', () => {
    const two: Condition = { StringEquals: { a: 'x', b: 'y' } };
    const both = { a: known('x'), b: known('y') };
    expect(says(two, both)).toBe('applies');
    expect(residual(two, both, small({ maxKeys: 1 }))).toMatchObject({ applicability: 'undetermined', missing: [{ kind: 'budget', key: 'b', reason: 'keys' }], conditions: [{ state: 'holds' }, { state: 'undetermined' }] });
    expect(residual(two, both, small({}, { maxAtoms: 1 }))).toMatchObject({ applicability: 'undetermined', missing: [{ kind: 'truncated', reason: 'extraction-truncated' }] });
    expect(says(two, { a: known('q'), b: known('y') }, small({}, { maxAtoms: 1 }))).toBe('does-not-apply');
    // The statements past the bound are not taken as having no condition.
    const r = residualsOf({ Statement: [{ Effect: 'Allow' }, { Effect: 'Allow', Condition: HOLDS }] }, ctx, small({}, { maxStatements: 1 }));
    expect(r.ok && r.residuals.map((x) => x.applicability)).toEqual(['undetermined', 'undetermined']);
    expect(residual(HOLDS, { a: { classification: 'V', domain: { absent: false, present: { kind: 'none' } } } })).toMatchObject({ applicability: 'undetermined', missing: [{ reason: 'no-possible-state' }] });
    expect(residual(HOLDS, ctx, small({ maxKeys: 1 })).profileDigest).not.toBe(residual(HOLDS, ctx).profileDigest);
  });

  it('includes malformed statements, effects and policies', () => {
    const r = residualsOf({ Statement: ['x', { Effect: 'Maybe' }, { Effect: 'Allow', Condition: [] }] }, {});
    expect(r.ok && r.residuals.map((x) => [x.effect, x.applicability, x.missing.length])).toEqual([[null, 'undetermined', 1], [null, 'undetermined', 1], ['Allow', 'undetermined', 1]]);
    for (const p of [null, [], 'x', {}, { Statement: undefined }, { Statement: [1n] }]) expect(residualsOf(p, {})).toEqual({ ok: false, reason: 'malformed-policy' });
    const single = residualsOf({ Statement: { Effect: 'Allow', Condition: HOLDS } }, ctx);
    expect(single.ok && single.residuals.map((x) => [x.pointer, x.applicability])).toEqual([['/Statement', 'applies']]);
  });
});

describe('the identity of a condition key', () => {
  const doc = (condition: unknown) => ({ Statement: [{ Effect: 'Deny', Condition: condition }] });
  const of = (condition: unknown) => {
    const r = residualsOf(doc(condition), {});
    if (!r.ok) throw new Error(r.reason);
    return r.residuals[0];
  };

  it('ASCII letters are compared without case: two contrary conditions on one key fail', () => {
    expect(of({ StringEquals: { 'aws:TOKEN': 'a' }, StringNotEquals: { 'aws:token': 'a' } })?.applicability).toBe('does-not-apply');
  });

  it('another character that Unicode maps to an ASCII letter does not join two keys', () => {
    // U+212A (Kelvin sign) becomes `k` in lower case, U+0130 becomes `i` and a combining dot.
    for (const [odd, plain] of [['aws:to\u212aen', 'aws:token'], ['aws:\u0130d', 'aws:id']] as const) {
      const r = of({ StringEquals: { [odd]: 'a' }, StringNotEquals: { [plain]: 'a' } });
      expect(r?.applicability).toBe('undetermined');
      expect(r?.missing.map((m) => m.reason)).toEqual(['key-form']);
      expect(r?.keys.map((k) => k.key)).toEqual([plain]);
    }
    expect(normalizeKey('AWS:to\u212Aen')).toBe('aws:to\u212Aen');
  });

  it('a control character or a letter outside ASCII is not a key the pages describe', () => {
    for (const key of ['k\u0000', 'k\u007f', 'k\u00e9']) expect(of({ StringEquals: { [key]: 'a' } })?.missing.map((m) => m.reason)).toEqual(['key-form']);
    for (const key of ['s3:ExistingObjectTag/a b', 'k~']) expect(of({ StringEquals: { [key]: 'a' } })?.missing).toEqual([]);
  });
});
