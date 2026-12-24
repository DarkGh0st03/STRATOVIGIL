// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Partitions of the context an environment declares (M4b): the class of every
 * reading, post-states of supplied histories, the binding record and the
 * refusal of a partition after any component of it changed. Synthetic
 * environments and histories; nothing is searched or executed.
 */
import { describe, expect, it } from 'vitest';
import type { StateOverlay, VariableDeclaration, VariableEnvironment } from '../../src/domain/index.js';
import { readSubject, viewSlot } from '../../src/evidence/index.js';
import { DEFAULT_ATOM_LIMITS, DEFAULT_PARTITION_LIMITS, EVIDENCE_CORRESPONDENCE, partitionEnvironment, reuseEnvironmentPartition, type EnvironmentPartition, type EnvironmentPartitionInput, type EnvironmentPartitionResult } from '../../src/validation/index.js';
import { A, ABSENT, D, J, U, V, after, created, fact, finite, idOf, open, opening, req, step, val } from '../evidence/environment-world.js';
import { assess } from '../evidence/freshness-world.js';
import { APP, BOB, F, M1, M1_OTHER_STATE, POLICY_ARN, slotOf } from './operation-world.js';
import { HENV, HW, LONG_TERM, O, S1, assumeStep, historyDoc, opClaim, opStep, straight } from './history-world.js';

const seedOverlay = O[0] as StateOverlay;
const X = fact('x');
const envOf = (...ds: VariableDeclaration[]): VariableEnvironment => after(HW, created(HW), opening(seedOverlay, 'r1', ds));
const policy = (condition: unknown, effect = 'Allow') => ({ Statement: [{ Effect: effect, Condition: condition }] });
const input = (environment: VariableEnvironment, condition: unknown, over: Partial<EnvironmentPartitionInput> = {}): EnvironmentPartitionInput => ({
  context: { environment, support: HW.support, m1: M1 },
  request: req(environment, 1),
  keys: [{ key: 'k', valued: 'single', subject: X }],
  policies: [policy(condition)],
  after: null,
  ...over,
});
const got = (r: EnvironmentPartitionResult): EnvironmentPartition => {
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
};
const issues = (r: EnvironmentPartitionResult) => (r.ok ? [] : r.issues.map((i) => i.code));
const details = (r: EnvironmentPartitionResult) => (r.ok ? [] : r.issues.map((i) => i.detail));
const EQ = { StringEquals: { K: 'v' } };
/** Class, reason, assumptions, applicability. */
const brief = (environment: VariableEnvironment, condition: unknown = EQ, over: Partial<EnvironmentPartitionInput> = {}) => {
  const p = got(partitionEnvironment(input(environment, condition, over)));
  const r = p.readings[0];
  return [r?.classification, r?.unknownReason, r?.assumptions, p.residuals[0]?.[0]?.applicability];
};

describe('the context of a key', () => {
  it('is D for a determined value, a choice made and a stated condition, with the assumptions it rests on', () => {
    expect(brief(envOf(D(X, val('v'))))).toEqual(['D', null, ['as-1'], 'applies']);
    expect(brief(envOf(D(X, ABSENT)))).toEqual(['D', null, ['as-1'], 'does-not-apply']);
    expect(brief(envOf(D(X, ABSENT)), { Null: { k: 'true' } })[3]).toBe('applies');
    expect(brief(envOf(D(X, val(''))), { Null: { k: 'true' } })[3]).toBe('does-not-apply');
    const choice = envOf(A(X, finite([val('v'), val('w')])));
    const id = idOf(HW, choice, 1, X);
    expect(brief(after(HW, choice, step(seedOverlay, { choices: [{ variableId: id, value: val('w') }] })))).toEqual(['D', null, [], 'does-not-apply']);
    const env = envOf(V(X, finite([val('v'), val('w')])));
    const conditioned = after(HW, env, step(seedOverlay, { conditions: [{ variableId: idOf(HW, env, 1, X), request: req(env, 1), value: val('v'), assumptionId: 'as-cond' }] }));
    expect(brief(conditioned)).toEqual(['D', null, ['as-cond'], 'applies']);
  });

  it('is A or V over a domain declared complete, and bounded by nothing otherwise', () => {
    expect(brief(envOf(A(X, finite([val('v')]))))).toEqual(['A', null, ['closed-list'], 'applies']);
    expect(brief(envOf(V(X, finite([val('v'), ABSENT]))))).toEqual(['V', null, ['closed-list'], 'depends']);
    expect(brief(envOf(V(X, finite([val('w')]))))).toEqual(['V', null, ['closed-list'], 'does-not-apply']);
    for (const d of [finite([val('v')], false), open([val('v')])]) {
      expect(brief(envOf(A(X, d)))).toEqual(['A', null, [], 'depends']);
      expect(brief(envOf(V(X, d)), { Null: { k: 'false' } })).toEqual(['V', null, [], 'depends']);
    }
    expect(brief(envOf(A(X, finite([]))))).toEqual(['A', null, ['closed-list'], 'undetermined']);
    const selectable = (d: VariableDeclaration) => got(partitionEnvironment(input(envOf(d), EQ))).partition.keys.flatMap((k) => (k.status === 'complete' ? k.regions.map((r) => r.selectable) : []));
    expect(selectable(A(X, finite([val('v')])))).toEqual([true]);
    expect(selectable(V(X, finite([val('v')])))).toEqual([false]);
  });

  it('is U, with the reason, for everything that is not known', () => {
    for (const [d, reason] of [
      [U(X), 'declared-unknown'],
      [D(X, val('v'), null), 'missing-justification'],
      [D(fact('other'), val('v')), 'not-declared'],
      [D(X, val(null)), 'value-form'],
      [D(X, val(3 / 2)), 'value-form'],
      [A(X, { kind: 'unsupported', reason: 'no form' }), 'domain-not-representable'],
      [V(X, finite([val('v'), val(null)])), 'value-form'],
    ] as const) expect(brief(envOf(d))).toEqual(['U', reason, [], 'depends']);
    expect(brief(envOf(D(X, val('v'))), EQ, { keys: [] })).toEqual(['U', 'not-mapped', [], 'depends']);
    expect(brief(envOf(D(X, val('v'))), { 'ForAnyValue:StringEquals': { k: 'v' } }, { keys: [{ key: 'K', valued: 'multi' }] })).toEqual(['U', 'multivalued-not-declarable', [], 'depends']);
  });

  it('compares numbers, Booleans, dates and addresses in the family of the operators', () => {
    const lt = { NumericLessThan: { k: '5' } };
    expect(brief(envOf(D(X, val(4))), lt)[3]).toBe('applies');
    expect(brief(envOf(V(X, finite([val(4), val('9')]))), lt)[3]).toBe('depends');
    expect(brief(envOf(V(X, finite([val(4), val('3')]))), lt)[3]).toBe('applies');
    expect(brief(envOf(V(X, finite([val('x')]))), lt)).toEqual(['U', 'value-form', [], 'depends']);
    expect(brief(envOf(D(X, val(true))), { Bool: { k: 'true' } })[3]).toBe('applies');
    expect(brief(envOf(D(X, val(false))), { Bool: { k: 'true' } })[3]).toBe('does-not-apply');
  });
});

describe('what a declaration cites', () => {
  it('evidence: that the value follows from the records is an assumption, named by its variable', () => {
    const seen = M1.state.records.find((r) => r.observation.status === 'present');
    if (seen === undefined) throw new Error('no record');
    const env = envOf(D(X, val('v'), { kind: 'evidence', records: [seen.recordId], assessmentDigest: HW.assessment.assessmentDigest }));
    expect(brief(env)).toEqual(['D', null, [`${EVIDENCE_CORRESPONDENCE}:${idOf(HW, env, 1, X)}`], 'applies']);
  });

  it('state shared by a history: read as it is at the request that asks', () => {
    // The second operation of the history detaches the policy.
    const subject = { kind: 'slot', slot: slotOf(APP, 'identity-managed-attachment', { by: 'policy-arn', policyArn: POLICY_ARN }) } as const;
    const env = after(HW, created(HW), opening(seedOverlay, 'r1', [D(subject, null, J.state, { rule: 'same-history' })]), ...O.slice(1).map((o, i) => opening(o, `r${String(i + 2)}`)));
    const readings = O.map((o, i) => {
      const r = readSubject(env, HW.support, { request: req(env, i + 1), subject });
      const now = viewSlot(o, M1.state, subject.slot);
      if (!r.ok || !now.ok) throw new Error('unreadable');
      expect(r.value.value).toEqual(now.value.resolved.status === 'present' ? { kind: 'value', value: now.value.resolved.value } : { kind: 'absent' });
      return [r.value.status, r.value.value?.kind, r.value.basis];
    });
    expect(readings[0]).toEqual(['determined', 'value', 'observed-state']);
    expect(readings.at(-1)).toEqual(['determined', 'absent', 'hypothetical-state']);
    const residual = (ordinal: number) => got(partitionEnvironment({ ...input(env, { Null: { k: 'false' } }), request: req(env, ordinal), keys: [{ key: 'k', valued: 'single', subject }] })).residuals[0]?.[0]?.applicability;
    expect([residual(1), residual(O.length)]).toEqual(['applies', 'does-not-apply']);
  });
});

describe('the post-state of a supplied history', () => {
  const at = (ordinal: number, stepId: string, history: unknown = straight(), environment = HENV): EnvironmentPartitionInput => ({
    context: { environment, support: HW.support, m1: M1 },
    request: req(environment, ordinal),
    keys: [{ key: 'iam:PolicyARN', valued: 'single', subject: F.arn }],
    policies: [policy({ ArnEquals: { 'iam:PolicyARN': POLICY_ARN } }, 'Deny')],
    after: { history, stepId },
  });

  it('is read at the request over the overlay after the step, and bound to history and step', () => {
    const p = got(partitionEnvironment(at(2, 'o1')));
    expect(p.binding).toMatchObject({ overlayDigest: O[1]?.overlayDigest, stateDigest: M1.state.stateDigest, environmentDigest: HENV.environmentDigest, request: req(HENV, 2), history: { stepId: 'o1', checkerVersion: '0.6.0', basis: 'structurally-checked' } });
    expect(p.residuals[0]?.[0]).toMatchObject({ effect: 'Deny', applicability: 'applies' });
    expect(p.authority).toBe('hypothetical');
    // The value is declared at request 2 only, and an unknown one may be no ARN.
    expect(got(partitionEnvironment(at(3, 'o2'))).residuals[0]?.[0]?.applicability).toBe('undetermined');
  });

  it('is refused when the history is refused, unknown or violated, and when request and step do not fit', () => {
    expect(issues(partitionEnvironment(at(1, 'o1')))).toEqual(['request-not-after-step']);
    expect(issues(partitionEnvironment(at(3, 'o1')))).toEqual(['request-not-after-step']);
    expect(issues(partitionEnvironment(at(2, 's1')))).toEqual(['step']);
    expect(issues(partitionEnvironment(at(2, 'o9')))).toEqual(['step']);
    expect(issues(partitionEnvironment(at(2, 'o1', { ...straight(), pre: {} })))).toEqual(['history-refused']);
    // Without an adapter output a request is read by itself, and no history is checked.
    const bare = at(2, 'o1');
    const context = { ...bare.context, m1: null };
    expect(details(partitionEnvironment({ ...bare, context }))).toEqual(['no-adapter-output']);
    expect(got(partitionEnvironment({ ...bare, context, after: null })).binding.history).toBeNull();
    const policySession = historyDoc([assumeStep('s1', LONG_TERM(BOB), { sessionPolicy: true }), assumeStep('s2', S1), opStep('o1', { ...S1, session: 's2' }, opClaim(1))]);
    expect(issues(partitionEnvironment(at(2, 'o1', policySession)))).toEqual(['history-not-consistent']);
    expect(issues(partitionEnvironment({ ...at(2, 'o1'), context: { environment: HENV, support: HW.support, m1: M1_OTHER_STATE } }))).toEqual(['history-refused']);
  });

  it('is not reused for another step, history or request', () => {
    const p = got(partitionEnvironment(at(2, 'o1')));
    expect(reuseEnvironmentPartition(p, at(2, 'o1'))).toEqual({ ok: true, value: p });
    expect(details(reuseEnvironmentPartition(p, at(3, 'o2')))).toEqual(['overlayDigest', 'request', 'history']);
    expect(details(reuseEnvironmentPartition(p, at(2, 'o1', { ...straight(), historyId: 'h-2' })))).toEqual(['history']);
    expect(details(reuseEnvironmentPartition(p, { ...at(2, 'o1'), after: null }))).toEqual(['history']);
    expect(issues(reuseEnvironmentPartition(p, at(2, 'o1', { ...straight(), pre: {} })))).toEqual(['history-refused']);
  });
});

describe('the binding', () => {
  const env = envOf(D(X, val('v')));
  const base = input(env, EQ);
  const p = got(partitionEnvironment(base));

  it('changes with every component, and the changed ones are named', () => {
    expect(p.bindingDigest).toMatch(/^[0-9a-f]{64}$/u);
    expect(got(partitionEnvironment(base)).bindingDigest).toBe(p.bindingDigest);
    const later = after(HW, env, opening(seedOverlay, 'r2'));
    const stricter = assess(M1.state, { defaultMaxAgeSeconds: 86_400 });
    for (const [over, names] of [
      [{ policies: [policy({ StringEquals: { K: 'w' } })] }, ['policiesDigest']],
      [{ keys: [] }, ['keyMapDigest']],
      [{ keys: [{ key: 'k', valued: 'multi' }] }, ['keyMapDigest']],
      [{ limits: { atoms: DEFAULT_ATOM_LIMITS, partitions: { ...DEFAULT_PARTITION_LIMITS, maxKeys: 1 } } }, ['profileDigest']],
      [{ context: { ...base.context, support: { ...HW.support, assessment: stricter } } }, ['assessmentDigest']],
      [{ context: { ...base.context, environment: later } }, ['environmentDigest']],
    ] as const) {
      const changedInput = { ...base, ...over };
      expect(details(reuseEnvironmentPartition(p, changedInput))).toEqual(names);
      expect(got(partitionEnvironment(changedInput)).bindingDigest).not.toBe(p.bindingDigest);
    }
    // The order of the key map says nothing.
    const two = [{ key: 'a', valued: 'multi' }, { key: 'K', valued: 'single', subject: X }] as const;
    expect(got(partitionEnvironment({ ...base, keys: two })).bindingDigest).toBe(got(partitionEnvironment({ ...base, keys: [...two].reverse() })).bindingDigest);
  });

  it('passes the limits on, and lists the keys of constructs that are not supported', () => {
    const limited = (part: object, atoms: object = {}) => got(partitionEnvironment({ ...base, policies: [policy({ StringEquals: { k: 'v', l: 'v' } })], keys: [...base.keys, { key: 'l', valued: 'single', subject: X }], limits: { atoms: { ...DEFAULT_ATOM_LIMITS, ...atoms }, partitions: { ...DEFAULT_PARTITION_LIMITS, ...part } } }));
    expect(limited({}).residuals[0]?.[0]?.applicability).toBe('applies');
    expect(limited({ maxKeys: 1 }).residuals[0]?.[0]?.missing.map((m) => m.reason)).toEqual(['keys']);
    const truncated = limited({}, { maxAtoms: 1 });
    expect([truncated.partition.completeness, truncated.readings.length, truncated.residuals[0]?.[0]?.applicability]).toEqual(['incomplete', 1, 'undetermined']);
    const p2 = got(partitionEnvironment({ ...base, policies: [policy({ BinaryEquals: { k: 'v' }, NumericEquals: { K: 'one' } })] }));
    expect(p2.readings.map((r) => [r.key, r.classification])).toEqual([['k', 'D']]);
    expect(p2.residuals[0]?.[0]?.applicability).toBe('undetermined');
  });

  it('keeps branches of one environment apart', () => {
    const root = envOf(A(X, finite([val('v'), val('w')])));
    const choose = (v: string) => after(HW, root, step(seedOverlay, { choices: [{ variableId: idOf(HW, root, 1, X), value: val(v) }] }));
    const [left, right] = [input(choose('v'), EQ), input(choose('w'), EQ)];
    const l = got(partitionEnvironment(left));
    const r = got(partitionEnvironment(right));
    expect([l.residuals[0]?.[0]?.applicability, r.residuals[0]?.[0]?.applicability]).toEqual(['applies', 'does-not-apply']);
    // Both branches have the same request: only the environment tells them apart.
    expect(l.binding.request).toBe(r.binding.request);
    expect(details(reuseEnvironmentPartition(l, right))).toEqual(['environmentDigest']);
    expect(details(reuseEnvironmentPartition(r, left))).toEqual(['environmentDigest']);
  });

  it('is only trusted on a result of this module, and inputs that do not fit are refused', () => {
    expect(issues(reuseEnvironmentPartition(structuredClone(p), base))).toEqual(['not-produced-here']);
    expect(Object.isFrozen(p) && Object.isFrozen(p.binding) && Object.isFrozen(p.residuals)).toBe(true);
    expect(issues(partitionEnvironment({ ...base, request: 'f'.repeat(64) }))).toEqual(['unknown-request']);
    expect(issues(partitionEnvironment({ ...base, context: { ...base.context, environment: structuredClone(env) } }))).toEqual(['environment']);
    expect(issues(partitionEnvironment({ ...base, context: { ...base.context, support: { ...HW.support, state: M1_OTHER_STATE.state } } }))).toEqual(['environment']);
    // Even when no condition has to be read, the state is compared.
    const foreign = { ...base, policies: [policy({})], context: { ...base.context, support: { ...HW.support, state: M1_OTHER_STATE.state } } };
    expect(details(partitionEnvironment(foreign))).toEqual(['state-mismatch']);
    expect(issues(partitionEnvironment({ ...base, keys: [...base.keys, { key: 'K', valued: 'single', subject: fact('y') }] }))).toEqual(['key-map']);
    expect(issues(partitionEnvironment({ ...base, keys: [{ key: 'k', valued: 'single', subject: 'x' }] }))).toEqual(['key-map']);
    expect(issues(partitionEnvironment({ ...base, policies: ['x'] }))).toEqual(['policy']);
    expect(issues(partitionEnvironment({ ...base, policies: [{ Statement: 1n }] }))).toEqual(['policy']);
    // A declaration read from evidence needs the assessment it names.
    const cited = envOf(D(X, val('v'), J.assumption), D(fact('s'), val('v')));
    expect(partitionEnvironment({ ...input(cited, EQ), context: { environment: cited, support: { ...HW.support, assessment: null }, m1: M1 } }).ok).toBe(true);
  });
});

describe('what the caller says and what is established', () => {
  const env = envOf(D(X, val('v')));

  it('every reading names who mapped its key, and an unmapped key maps to nothing', () => {
    const p = got(partitionEnvironment(input(env, { StringEquals: { K: 'v', other: 'v' } })));
    expect(p.readings.map((r) => [r.key, r.mapping, r.classification])).toEqual([['k', 'caller-supplied', 'D'], ['other', 'none', 'U']]);
  });

  it('a key named like a member of every object is a key like any other', () => {
    const condition = JSON.parse('{"StringEquals":{"__proto__":"v","constructor":"v","K":"v"}}') as unknown;
    const none = got(partitionEnvironment(input(env, condition)));
    expect(none.partition.keys.map((k) => [k.key, k.classification])).toEqual([['__proto__', 'U'], ['constructor', 'U'], ['k', 'D']]);
    expect(none.residuals[0]?.[0]).toMatchObject({ applicability: 'depends', unknownFacts: ['__proto__', 'constructor'] });
    const mapped = got(partitionEnvironment(input(env, condition, { keys: ['__proto__', 'constructor', 'k'].map((key) => ({ key, valued: 'single' as const, subject: X })) })));
    expect(mapped.residuals[0]?.[0]?.applicability).toBe('applies');
    expect(mapped.partition.keys.map((k) => k.classification)).toEqual(['D', 'D', 'D']);
  });

  it('support that was not validated is refused, also when no condition reads it', () => {
    const none = input(env, {}, { keys: [] });
    expect(partitionEnvironment(none).ok).toBe(true);
    for (const support of [{ ...HW.support, state: { ...HW.state } }, { ...HW.support, overlays: [] }, { ...HW.support, assessment: { ...HW.assessment } }]) {
      expect(issues(partitionEnvironment({ ...none, context: { ...none.context, support } }))).toEqual(['environment']);
    }
  });

  it('an unsupported construct and a condition on one key, in another case, are on one key', () => {
    const p = got(partitionEnvironment(input(env, { StringEquals: { k: 'v' }, NumericEquals: { K: 'one' } })));
    expect(p.partition.keys.map((k) => [k.key, k.status])).toEqual([['k', 'unsupported']]);
  });

  it('one policy that is not fully read leaves the others as they are, and the partition incomplete', () => {
    const p = got(partitionEnvironment({ ...input(env, EQ), policies: [policy(EQ), policy({ BinaryEquals: { k: 'dg==' } })] }));
    expect(p.residuals.map((r) => r[0]?.applicability)).toEqual(['applies', 'undetermined']);
    expect(p.partition.completeness).toBe('unsupported');
  });
});
