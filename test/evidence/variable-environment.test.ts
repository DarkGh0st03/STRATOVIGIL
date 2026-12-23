// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Abstract variable environments (M4a): classification,
 * choices, scopes, state references and readings. Opaque facts and generic
 * slots only; no operation, parameter or effect is modelled.
 */
import { describe, expect, it, vi } from 'vitest';
import { SubjectReading as ReadingSchema, VariableView as ViewSchema, type VariableEnvironment } from '../../src/domain/index.js';
import { applyEnvironmentStep, checkEnvironmentSupport, readSubject, viewVariable, type EnvironmentSupport } from '../../src/evidence/index.js';
import { A, ABSENT, D, J, U, V, after, brief, codes, created, envWorld, fact, finite, got, idOf, open, opening, read, req, run, step, val } from './environment-world.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { named } from './overlay-world.js';

vi.setConfig({ testTimeout: 60_000 });

const w = envWorld();
const [F1, F2, F3] = [fact('f-1'), fact('f-2'), fact('f-3')];
const apply = (env: ReturnType<typeof created>, s: ReturnType<typeof step>) => applyEnvironmentStep(env, s, w.support);
function got2(r: { readonly ok: true; readonly value: string } | { readonly ok: false; readonly error: string }): string {
  if (!r.ok) throw new Error(r.error);
  return r.value;
}

describe('classification', () => {
  it('reads D, A, V and U as declared when justified, and every reading fits its contract', () => {
    const env = run(w, opening(w.o0, 'first', [D(F1, val(7)), A(F2, finite([val(1), val(2)])), V(F3, open()), U(fact('f-4'))]));
    expect(brief(read(w, env, 1, F1))).toEqual(['determined', val(7), 'assumption', null]);
    expect(brief(read(w, env, 1, F2))).toEqual(['choice-open', null, null, null]);
    expect(brief(read(w, env, 1, F3))).toEqual(['environmental', null, null, null]);
    expect(brief(read(w, env, 1, fact('f-4')))).toEqual(['unknown', null, null, 'declared-unknown']);
    expect(brief(read(w, env, 1, fact('f-9')))).toEqual(['unknown', null, null, 'not-declared']);
    for (const s of [F1, F2, F3, fact('f-4'), fact('f-9')]) expect(ReadingSchema.safeParse(read(w, env, 1, s)).success).toBe(true);
  });

  it('keeps a declaration without justification as written, and reads it as U', () => {
    const env = run(w, opening(w.o0, 'first', [D(F1, val(7), null), A(F2, finite([val(1)]), null, null), V(F3, open(), null, null)]));
    for (const s of [F1, F2, F3]) {
      const r = read(w, env, 1, s);
      expect(brief(r)).toEqual(['unknown', null, null, 'missing-justification']);
      expect(r.variable).toMatchObject({ classInEffect: 'U', readAs: 'missing-justification', scopeInEffect: null });
    }
    expect(read(w, env, 1, F2).variable?.declaration).toEqual(A(F2, finite([val(1)]), null, null));
    // Read as U, an A is not a choice.
    expect(codes(apply(env, step(w.o0, { choices: [{ variableId: idOf(w, env, 1, F2), value: val(1) }] })))).toEqual(['not-a-choice']);
  });

  it('refuses a justification that does not fit its class, and a transition effect', () => {
    const env = created(w);
    const bad = [D(F1, val(1), J.choice), A(F1, open(), null, J.env), V(F1, open(), null, J.assumption), U(F1, J.assumption), D(F1, val(1), J.blocker)];
    for (const d of bad) expect(codes(apply(env, opening(w.o0, 'r', [d])))).toEqual(['contradictory-classification']);
    expect(codes(apply(env, opening(w.o0, 'r', [D(F1, val(1), { kind: 'transition-effect', effect: 'any' })])))).toEqual(['unsupported-justification']);
  });

  it('refuses two statements on one subject at one request, whatever their classes, and merges nothing', () => {
    const env = created(w);
    expect(codes(apply(env, opening(w.o0, 'r', [D(F1, val(1)), U(F1)])))).toEqual(['conflicting-declaration']);
    const one = after(w, env, opening(w.o0, 'r', [D(F1, val(1))]));
    expect(codes(apply(one, step(w.o0, { declarations: [V(F1, open())] })))).toEqual(['conflicting-declaration']);
    expect(codes(apply(one, step(w.o0, { declarations: [D(F1, val(1))] })))).toEqual(['conflicting-declaration']);
  });

  it('cites evidence only through existing records of the supplied assessment, and reads stale evidence as unknown', () => {
    const env = created(w);
    const ev = (records: string[], assessmentDigest = w.assessment.assessmentDigest) => D(F1, val('red'), { kind: 'evidence', records, assessmentDigest });
    const fresh = after(w, env, opening(w.o0, 'r', [ev(['r1'])]));
    expect(brief(read(w, fresh, 1, F1))).toEqual(['determined', val('red'), 'evidence', null]);
    const stale = after(w, env, opening(w.o0, 'r', [ev(['r1', 'r9'])]));
    expect(brief(read(w, stale, 1, F1))).toEqual(['unknown', null, null, 'evidence-not-fresh']);
    // `r3` and `r4` say different things of one key: neither of them alone, nor both, supports a value.
    for (const cited of [['r3'], ['r4'], ['r3', 'r4'], ['r1', 'r4']]) expect(brief(read(w, after(w, env, opening(w.o0, 'r', [ev(cited)])), 1, F1))).toEqual(['unknown', null, null, 'evidence-in-conflict']);
    expect(codes(apply(env, opening(w.o0, 'r', [ev(['r404'])])))).toEqual(['record-unknown']);
    expect(codes(apply(env, opening(w.o0, 'r', [ev(['r7'])])))).toEqual(['record-unavailable']);
    expect(codes(apply(env, opening(w.o0, 'r', [ev(['r1'], 'f'.repeat(64))])))).toEqual(['assessment-mismatch']);
    expect(codes(applyEnvironmentStep(env, opening(w.o0, 'r', [ev(['r1'])]), { ...w.support, assessment: null }))).toEqual(['support-missing']);
  });
});

describe('variable identity', () => {
  it('gives equal names no identity, and the introduction point a part of it', () => {
    const env = run(w, opening(w.o0, 'one', [V(F1, open(), null, J.env, 'clock'), V(F2, open(), null, J.env, 'clock')]), opening(w.o0, 'two', [V(F1, open(), null, J.env, 'clock')]));
    const ids = [idOf(w, env, 1, F1), idOf(w, env, 1, F2), idOf(w, env, 2, F1)];
    expect(new Set(ids).size).toBe(3);
  });
});

describe('choices', () => {
  const base = (domain = finite([val(1), val(2), ABSENT])) => run(w, opening(w.o0, 'one', [A(F1, domain)]));
  const choose = (env: ReturnType<typeof base>, value: ReturnType<typeof val>) => apply(env, step(w.o0, { choices: [{ variableId: idOf(w, env, 1, F1), value }] }));

  it('accepts a known member, the absence included, and keeps the declaration next to the choice', () => {
    for (const value of [val(2), ABSENT]) {
      const env = got(choose(base(), value));
      const r = read(w, env, 1, F1);
      expect(brief(r)).toEqual(['chosen', value, 'choice', null]);
      expect(r.variable?.declaration).toEqual(A(F1, finite([val(1), val(2), ABSENT])));
      expect(r.variable?.choice).toEqual(value);
    }
  });

  it('refuses values outside the domain by what the domain establishes', () => {
    expect(codes(choose(base(), val(3)))).toEqual(['out-of-domain']);
    expect(codes(choose(base(finite([val(1)], false)), val(3)))).toEqual(['domain-undetermined']);
    expect(codes(choose(base(open([val(1)])), val(3)))).toEqual(['domain-undetermined']);
    expect(got(choose(base(open([val(1)])), val(1))).environmentDigest).toMatch(/^[0-9a-f]{64}$/);
    for (const value of [val(1), ABSENT]) expect(codes(choose(base({ kind: 'unsupported', reason: 'not representable' }), value))).toEqual(['domain-unsupported']);
  });

  it('cannot write unknown as a value: it is not a member', () => {
    expect(codes(apply(base(), step(w.o0, { choices: [{ variableId: 'f'.repeat(64), value: { kind: 'unknown' } as never }] })))).toEqual(['malformed']);
    expect(codes(apply(created(w), opening(w.o0, 'r', [A(F1, finite([{ kind: 'unknown' } as never]))])))).toEqual(['malformed']);
  });

  it('refuses a second choice, a choice of D, V or U, and a variable of no base environment', () => {
    const chosen = got(choose(base(), val(1)));
    expect(codes(apply(chosen, step(w.o0, { choices: [{ variableId: idOf(w, chosen, 1, F1), value: val(2) }] })))).toEqual(['already-chosen']);
    const env = run(w, opening(w.o0, 'one', [D(F1, val(1)), V(F2, open([val(1)])), U(F3)]));
    for (const s of [F1, F2, F3]) expect(codes(apply(env, step(w.o0, { choices: [{ variableId: idOf(w, env, 1, s), value: val(1) }] })))).toEqual(['not-a-choice']);
    expect(codes(apply(env, step(w.o0, { choices: [{ variableId: 'a'.repeat(64), value: val(1) }] })))).toEqual(['unknown-variable']);
    // A variable introduced in the same step does not exist in the base environment.
    expect(codes(apply(created(w), opening(w.o0, 'r', [A(F1, finite([val(1)]))], { choices: [{ variableId: 'b'.repeat(64), value: val(1) }] })))).toEqual(['unknown-variable']);
  });

  it('keeps a choice in every later request and every descendant, and chooses again only through a new variable', () => {
    const one = got(choose(base(), val(1)));
    const later = after(w, one, opening(w.o0, 'two'), opening(w.o1, 'three'));
    for (const n of [1, 2, 3]) expect(brief(read(w, later, n, F1))).toEqual(['chosen', val(1), 'choice', null]);
    const old = idOf(w, later, 1, F1);
    expect(codes(apply(later, step(w.o1, { declarations: [A(F1, finite([val(1), val(2)]))] })))).toEqual(['choice-in-force']);
    const again = after(w, later, opening(w.o1, 'four', [A(F1, finite([val(1), val(2)]), { variableId: old, rule: 'rule-again' })]));
    const fresh = idOf(w, again, 4, F1);
    expect(fresh).not.toBe(old);
    expect(brief(read(w, again, 4, F1))).toEqual(['choice-open', null, null, null]);
    for (const n of [1, 2, 3]) expect(brief(read(w, again, n, F1))).toEqual(['chosen', val(1), 'choice', null]);
    expect(read(w, again, 1, F1).variable?.replacedBy).toBe(fresh);
    expect(codes(apply(again, step(w.o1, { choices: [{ variableId: old, value: val(2) }] })))).toEqual(['variable-replaced']);
    const second = after(w, again, step(w.o1, { choices: [{ variableId: fresh, value: val(2) }] }));
    expect(brief(read(w, second, 4, F1))).toEqual(['chosen', val(2), 'choice', null]);
    expect(brief(read(w, second, 2, F1))).toEqual(['chosen', val(1), 'choice', null]);
  });

  it('refuses a replacement of another subject, of a non-A variable, at the same request, or twice', () => {
    const env = run(w, opening(w.o0, 'one', [A(F1, open([val(1)])), D(F2, val(1))]), opening(w.o0, 'two'));
    const [a, d] = [idOf(w, env, 1, F1), idOf(w, env, 1, F2)];
    expect(codes(apply(env, step(w.o0, { declarations: [A(F2, open(), { variableId: a, rule: 'r' })] })))).toEqual(['invalid-replacement']);
    expect(codes(apply(env, step(w.o0, { declarations: [A(F3, open(), { variableId: d, rule: 'r' })] })))).toEqual(['invalid-replacement']);
    const same = run(w, opening(w.o0, 'one', [A(F1, open([val(1)]))]));
    expect(codes(apply(same, step(w.o0, { declarations: [A(fact('f-1'), open(), { variableId: idOf(w, same, 1, F1), rule: 'r' })] })))).toEqual(['invalid-replacement']);
    const replaced = after(w, env, step(w.o0, { declarations: [A(F1, open(), { variableId: a, rule: 'r' })] }), opening(w.o0, 'three'));
    expect(codes(apply(replaced, step(w.o0, { declarations: [A(F3, open(), { variableId: a, rule: 'r' })] })))).toEqual(['invalid-replacement']);
    // A replaced variable cannot be chosen, also when it was never chosen.
    expect(codes(apply(replaced, step(w.o0, { choices: [{ variableId: a, value: val(1) }] })))).toEqual(['variable-replaced']);
  });

  it('chooses only variables of the base environment, never one declared in the same step', () => {
    const env = run(w, opening(w.o0, 'one'));
    const decl = A(F1, finite([val(1), val(2)]));
    const id = got2(canonicalDigest({ kind: 'variable', environment: env.environmentDigest, declaration: decl }));
    const declared = after(w, env, step(w.o0, { declarations: [decl] }));
    expect(idOf(w, declared, 1, F1)).toBe(id);
    expect(codes(apply(env, step(w.o0, { declarations: [decl], choices: [{ variableId: id, value: val(1) }] })))).toEqual(['unknown-variable']);
  });

  it('names each request after the environment it opens in, so equal labels never share an id', () => {
    const twice = run(w, opening(w.o0, 'same'), opening(w.o0, 'same'));
    const [first, second] = [req(twice, 1), req(twice, 2)];
    expect(first).not.toBe(second);
    expect(req(run(w, opening(w.o0, 'other'), opening(w.o0, 'same')), 2)).not.toBe(second);
    expect(req(after(w, created(w, 'history-2'), opening(w.o0, 'same')), 1)).not.toBe(first);
  });
});

describe('scopes of V', () => {
  it('gives each request its own instance by default: equal names or subjects relate nothing', () => {
    const env = run(w, opening(w.o0, 'one', [V(F1, open([val(1)]), null, J.env, 'clock')]), opening(w.o0, 'two'));
    expect(brief(read(w, env, 2, F1))).toEqual(['unknown', null, null, 'not-declared']);
    const both = after(w, env, step(w.o0, { declarations: [V(F1, open([val(1)]), { kind: 'per-request' }, J.env, 'clock')] }));
    expect(idOf(w, both, 1, F1)).not.toBe(idOf(w, both, 2, F1));
    const c = after(w, both, step(w.o0, { conditions: [{ variableId: idOf(w, both, 1, F1), request: req(both, 1), value: val(1), assumptionId: 'as-c' }] }));
    expect(brief(read(w, c, 1, F1))).toEqual(['conditioned', val(1), 'condition', null]);
    expect(brief(read(w, c, 2, F1))).toEqual(['environmental', null, null, null]);
    // A condition is for an instance of the variable only.
    expect(codes(apply(c, step(w.o0, { conditions: [{ variableId: idOf(w, c, 1, F1), request: req(c, 2), value: val(1), assumptionId: 'as-c' }] })))).toEqual(['not-a-condition']);
  });

  it('shares one instance only with a cited rule; without it the scope is per request', () => {
    const shared = run(w, opening(w.o0, 'one', [V(F1, open([val(1)]), { kind: 'history-scoped', sharing: { rule: 'same-session' } })]), opening(w.o0, 'two'));
    expect(read(w, shared, 2, F1).variable?.scopeInEffect).toBe('history-scoped');
    expect(idOf(w, shared, 2, F1)).toBe(idOf(w, shared, 1, F1));
    const c = after(w, shared, step(w.o0, { conditions: [{ variableId: idOf(w, shared, 1, F1), request: req(shared, 1), value: val(1), assumptionId: 'as-c' }] }));
    expect(brief(read(w, c, 2, F1))).toEqual(['conditioned', val(1), 'condition', null]);
    // The shared instance is that of the declaring request: a later request holds no instance of its own.
    expect(codes(apply(shared, step(w.o0, { conditions: [{ variableId: idOf(w, shared, 1, F1), request: req(shared, 2), value: val(1), assumptionId: 'as-c' }] })))).toEqual(['not-a-condition']);
    const unshared = run(w, opening(w.o0, 'one', [V(F1, open(), { kind: 'history-scoped', sharing: null })]), opening(w.o0, 'two'));
    expect(read(w, unshared, 1, F1).variable?.scopeInEffect).toBe('per-request');
    expect(brief(read(w, unshared, 2, F1))).toEqual(['unknown', null, null, 'not-declared']);
    // D is shared on the same terms.
    const d = run(w, opening(w.o0, 'one', [D(F2, val(1), J.assumption, { rule: 'stable' })]), opening(w.o0, 'two'));
    expect(brief(read(w, d, 2, F2))).toEqual(['determined', val(1), 'assumption', null]);
  });

  it('orders monotone instances: valid, violated and undecidable', () => {
    const mono = (order: 'non-decreasing' | 'non-increasing' | 'unsupported') => run(w, opening(w.o0, 'one', [V(F1, open([val(1), val(2), val(3), val('x')]), { kind: 'monotone', evolution: { order, over: 'number' } })]), opening(w.o0, 'two'), opening(w.o0, 'three'));
    const cond = (env: ReturnType<typeof mono>, n: number, value: ReturnType<typeof val>) => apply(env, step(w.o0, { conditions: [{ variableId: idOf(w, env, 1, F1), request: req(env, n), value, assumptionId: `as-${String(n)}` }] }));
    let env = mono('non-decreasing');
    expect(read(w, env, 1, F1).variable?.evolution).toEqual({ status: 'undetermined', reason: 'instance-without-condition' });
    env = got(cond(env, 1, val(1)));
    env = got(cond(env, 3, val(3)));
    expect(codes(cond(env, 2, val(4)))).toEqual(['domain-undetermined']);
    expect(codes(cond(env, 2, val(1 + 3)))).toEqual(['domain-undetermined']);
    const broken = got(cond(got(cond(mono('non-decreasing'), 1, val(3))), 2, val(3)));
    expect(codes(cond(broken, 3, val(1)))).toEqual(['evolution-violated']);
    const full = got(cond(env, 2, val(2)));
    expect(read(w, full, 2, F1).variable?.evolution).toEqual({ status: 'satisfied', reason: null });
    expect(brief(read(w, full, 2, F1))).toEqual(['conditioned', val(2), 'condition', null]);
    const mixed = got(cond(got(cond(got(cond(mono('non-decreasing'), 1, val(1))), 2, val('x'))), 3, val(2)));
    expect(read(w, mixed, 3, F1).variable?.evolution).toEqual({ status: 'undetermined', reason: 'not-comparable' });
    const unsupported = got(cond(got(cond(got(cond(mono('unsupported'), 1, val(3))), 2, val(1))), 3, val(2)));
    expect(read(w, unsupported, 3, F1).variable?.evolution).toEqual({ status: 'undetermined', reason: 'unsupported-order' });
    const down = got(cond(mono('non-increasing'), 1, val(2)));
    expect(codes(cond(down, 2, val(3)))).toEqual(['evolution-violated']);
  });

  it('orders timestamps, and refuses a second condition on one instance and a condition on A, D or U', () => {
    const env = run(w, opening(w.o0, 'one', [V(F1, open([val('2026-01-01T00:00:00Z'), val('2026-02-01T00:00:00Z')]), { kind: 'monotone', evolution: { order: 'non-decreasing', over: 'timestamp' } }), A(F2, open([val(1)])), D(F3, val(1))]), opening(w.o0, 'two'));
    const id = idOf(w, env, 1, F1);
    const c1 = after(w, env, step(w.o0, { conditions: [{ variableId: id, request: req(env, 2), value: val('2026-01-01T00:00:00Z'), assumptionId: 'as' }] }));
    expect(codes(apply(c1, step(w.o0, { conditions: [{ variableId: id, request: req(env, 1), value: val('2026-02-01T00:00:00Z'), assumptionId: 'as' }] })))).toEqual(['evolution-violated']);
    expect(codes(apply(c1, step(w.o0, { conditions: [{ variableId: id, request: req(env, 2), value: val('2026-01-01T00:00:00Z'), assumptionId: 'as' }] })))).toEqual(['already-conditioned']);
    for (const s of [F2, F3]) expect(codes(apply(env, step(w.o0, { conditions: [{ variableId: idOf(w, env, 1, s), request: req(env, 1), value: val(1), assumptionId: 'as' }] })))).toEqual(['not-a-condition']);
    expect(codes(apply(env, step(w.o0, { conditions: [{ variableId: id, request: 'c'.repeat(64), value: val(1), assumptionId: 'as' }] })))).toEqual(['unknown-request']);
  });
});

describe('state references', () => {
  const slot = (name: string) => ({ kind: 'slot' as const, slot: named('a', 'label', name) });

  it('reads observed and hypothetical content from the overlay of the declaring request, and unknown content as U', () => {
    const env = run(w, opening(w.o0, 'one', [D(slot('x'), null, J.state), D(slot('y'), null, J.state), D(slot('z'), null, J.state), D(slot('w'), null, J.state)]), opening(w.o1, 'two', [D(slot('w'), null, J.state)]));
    expect(brief(read(w, env, 1, slot('x')))).toEqual(['determined', val('red'), 'observed-state', null]);
    expect(brief(read(w, env, 1, slot('y')))).toEqual(['determined', ABSENT, 'observed-state', null]);
    expect(brief(read(w, env, 1, slot('z')))).toEqual(['unknown', null, null, 'state-unknown']);
    // The complete listing of `a` makes `w` absent in the seed overlay; the child writes it.
    expect(brief(read(w, env, 1, slot('w')))).toEqual(['determined', ABSENT, 'observed-state', null]);
    expect(brief(read(w, env, 2, slot('w')))).toEqual(['determined', val('violet'), 'hypothetical-state', null]);
  });

  it('refuses any other class or justification for a position of the modelled state', () => {
    const env = created(w);
    for (const d of [A(slot('x'), open()), V(slot('x'), open()), U(slot('x')), D(slot('x'), val(1))]) expect(codes(apply(env, opening(w.o0, 'r', [d])))).toContain('modelled-position');
    expect(codes(apply(env, opening(w.o0, 'r', [D(F1, null, J.state)])))).toContain('contradictory-classification');
    expect(codes(apply(env, opening(w.o0, 'r', [D({ kind: 'slot', slot: named('a', 'nothing', 'x') }, null, J.state)])))).toEqual(['malformed']);
    expect(codes(applyEnvironmentStep(env, opening(w.o0, 'r', [D(slot('x'), null, J.state)]), { ...w.support, overlays: [] }))).toEqual(['support-missing']);
  });
});

describe('views', () => {
  it('shows the declaration as written, its introduction point, class and scope in effect', () => {
    const env = run(w, opening(w.o0, 'one'), step(w.o0, { declarations: [V(F1, open(), { kind: 'monotone', evolution: { order: 'non-decreasing', over: 'number' } }, J.env, 'clock')] }));
    const id = idOf(w, env, 1, F1);
    const v = got(viewVariable(env, w.support, id));
    expect(ViewSchema.safeParse(v).success).toBe(true);
    expect(v).toMatchObject({ variableId: id, introducedAt: { step: 2, request: req(env, 1) }, classInEffect: 'V', readAs: null, scopeInEffect: 'monotone', replacedBy: null, choice: null, conditions: [], coverage: null });
    expect(v.introducedAt.digestBefore).toBe(after(w, created(w), opening(w.o0, 'one')).environmentDigest);
    expect(codes(viewVariable(env, w.support, 'd'.repeat(64)))).toEqual(['unknown-variable']);
    expect(codes(readSubject(env, w.support, { request: 'e'.repeat(64), subject: F1 }))).toEqual(['unknown-request']);
    expect(codes(readSubject(env, w.support, { request: req(env, 1), subject: { kind: 'fact' } }))).toEqual(['malformed']);
  });

  it('refuses declarations before any request is open', () => {
    expect(codes(apply(created(w), step(w.o0, { declarations: [D(F1, val(1))] })))).toEqual(['no-request']);
  });
});

describe('the support of an environment, for a consumer that may read nothing from it', () => {
  const W = envWorld();
  const root = created(W);
  const longer = after(W, root, opening(W.o0, 'r1'), opening(W.o1, 'r2'));
  const code = (env: VariableEnvironment, support: EnvironmentSupport): string | null => {
    const r = checkEnvironmentSupport(env, support);
    return r.ok ? null : (r.issues[0]?.code ?? '');
  };

  it('is accepted when everything the environment names is supplied, with or without an assessment', () => {
    expect(code(longer, W.support)).toBeNull();
    expect(code(longer, { ...W.support, assessment: null })).toBeNull();
    expect(code(root, { ...W.support, overlays: [W.o0] })).toBeNull();
  });

  it('is refused when an overlay of the root or of a step is missing', () => {
    expect(code(root, { ...W.support, overlays: [] })).toBe('support-missing');
    expect(code(root, { ...W.support, overlays: [W.o1] })).toBe('support-missing');
    expect(code(longer, { ...W.support, overlays: [W.o0] })).toBe('support-missing');
  });

  it('is refused, not thrown at, when it is malformed', () => {
    expect(code(root, { ...W.support, overlays: null } as never)).toBe('malformed');
  });

  it('is refused when a part was not validated by its module, and so is the environment', () => {
    expect(code({ ...root }, W.support)).toBe('unvalidated-environment');
    expect(code(root, { ...W.support, state: { ...W.state } })).toBe('unvalidated-support');
    expect(code(root, { ...W.support, overlays: [{ ...W.o0 }] })).toBe('unvalidated-support');
    expect(code(root, { ...W.support, assessment: { ...W.assessment } })).toBe('unvalidated-support');
  });
});
