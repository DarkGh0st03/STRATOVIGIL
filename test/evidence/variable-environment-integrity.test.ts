// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Variable environments (M4a): history binding, branches,
 * stored artifacts, tampering, versions and bounds. Synthetic only.
 */
import { describe, expect, it, vi } from 'vitest';
import { VARIABLE_ENVIRONMENT_LIMITS, VARIABLE_ENVIRONMENT_SCHEMA, type VariableEnvironment } from '../../src/domain/index.js';
import { applyEnvironmentStep, createVariableEnvironment, isValidatedVariableEnvironment, readVariableEnvironment, serializeVariableEnvironment, validateVariableEnvironment } from '../../src/evidence/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { A, D, V, after, brief, codes, created, envState, envWorld, fact, finite, got, idOf, open, opening, point, read, rootOf, run, step, val } from './environment-world.js';
import { assess } from './freshness-world.js';
import { named, overlayOn, put, write } from './overlay-world.js';
import { rec, present, seed } from './state-world.js';

vi.setConfig({ testTimeout: 60_000 });

const w = envWorld();
const F1 = fact('f-1');

/** A JSON copy of an environment, changed, with its last digest computed again as the chain would. */
function resealed(env: VariableEnvironment, change: (copy: Record<string, unknown> & { steps: Record<string, unknown>[]; root: Record<string, unknown> }) => void): unknown {
  const copy = JSON.parse(JSON.stringify(env)) as Record<string, unknown> & { steps: Record<string, unknown>[]; root: Record<string, unknown> };
  change(copy);
  const h = (v: unknown): string => {
    const d = canonicalDigest(v);
    if (!d.ok) throw new Error(d.error);
    return d.value;
  };
  let d = h({ schema: copy['schema'], contractVersion: copy['contractVersion'], root: copy.root });
  copy.steps.forEach((s, i) => {
    d = h({ schema: copy['schema'], contractVersion: copy['contractVersion'], previous: d, index: i + 1, step: s });
  });
  return { ...copy, environmentDigest: d };
}

const history = (): VariableEnvironment => run(w, opening(w.o0, 'one', [A(F1, finite([val(1), val(2)]))]), opening(w.o1, 'two', [V(fact('f-2'), open([val('t')]))]));

describe('history binding', () => {
  it('binds the root to the supplied evidence state and the overlay to its place', () => {
    const other = { ...w.support, state: seed([rec('x1', 'a', 'label-x', present('red'))]) };
    expect(codes(createVariableEnvironment(rootOf(w), other))).toEqual(['history-mismatch']);
    expect(codes(createVariableEnvironment({ ...rootOf(w), overlay: { ...point(w.o0), generation: 3 } }, w.support))).toEqual(['history-mismatch']);
    expect(codes(createVariableEnvironment(rootOf(w), { ...w.support, state: JSON.parse(JSON.stringify(w.state)) as typeof w.state }))).toEqual(['unvalidated-support']);
    expect(codes(createVariableEnvironment(rootOf(w), { ...w.support, overlays: [JSON.parse(JSON.stringify(w.o0)) as typeof w.o0] }))).toEqual(['unvalidated-support']);
    const foreign = overlayOn(seed([rec('x1', 'a', 'label-x', present('red'))]), { listings: [] });
    expect(codes(createVariableEnvironment(rootOf(w), { ...w.support, overlays: [foreign] }))).toEqual(['history-mismatch']);
    expect(codes(createVariableEnvironment(rootOf(w), { ...w.support, assessment: assess(seed([rec('x1', 'a', 'label-x', present('red'))])) }))).toEqual(['history-mismatch']);
  });

  it('lets a step stay in the overlay of its base or move to a direct child, never further', () => {
    const env = created(w);
    const o2 = write(w.o1, 'w2', [put(named('a', 'label', 'v'), 'navy')]);
    const support = { ...w.support, overlays: [w.o0, w.o1, o2] };
    expect(codes(applyEnvironmentStep(env, opening(o2, 'skip'), support))).toEqual(['overlay-not-child']);
    const sibling = write(w.o0, 'w3', [put(named('a', 'label', 'v'), 'teal')]);
    const at1 = got(applyEnvironmentStep(env, opening(w.o1, 'one'), support));
    expect(codes(applyEnvironmentStep(at1, opening(sibling, 'sideways'), { ...support, overlays: [...support.overlays, sibling] }))).toEqual(['overlay-not-child']);
    expect(codes(applyEnvironmentStep(at1, opening(w.o0, 'back'), support))).toEqual(['overlay-not-child']);
    expect(got(applyEnvironmentStep(at1, opening(o2, 'two'), support)).steps).toHaveLength(2);
    // A point that names a parent and generation that the supplied overlay does not have.
    expect(codes(applyEnvironmentStep(env, { ...opening(w.o1, 'one'), overlay: { ...point(w.o1), parent: w.o1.overlayDigest } }, support))).toEqual(['history-mismatch', 'overlay-not-child']);
  });

  it('refuses an environment of another history, base or overlay when it is read back', () => {
    const bytes = got(serializeVariableEnvironment(history()));
    const state2 = seed([...envState().records.slice(0, 3)]);
    expect(codes(readVariableEnvironment(bytes, { state: state2, overlays: [], assessment: null }))).toEqual(['history-mismatch']);
    // Overlays are needed only by readings and domains that use them; an overlay of another state is refused.
    expect(got(readVariableEnvironment(bytes, { ...w.support, overlays: [] })).environmentDigest).toBe(history().environmentDigest);
    expect(codes(readVariableEnvironment(bytes, { ...w.support, overlays: [overlayOn(state2, { listings: [] })] }))).toEqual(['history-mismatch']);
  });
});

describe('branches', () => {
  it('keeps siblings independent of each other and of their parent', () => {
    const parent = history();
    const before = JSON.stringify(parent);
    const id = idOf(w, parent, 1, F1);
    const left = after(w, parent, step(w.o1, { choices: [{ variableId: id, value: val(1) }] }));
    const right = after(w, parent, step(w.o1, { choices: [{ variableId: id, value: val(2) }] }));
    expect(brief(read(w, left, 2, F1))).toEqual(['chosen', val(1), 'choice', null]);
    expect(brief(read(w, right, 2, F1))).toEqual(['chosen', val(2), 'choice', null]);
    expect(brief(read(w, parent, 2, F1))).toEqual(['choice-open', null, null, null]);
    expect(JSON.stringify(parent)).toBe(before);
    expect(left.environmentDigest).not.toBe(right.environmentDigest);
    // One declaration in two branches of one parent has one id, read in each branch apart.
    const a = after(w, parent, opening(w.o1, 'three', [D(fact('f-3'), val(1))]));
    const b = after(w, parent, opening(w.o1, 'three', [D(fact('f-3'), val(1))]));
    expect(idOf(w, a, 3, fact('f-3'))).toBe(idOf(w, b, 3, fact('f-3')));
    expect(a).toEqual(b);
  });

  it('gives equal environments from equal logs, frozen, and changes no input', () => {
    const steps = [opening(w.o0, 'one', [A(F1, finite([val(1)]))])];
    const input = JSON.stringify(steps);
    const [x, y] = [run(w, ...steps), run(envWorld(), ...steps)];
    expect(x).toEqual(y);
    expect(Object.isFrozen(x) && Object.isFrozen(x.steps) && Object.isFrozen(x.steps[0]?.declarations)).toBe(true);
    expect(JSON.stringify(steps)).toBe(input);
    expect(Object.isFrozen(read(w, x, 1, F1)) && Object.isFrozen(read(w, x, 1, F1).variable)).toBe(true);
  });
});

describe('stored environments', () => {
  it('reads back what it wrote, and validates only by replaying the log', () => {
    const env = after(w, history(), step(w.o1, { choices: [{ variableId: idOf(w, history(), 1, F1), value: val(2) }] }));
    const bytes = got(serializeVariableEnvironment(env));
    const back = got(readVariableEnvironment(bytes, w.support));
    expect(back).toEqual(env);
    expect(isValidatedVariableEnvironment(back)).toBe(true);
    expect(isValidatedVariableEnvironment(JSON.parse(JSON.stringify(env)))).toBe(false);
    expect(brief(read(w, back, 2, F1))).toEqual(['chosen', val(2), 'choice', null]);
    expect(codes(serializeVariableEnvironment(JSON.parse(JSON.stringify(env)) as VariableEnvironment))).toEqual(['unvalidated-environment']);
    expect(codes(applyEnvironmentStep(JSON.parse(JSON.stringify(env)) as VariableEnvironment, step(w.o1), w.support))).toEqual(['unvalidated-environment']);
  });

  it('refuses manipulated declarations, choices and parents, also with every digest computed again', () => {
    const env = after(w, history(), step(w.o1, { choices: [{ variableId: idOf(w, history(), 1, F1), value: val(2) }] }));
    const steps = (c: { steps: Record<string, unknown>[] }) => c.steps as unknown as { declarations: Record<string, unknown>[]; choices: Record<string, unknown>[]; overlay: Record<string, unknown> }[];
    // The digest alone, changed.
    expect(codes(validateVariableEnvironment({ ...JSON.parse(JSON.stringify(env)), environmentDigest: 'f'.repeat(64) }, w.support))).toEqual(['integrity-mismatch']);
    // A value outside the domain, with the chain made again: refused by the replay.
    expect(codes(validateVariableEnvironment(resealed(env, (c) => { const s = steps(c)[2]; if (s?.choices[0]) s.choices[0]['value'] = val(9); }), w.support))).toEqual(['out-of-domain']);
    // A declaration changed: the choice names a variable that no longer exists.
    expect(codes(validateVariableEnvironment(resealed(env, (c) => { const s = steps(c)[0]; if (s?.declarations[0]) s.declarations[0]['name'] = 'renamed'; }), w.support))).toEqual(['unknown-variable']);
    // Another parent overlay.
    expect(codes(validateVariableEnvironment(resealed(env, (c) => { const s = steps(c)[1]; if (s) s.overlay = point(overlayOn(w.state, { listings: [] })); }), w.support))).toEqual(['overlay-not-child']);
    // The same steps under another history: the ids they cite are of the first history.
    expect(codes(validateVariableEnvironment(resealed(env, (c) => { c.root['historyId'] = 'history-2'; }), w.support))).toEqual(['unknown-variable']);
    // A log that cites no id is another environment, valid with another identity: a recomputed digest gives identity, not sameness.
    const renamed = got(validateVariableEnvironment(resealed(history(), (c) => { c.root['historyId'] = 'history-2'; }), w.support));
    expect(renamed.environmentDigest).not.toBe(history().environmentDigest);
    expect(idOf(w, renamed, 1, F1)).not.toBe(idOf(w, history(), 1, F1));
  });

  it('names other versions as such, and refuses support it was not given', () => {
    const env = JSON.parse(JSON.stringify(history())) as Record<string, unknown>;
    expect(codes(validateVariableEnvironment({ ...env, schema: 'stratovigil.variable-environment/v0.2' }, w.support))).toEqual(['unsupported-version']);
    expect(codes(validateVariableEnvironment({ ...env, contractVersion: '0.2.0' }, w.support))).toEqual(['unsupported-version']);
    expect(codes(validateVariableEnvironment({ ...env, schema: 'other' }, w.support))).toEqual(['malformed']);
    expect(codes(readVariableEnvironment(new TextEncoder().encode('{"schema":'), w.support))).toEqual(['decode']);
    const evidence = run(w, opening(w.o0, 'one', [D(F1, val('red'), { kind: 'evidence', records: ['r1'], assessmentDigest: w.assessment.assessmentDigest })]));
    expect(codes(validateVariableEnvironment(JSON.parse(JSON.stringify(evidence)), { ...w.support, assessment: null }))).toEqual(['support-missing']);
    expect(VARIABLE_ENVIRONMENT_SCHEMA).toBe('stratovigil.variable-environment/v0.1');
  });
});

describe('bounds', () => {
  it('refuses more than the bounded number of steps, requests, declarations, members and correspondence rows', () => {
    const L = VARIABLE_ENVIRONMENT_LIMITS;
    const env = created(w);
    const decls = Array.from({ length: L.maxPerStep + 1 }, (_, i) => D(fact(`f-${String(i)}`), val(i)));
    expect(codes(applyEnvironmentStep(env, opening(w.o0, 'r', decls), w.support))).toEqual(['bounds']);
    expect(got(applyEnvironmentStep(env, opening(w.o0, 'r', decls.slice(0, L.maxPerStep)), w.support)).steps).toHaveLength(1);
    expect(codes(applyEnvironmentStep(env, opening(w.o0, 'r', [A(F1, finite(Array.from({ length: L.maxMembers + 1 }, (_, i) => val(i))))]), w.support))).toEqual(['bounds']);
    let many = env;
    for (let i = 0; i < L.maxRequests; i++) many = got(applyEnvironmentStep(many, opening(w.o0, `r-${String(i)}`), w.support));
    expect(codes(applyEnvironmentStep(many, opening(w.o0, 'one-more'), w.support))).toEqual(['bounds']);
    const stored = JSON.parse(JSON.stringify(many)) as { steps: unknown[] };
    expect(codes(validateVariableEnvironment({ ...stored, steps: Array.from({ length: L.maxSteps + 1 }, () => stored.steps[0]) }, w.support))).toEqual(['bounds']);
    const rows = Array.from({ length: L.maxCorrespondence + 1 }, (_, i) => ({ position: { by: 'name', name: `p${String(i)}` }, entity: { kind: 'unidentified' } }));
    const domain = { kind: 'entities', owner: { subjectKind: 'item', subject: 'a' }, slotClass: 'label', binding: { stateDigest: w.state.stateDigest, overlayDigest: w.o0.overlayDigest, assessmentDigest: w.assessment.assessmentDigest }, correspondence: rows, justification: null, others: 'not-excluded' };
    expect(codes(applyEnvironmentStep(env, opening(w.o0, 'r', [A(F1, domain as never)]), w.support))).toEqual(['bounds']);
  });
});
