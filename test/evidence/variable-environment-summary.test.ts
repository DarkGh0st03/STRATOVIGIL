// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The unresolved information of a variable environment, counted: classes in
 * effect, missing justifications, open choices, unconditioned instances,
 * undetermined evolutions, entity domains without supported coverage, and the
 * subjects that read unknown at the last request. Abstract facts and generic
 * slots only.
 */
import { describe, expect, it } from 'vitest';
import type { VariableDomain } from '../../src/domain/index.js';
import { summarizeVariableEnvironment } from '../../src/evidence/index.js';
import { A, D, U, V, after, codes, envWorld, fact, finite, got, idOf, open, opening, run, step, val } from './environment-world.js';

type Entities = Extract<VariableDomain, { kind: 'entities' }>;
const w = envWorld();
const F = (n: number) => fact(`f-${String(n)}`);

/** An entity domain over the `label` class of `a` in the seed overlay, where `z` has two observed contents. */
const unsettled: Entities = {
  kind: 'entities',
  owner: { subjectKind: 'item', subject: 'a' },
  slotClass: 'label',
  binding: { stateDigest: w.state.stateDigest, overlayDigest: w.o0.overlayDigest, assessmentDigest: w.assessment.assessmentDigest },
  correspondence: [
    { position: { by: 'name', name: 'x' }, entity: { kind: 'entity', id: 'e-x' } },
    { position: { by: 'name', name: 'y' }, entity: { kind: 'entity', id: 'e-y' } },
    { position: { by: 'name', name: 'z' }, entity: { kind: 'entity', id: 'e-z' } },
  ],
  justification: { assumptionId: 'one-entity-per-label' },
  others: 'excluded',
};

describe('the unresolved summary', () => {
  it('counts each kind of unresolved information, and nothing that is resolved', () => {
    const first = run(
      w,
      opening(w.o0, 'one', [
        D(F(1), val(1)),
        A(F(2), finite([val(1), val(2)])),
        A(F(3), finite([val(1), val(2)]), null, null),
        V(F(4), open([val(1), val(2)]), { kind: 'monotone', evolution: { order: 'unsupported', over: 'number' } }),
        A(F(5), unsettled),
        U(F(6)),
      ]),
    );
    const env = after(w, first, step(w.o0, { choices: [{ variableId: idOf(w, first, 1, F(2)), value: val(2) }] }), opening(w.o0, 'two'));
    const s = got(summarizeVariableEnvironment(env, w.support));
    expect(s).toEqual({
      requests: 2,
      variables: 6,
      classesInEffect: { D: 1, A: 2, V: 1, U: 2 },
      missingJustification: 1,
      // f-5 has no choice; f-2 is chosen and f-3 reads as U.
      openChoices: 1,
      // The monotone variable has an instance at each of the two requests, neither conditioned.
      unconditionedInstances: 2,
      undeterminedEvolutions: 1,
      coverageNotEstablished: 1,
      unknownAtLastRequest: { 'not-declared': 2, 'missing-justification': 1 },
    });
    expect(Object.isFrozen(s)).toBe(true);
  });

  it('does not count a replaced choice variable as open', () => {
    const first = run(w, opening(w.o0, 'one', [A(F(2), finite([val(1), val(2)]))]));
    const replaced = after(w, first, opening(w.o0, 'two', [A(F(2), finite([val(1), val(2)]), { variableId: idOf(w, first, 1, F(2)), rule: 'rule-r' })]));
    const chosen = after(w, replaced, step(w.o0, { choices: [{ variableId: idOf(w, replaced, 2, F(2)), value: val(1) }] }));
    expect(got(summarizeVariableEnvironment(replaced, w.support)).openChoices).toBe(1);
    expect(got(summarizeVariableEnvironment(chosen, w.support)).openChoices).toBe(0);
  });

  it('counts nothing in an environment without requests', () => {
    expect(got(summarizeVariableEnvironment(run(w), w.support))).toEqual({
      requests: 0,
      variables: 0,
      classesInEffect: { D: 0, A: 0, V: 0, U: 0 },
      missingJustification: 0,
      openChoices: 0,
      unconditionedInstances: 0,
      undeterminedEvolutions: 0,
      coverageNotEstablished: 0,
      unknownAtLastRequest: {},
    });
  });

  it('refuses an environment it did not validate, and support it did not validate', () => {
    const env = run(w, opening(w.o0, 'one', [D(F(1), val(1))]));
    expect(codes(summarizeVariableEnvironment({ ...env }, w.support))).toEqual(['unvalidated-environment']);
    expect(codes(summarizeVariableEnvironment(env, { ...w.support, state: { ...w.state } }))).toEqual(['unvalidated-support']);
    // Also when nothing in the environment would read the support.
    expect(codes(summarizeVariableEnvironment(run(w), { ...w.support, state: { ...w.state } }))).toEqual(['unvalidated-support']);
    expect(codes(summarizeVariableEnvironment(run(w, opening(w.o0, 'one')), { ...w.support, state: { ...w.state } }))).toEqual(['unvalidated-support']);
  });
});
