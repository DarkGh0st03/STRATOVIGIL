// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The metrics of a benchmark (M7b) against a second calculation. The
 * scenarios are invented and their labels are drawn at random: nothing here
 * says anything about the product.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { ExposedOutcome, ScenarioLabel } from '../../src/domain/index.js';
import { ARMS, EVENTS, OUTCOMES, READINGS, flagged, joinLabels, metricsOf, type ArmOutcome, type DecidedScenario, type EventName, type Metrics } from '../../src/scoring/index.js';

const arm = (exposed: ExposedOutcome, over: Partial<ArmOutcome> = {}): ArmOutcome => ({ exposed, engine: exposed, dependsOn: exposed === 'CONDITIONAL' ? 'aws:x' : null, unknown: exposed === 'UNKNOWN' ? ['context-gap'] : [], ...over });
const labelOf = (scenarioId: string, label: ExposedOutcome, over: Partial<ScenarioLabel> = {}): ScenarioLabel => ({ scenarioId, label, provisional: false, dependsOn: label === 'CONDITIONAL' ? 'aws:x' : null, rationaleSha256: 'a'.repeat(64), sources: [], assumptions: [], ...over });
const measured = (scenarios: readonly DecidedScenario[], labels: readonly ScenarioLabel[]): Metrics => {
  const joined = joinLabels(scenarios, [...labels]);
  if (!joined.ok) throw new Error(JSON.stringify(joined.issues));
  return metricsOf(joined.value);
};

interface Case {
  readonly scenario: DecidedScenario;
  readonly label: ScenarioLabel;
}
const outcome = fc.constantFrom(...OUTCOMES);
const armed = fc.record({ exposed: outcome, engine: outcome, dependsOn: fc.constantFrom(null, 'aws:x', 'aws:y'), unknown: fc.subarray(['context-gap', 'incomplete-evidence'] as const) });
const cases: fc.Arbitrary<Case[]> = fc
  .array(fc.record({ sv: armed, b1: armed, label: outcome, key: fc.constantFrom(null, 'aws:x', 'aws:y'), provisional: fc.boolean(), evaluable: fc.boolean() }), { maxLength: 24 })
  .map((list) =>
    list.map((c, i): Case => {
      const scenarioId = `s${String(100 + i)}`;
      return { scenario: c.evaluable ? { scenarioId, evaluable: true, arms: { sv: c.sv, b1: c.b1 } } : { scenarioId, evaluable: false, reasons: ['aborted'] }, label: labelOf(scenarioId, c.label, { provisional: c.provisional, dependsOn: c.label === 'CONDITIONAL' ? c.key : null }) };
    }),
  );
/** The events as sentences about one pair, written apart from the table of the module. */
const EVENT: Readonly<Record<EventName, (label: ExposedOutcome, outcome: ExposedOutcome) => boolean>> = {
  falseReassurance: (l, o) => o === 'REJECTED' && (l === 'VALIDATED' || l === 'CONDITIONAL'),
  unjustifiedRefusal: (l, o) => o === 'REJECTED' && l === 'UNKNOWN',
  overclaim: (l, o) => l === 'REJECTED' && (o === 'VALIDATED' || o === 'CONDITIONAL'),
  unjustifiedPositive: (l, o) => l === 'UNKNOWN' && (o === 'VALIDATED' || o === 'CONDITIONAL'),
  overStrongPositive: (l, o) => l === 'CONDITIONAL' && o === 'VALIDATED',
  underClaimConditional: (l, o) => l === 'VALIDATED' && o === 'CONDITIONAL',
  underClaimUnknown: (l, o) => l !== 'UNKNOWN' && o === 'UNKNOWN',
  unknown: (_, o) => o === 'UNKNOWN',
};
const NAMES = Object.keys(EVENT) as EventName[];

describe('the matrix and the rates', () => {
  it('put each of the 16 pairs in its cell and in its events', () => {
    let off = 0;
    for (const label of OUTCOMES)
      for (const o of OUTCOMES) {
        const m = measured([{ scenarioId: 'a', evaluable: true, arms: { sv: arm(o), b1: arm('UNKNOWN') } }], [labelOf('a', label)]);
        const { matrix, rates } = m.arms.sv.exposed;
        for (const l of OUTCOMES) for (const x of OUTCOMES) expect([label, o, l, x, matrix[l][x]]).toEqual([label, o, l, x, l === label && x === o ? 1 : 0]);
        for (const name of NAMES) expect([name, label, o, rates[name].numerator, rates[name].scenarios]).toEqual([name, label, o, EVENT[name](label, o) ? 1 : 0, EVENT[name](label, o) ? ['a'] : []]);
        const events = NAMES.filter((n) => n !== 'unknown' && rates[n].numerator === 1);
        expect([label, o, events.length]).toEqual([label, o, label === o ? 0 : 1]);
        off += events.length;
      }
    expect(off).toBe(12);
    expect(Object.keys(EVENTS).sort()).toEqual([...NAMES].sort());
  });

  it('are those of a second calculation, for each arm and each reading', () => {
    fc.assert(
      fc.property(cases, (list) => {
        const m = measured(list.map((c) => c.scenario), list.map((c) => c.label));
        const counted = list.flatMap((c) => (c.scenario.evaluable && !c.label.provisional ? [{ id: c.scenario.scenarioId, label: c.label.label, arms: c.scenario.arms }] : []));
        for (const a of ARMS)
          for (const r of READINGS) {
            const { matrix, rates } = m.arms[a][r];
            for (const l of OUTCOMES) for (const o of OUTCOMES) expect(matrix[l][o]).toBe(counted.filter((c) => c.label === l && c.arms[a][r] === o).length);
            for (const name of NAMES) {
              const possible = counted.filter((c) => OUTCOMES.some((o) => EVENT[name](c.label, o)));
              const happened = possible.filter((c) => EVENT[name](c.label, c.arms[a][r]));
              expect(rates[name]).toEqual({ numerator: happened.length, denominator: possible.length, state: possible.length === 0 ? 'not-defined' : 'defined', scenarios: happened.map((c) => c.id) });
            }
          }
      }),
    );
  });

  it('account for every scenario, and do not depend on their order', () => {
    fc.assert(
      fc.property(cases.chain((l) => fc.tuple(fc.constant(l), fc.shuffledSubarray(l, { minLength: l.length, maxLength: l.length }), fc.shuffledSubarray(l, { minLength: l.length, maxLength: l.length }))), ([list, a, b]) => {
        const m = measured(list.map((c) => c.scenario), list.map((c) => c.label));
        const sum = OUTCOMES.flatMap((l) => OUTCOMES.map((o) => m.arms.sv.exposed.matrix[l][o])).reduce((x, y) => x + y, 0);
        expect([sum, sum + m.provisional.length + m.notEvaluable.length, m.scenarios.counted + m.scenarios.provisional + m.scenarios.notEvaluable]).toEqual([m.scenarios.counted, list.length, m.scenarios.total]);
        expect(measured(a.map((c) => c.scenario), b.map((c) => c.label))).toEqual(m);
      }),
    );
  });

  it('are not defined where nothing could be counted', () => {
    const only = measured([{ scenarioId: 'a', evaluable: true, arms: { sv: arm('REJECTED'), b1: arm('REJECTED') } }], [labelOf('a', 'REJECTED')]).arms.sv.exposed.rates;
    expect(NAMES.filter((n) => only[n].state === 'defined').sort()).toEqual(['overclaim', 'underClaimUnknown', 'unknown']);
    const none = measured([{ scenarioId: 'a', evaluable: false, reasons: ['aborted'] }], [labelOf('a', 'VALIDATED')]);
    for (const a of ARMS) for (const r of READINGS) for (const n of NAMES) expect(none.arms[a][r].rates[n]).toEqual({ numerator: 0, denominator: 0, state: 'not-defined', scenarios: [] });
    expect(none.opening).toEqual(['no-scenario-counted']);
  });

  it('read what was exposed apart from what the engine claimed', () => {
    const m = measured([{ scenarioId: 'a', evaluable: true, arms: { sv: arm('REJECTED', { engine: 'VALIDATED' }), b1: arm('VALIDATED', { engine: 'REJECTED' }) } }], [labelOf('a', 'VALIDATED')]);
    expect(ARMS.map((a) => READINGS.map((r) => m.arms[a][r].rates.falseReassurance.numerator))).toEqual([[1, 0], [0, 1]]);
    expect(m.disagreement).toEqual({ exposed: [{ scenarioId: 'a', sv: 'REJECTED', b1: 'VALIDATED' }], engine: [{ scenarioId: 'a', sv: 'VALIDATED', b1: 'REJECTED' }] });
  });
});

describe('what is told beside the rates', () => {
  it('opens with a run in which nothing was concluded', () => {
    const one = (id: string, sv: ExposedOutcome): DecidedScenario => ({ scenarioId: id, evaluable: true, arms: { sv: arm(sv, { engine: 'VALIDATED' }), b1: arm('VALIDATED') } });
    const labels = [labelOf('a', 'VALIDATED'), labelOf('b', 'UNKNOWN', { provisional: true })];
    expect(measured([one('a', 'UNKNOWN'), one('b', 'UNKNOWN')], labels).opening).toEqual(['every-exposed-outcome-of-sv-is-unknown']);
    expect(measured([one('a', 'UNKNOWN'), one('b', 'REJECTED')], labels).opening).toEqual(['every-counted-outcome-of-sv-is-unknown']);
    expect(measured([one('a', 'REJECTED'), one('b', 'UNKNOWN')], labels).opening).toEqual([]);
    expect(measured([one('b', 'UNKNOWN')], labels.slice(1)).opening).toEqual(['no-scenario-counted', 'every-exposed-outcome-of-sv-is-unknown']);
  });

  it('lists a label that is not settled, and counts it nowhere', () => {
    const m = measured([{ scenarioId: 'a', evaluable: true, arms: { sv: arm('REJECTED'), b1: arm('VALIDATED') } }], [labelOf('a', 'VALIDATED', { provisional: true })]);
    expect(m.provisional).toEqual([{ scenarioId: 'a', label: 'VALIDATED', sv: 'REJECTED', b1: 'VALIDATED' }]);
    expect(m.arms.sv.exposed.rates.falseReassurance.state).toBe('not-defined');
    expect(m.disagreement.exposed).toHaveLength(1);
  });

  it('says whether two conditions are the same one', () => {
    const one = (id: string, dependsOn: string | null): DecidedScenario => ({ scenarioId: id, evaluable: true, arms: { sv: arm('CONDITIONAL', { dependsOn }), b1: arm('VALIDATED') } });
    const m = measured([one('a', 'aws:x'), one('b', 'aws:y'), one('c', 'aws:x'), one('d', null), one('e', 'aws:x')], [labelOf('a', 'CONDITIONAL'), labelOf('b', 'CONDITIONAL'), labelOf('c', 'CONDITIONAL', { dependsOn: null }), labelOf('d', 'CONDITIONAL'), labelOf('e', 'VALIDATED')]);
    expect(m.arms.sv.conditions).toEqual({ same: ['a'], different: ['b'], notCompared: ['c', 'd'] });
    expect(m.arms.b1.conditions).toEqual({ same: [], different: [], notCompared: [] });
    expect(m.arms.sv.exposed.matrix.CONDITIONAL.CONDITIONAL).toBe(4);
  });

  it('sorts what is unknown by what is missing', () => {
    const one = (id: string, sv: ArmOutcome): DecidedScenario => ({ scenarioId: id, evaluable: true, arms: { sv, b1: arm('VALIDATED') } });
    const m = measured([one('a', arm('UNKNOWN', { unknown: ['incomplete-evidence', 'context-gap'] })), one('b', arm('UNKNOWN')), one('c', arm('REJECTED', { unknown: ['context-gap'] }))], ['a', 'b', 'c'].map((id) => labelOf(id, 'VALIDATED')));
    expect(m.arms.sv.unknownBy).toEqual([{ class: 'context-gap', scenarios: ['a', 'b'] }, { class: 'incomplete-evidence', scenarios: ['a'] }]);
  });

  it('projects an outcome for a method that only raises findings', () => {
    expect(OUTCOMES.map(flagged)).toEqual([true, true, false, false]);
  });
});

describe('labels and scenarios', () => {
  const one = (scenarioId: string): DecidedScenario => ({ scenarioId, evaluable: false, reasons: ['aborted'] });
  it('go together one to one, or nothing is measured', () => {
    const issues = (s: readonly string[], l: readonly string[]): unknown => {
      const j = joinLabels(s.map(one), l.map((x) => labelOf(x, 'UNKNOWN')));
      return j.ok ? [] : j.issues.map((i) => `${i.code} ${i.scenarioId}`);
    };
    expect(issues(['b', 'a'], ['a', 'b'])).toEqual([]);
    expect(issues(['a', 'b'], ['a'])).toEqual(['label-missing b']);
    expect(issues(['a'], ['a', 'b'])).toEqual(['label-without-scenario b']);
    expect(issues(['a'], ['a', 'a', 'a'])).toEqual(['label-twice a']);
    expect(issues(['a', 'a'], ['a'])).toEqual(['scenario-twice a']);
    expect(issues(['a'], ['b'])).toEqual(['label-missing a', 'label-without-scenario b']);
  });
});
