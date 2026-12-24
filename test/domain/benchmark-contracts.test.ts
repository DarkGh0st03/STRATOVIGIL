// SPDX-License-Identifier: AGPL-3.0-or-later
/** Contracts of a benchmark (M7b, MC8b). Every scenario and every label here is invented. */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { LABEL_SET_SCHEMA, LabelSet, SCENARIO_LIMITS, SCENARIO_SCHEMA, SCENARIO_SET_SCHEMA, Scenario, ScenarioSet, labelFieldIn, outcomeOverPaths, type ExposedOutcome } from '../../src/domain/index.js';

type Json = Record<string, unknown>;
const D = 'a'.repeat(64);
const file = (name: string): Json => ({ name, sha256: D, size: 1 });
const scenario: Json = {
  schema: SCENARIO_SCHEMA,
  scenarioId: 'dummy-1',
  family: 'dummy',
  variant: 'one',
  origin: 'synthetic',
  evidence: { files: [file('fixture/bundle.json'), file('fixture/doc.json')], config: file('ingest-config.json') },
  groups: { files: [file('groups/group-bundle.json')], config: file('group-config.json') },
  paths: [file('paths/1.json'), file('paths/2.json')],
  evidenceProfileDigest: D,
};
const entry = (scenarioId: string): Json => ({ scenarioId, scenarioDigest: D, evidenceProfileDigest: D });
const set: Json = { schema: SCENARIO_SET_SCHEMA, setId: 'dummy', scenarios: [entry('a'), entry('b')] };
const label: Json = { scenarioId: 'a', label: 'CONDITIONAL', provisional: false, dependsOn: 'aws:sourceip', rationaleSha256: D, sources: [{ url: 'https://docs.example.org/x', readAt: '2026-01-01T00:00:00Z' }], assumptions: ['invented'] };
const labels: Json = { schema: LABEL_SET_SCHEMA, nonce: D, scenarioSetDigest: D, author: 'project-member', reviewer: null, labels: [label] };

describe('a scenario', () => {
  it('follows its contract, with or without groups', () => {
    expect(Scenario.safeParse(scenario).success).toBe(true);
    expect(Scenario.safeParse({ ...scenario, groups: null }).success).toBe(true);
    expect(ScenarioSet.safeParse(set).success).toBe(true);
  });

  it('has no place for what a result should be, nor for free text', () => {
    for (const name of ['label', 'expected', 'truth', 'rationale', 'difficulty', 'note', 'description']) {
      expect([name, Scenario.safeParse({ ...scenario, [name]: 'x' }).success, ScenarioSet.safeParse({ ...set, [name]: 'x' }).success]).toEqual([name, false, false]);
      expect(ScenarioSet.safeParse({ ...set, scenarios: [{ ...entry('a'), [name]: 'x' }] }).success).toBe(false);
      expect(Scenario.safeParse({ ...scenario, paths: [{ ...file('1.json'), [name]: 'x' }] }).success).toBe(false);
    }
    expect(Scenario.safeParse({ ...scenario, variant: 'this one holds' }).success).toBe(false);
  });

  it('names its files plainly, sorted and once', () => {
    for (const name of ['/x', '../x', 'a/../x', 'a//x', './x', 'a/', '.hidden', 'a/.git/x', 'a\\x', 'a x', '', 'a\n']) expect([name, Scenario.safeParse({ ...scenario, paths: [file(name)] }).success]).toEqual([name, false]);
    const [one, two] = [file('paths/1.json'), file('paths/2.json')];
    for (const paths of [[], [two, one], [one, one], Array.from({ length: SCENARIO_LIMITS.maxPaths + 1 }, (_, i) => file(`p${String(1000 + i)}`))]) expect(Scenario.safeParse({ ...scenario, paths }).success).toBe(false);
    expect(Scenario.safeParse({ ...scenario, evidence: { files: [file('b'), file('a')], config: file('c') } }).success).toBe(false);
  });

  it('is in its set once, and the set is sorted', () => {
    for (const scenarios of [[], [entry('b'), entry('a')], [entry('a'), entry('a')]]) expect(ScenarioSet.safeParse({ ...set, scenarios }).success).toBe(false);
  });
});

describe('a field that says what a result should be', () => {
  it('is found at any depth, in any case and with any separators', () => {
    for (const name of ['label', 'Label', 'LABELS', 'expected', 'expected_outcome', 'expectedLabel', 'truth', 'ground-truth', 'groundTruth', 'Rationale']) {
      expect(labelFieldIn({ [name]: null })).toBe(`/${name}`);
      expect(labelFieldIn({ a: [1, { b: { [name]: 1 } }] })).toBe(`/a/1/b/${name}`);
    }
    for (const value of [scenario, set, null, 'label', ['label', 'truth'], { a: 'label' }, { labelling: 1, unexpected: 1 }]) expect(labelFieldIn(value)).toBeNull();
  });

  it('is found wherever it is put', () => {
    const place = fc.array(fc.oneof(fc.constantFrom('a', 'b'), fc.nat(2)), { maxLength: 6 });
    fc.assert(
      fc.property(place, fc.constantFrom('label', 'EXPECTED', 'truth', 'rationale'), (at, name) => {
        const value = [...at].reverse().reduce<unknown>((inner, key) => (typeof key === 'number' ? [...Array.from({ length: key }, () => ({ x: 1 })), inner] : { [key]: inner }), { [name]: 1 });
        return labelFieldIn(value) === `/${[...at, name].join('/')}`;
      }),
    );
  });
});

describe('the outcome of a scenario over its paths', () => {
  it('is granted by one path and refuted by all of them', () => {
    const cases: readonly (readonly [readonly ExposedOutcome[], ExposedOutcome])[] = [
      [['REJECTED', 'VALIDATED', 'UNKNOWN'], 'VALIDATED'],
      [['REJECTED', 'CONDITIONAL', 'VALIDATED'], 'VALIDATED'],
      [['REJECTED', 'CONDITIONAL', 'UNKNOWN'], 'CONDITIONAL'],
      [['REJECTED', 'UNKNOWN'], 'UNKNOWN'],
      [['REJECTED', 'REJECTED'], 'REJECTED'],
      [['UNKNOWN'], 'UNKNOWN'],
      [[], 'UNKNOWN'],
    ];
    for (const [paths, expected] of cases) expect([paths, outcomeOverPaths(paths)]).toEqual([paths, expected]);
  });
});

describe('a label set', () => {
  it('follows its contract', () => {
    expect(LabelSet.safeParse(labels).success).toBe(true);
  });

  it('is refused without its nonce, its author or the set it is about', () => {
    for (const name of ['nonce', 'author', 'reviewer', 'scenarioSetDigest', 'labels']) expect([name, LabelSet.safeParse(Object.fromEntries(Object.entries(labels).filter(([k]) => k !== name))).success]).toEqual([name, false]);
    for (const over of [{ nonce: '' }, { nonce: 'ab' }, { author: 'independent' }, { labels: [] }, { independence: true }]) expect(LabelSet.safeParse({ ...labels, ...over }).success).toBe(false);
  });

  it('has labels of the model only, and a key only for a condition', () => {
    for (const over of [{ label: 'INPUT_ERROR' }, { label: 'validated' }, { label: 'VALIDATED' }, { dependsOn: 'aws:SourceIp' }, { provisional: undefined }, { sources: [{ url: 'http://docs.example.org', readAt: '2026-01-01T00:00:00Z' }] }]) expect(LabelSet.safeParse({ ...labels, labels: [{ ...label, ...over }] }).success).toBe(false);
    for (const over of [{ dependsOn: null }, { label: 'VALIDATED', dependsOn: null }]) expect(LabelSet.safeParse({ ...labels, labels: [{ ...label, ...over }] }).success).toBe(true);
  });
});
