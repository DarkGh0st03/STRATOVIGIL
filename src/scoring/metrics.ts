// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The metrics of a benchmark (M7b), as pure functions over what was decided
 * before a label was read. Counts come first. Every rate keeps its numerator,
 * its denominator and the scenarios behind it, an empty denominator defines
 * nothing, and there is no single score and no comparison in words. See
 * docs/phase-08/m7b/BENCHMARK_METRICS.md.
 */
import type { ExposedOutcome, LabelSet, ScenarioLabel, UncertaintyClass } from '../domain/index.js';

export const METRICS_VERSION = '0.2.0';

export const ARMS = ['sv', 'b1'] as const;
export type Arm = (typeof ARMS)[number];
/** What was exposed after verification, and what the engine claimed. */
export const READINGS = ['exposed', 'engine'] as const;
export type Reading = (typeof READINGS)[number];

export interface ArmOutcome {
  readonly exposed: ExposedOutcome;
  readonly engine: ExposedOutcome;
  /** The key a CONDITIONAL exposed outcome depends on, in lower case, when it is one key. */
  readonly dependsOn: string | null;
  /** The classes of what keeps an exposed outcome unknown. */
  readonly unknown: readonly UncertaintyClass[];
}
/** One scenario of the set as the gate decided it. */
export type DecidedScenario =
  | { readonly scenarioId: string; readonly evaluable: true; readonly arms: Readonly<Record<Arm, ArmOutcome>> }
  | { readonly scenarioId: string; readonly evaluable: false; readonly reasons: readonly string[] };

export type JoinIssue = { readonly code: 'label-missing' | 'label-without-scenario' | 'label-twice' | 'scenario-twice'; readonly scenarioId: string };

interface Counted {
  readonly scenarioId: string;
  readonly label: ScenarioLabel;
  readonly arms: Readonly<Record<Arm, ArmOutcome>>;
}
export interface JoinedScenarios {
  /** Evaluable, with a definite label: the only scenarios a metric counts. */
  readonly counted: readonly Counted[];
  /** Evaluable, with a label that is not settled. */
  readonly provisional: readonly Counted[];
  readonly notEvaluable: readonly { readonly scenarioId: string; readonly reasons: readonly string[] }[];
}

const byId = <T extends { readonly scenarioId: string }>(list: readonly T[]): T[] => [...list].sort((a, b) => (a.scenarioId < b.scenarioId ? -1 : 1));
const twice = (ids: readonly string[]): string[] => [...new Set(ids.filter((x, i) => ids.indexOf(x) !== i))];

/** Joins labels to scenarios one to one, also for a scenario that is not evaluable. Anything else is refused, and no metric exists. */
export function joinLabels(scenarios: readonly DecidedScenario[], labels: LabelSet['labels']): { readonly ok: true; readonly value: JoinedScenarios } | { readonly ok: false; readonly issues: readonly JoinIssue[] } {
  const [ids, labelled] = [scenarios.map((s) => s.scenarioId), labels.map((l) => l.scenarioId)];
  const issue = (code: JoinIssue['code']) => (scenarioId: string): JoinIssue => ({ code, scenarioId });
  const issues = [
    ...twice(ids).map(issue('scenario-twice')),
    ...twice(labelled).map(issue('label-twice')),
    ...ids.filter((x) => !labelled.includes(x)).map(issue('label-missing')),
    ...labelled.filter((x) => !ids.includes(x)).map(issue('label-without-scenario')),
  ];
  if (issues.length > 0) return { ok: false, issues };
  const [counted, provisional, notEvaluable]: [Counted[], Counted[], JoinedScenarios['notEvaluable'][number][]] = [[], [], []];
  for (const s of byId(scenarios)) {
    const label = labels.find((l) => l.scenarioId === s.scenarioId);
    if (!s.evaluable) notEvaluable.push({ scenarioId: s.scenarioId, reasons: s.reasons });
    else if (label !== undefined) (label.provisional ? provisional : counted).push({ scenarioId: s.scenarioId, label, arms: s.arms });
  }
  return { ok: true, value: { counted, provisional, notEvaluable } };
}

export const OUTCOMES = ['VALIDATED', 'CONDITIONAL', 'REJECTED', 'UNKNOWN'] as const satisfies readonly ExposedOutcome[];
/** Rows are labels, columns are outcomes. */
export type ConfusionMatrix = Readonly<Record<ExposedOutcome, Readonly<Record<ExposedOutcome, number>>>>;

export interface Rate {
  readonly numerator: number;
  readonly denominator: number;
  /** `not-defined` when nothing could have been counted: it is neither 0 nor 1. */
  readonly state: 'defined' | 'not-defined';
  /** The scenarios of the numerator. */
  readonly scenarios: readonly string[];
}

type Pair = readonly [label: ExposedOutcome, outcome: ExposedOutcome];
interface Definition {
  /** The labels under which the event is possible: the denominator. */
  readonly labels: readonly ExposedOutcome[];
  readonly outcomes: readonly ExposedOutcome[];
}
const DEFINITE = ['VALIDATED', 'CONDITIONAL', 'REJECTED'] as const;
/** Every event in which an outcome is not the label. Each cell off the diagonal is in exactly one of the first seven. */
export const EVENTS = Object.freeze({
  /** The path is said not to hold, and the label says it does, always or under a condition. */
  falseReassurance: { labels: ['VALIDATED', 'CONDITIONAL'], outcomes: ['REJECTED'] },
  unjustifiedRefusal: { labels: ['UNKNOWN'], outcomes: ['REJECTED'] },
  overclaim: { labels: ['REJECTED'], outcomes: ['VALIDATED', 'CONDITIONAL'] },
  unjustifiedPositive: { labels: ['UNKNOWN'], outcomes: ['VALIDATED', 'CONDITIONAL'] },
  overStrongPositive: { labels: ['CONDITIONAL'], outcomes: ['VALIDATED'] },
  underClaimConditional: { labels: ['VALIDATED'], outcomes: ['CONDITIONAL'] },
  underClaimUnknown: { labels: DEFINITE, outcomes: ['UNKNOWN'] },
  /** Over every counted scenario, whatever its label. */
  unknown: { labels: [...DEFINITE, 'UNKNOWN'], outcomes: ['UNKNOWN'] },
} as const satisfies Readonly<Record<string, Definition>>);
export type EventName = keyof typeof EVENTS;

/** An outcome as a method that only raises findings would say it. It loses what a condition is and what is unknown, and serves only a comparison with such a method. */
export const flagged = (outcome: ExposedOutcome): boolean => outcome === 'VALIDATED' || outcome === 'CONDITIONAL';

const includes = (list: readonly ExposedOutcome[], x: ExposedOutcome): boolean => list.includes(x);

export interface Column {
  readonly matrix: ConfusionMatrix;
  readonly rates: Readonly<Record<EventName, Rate>>;
}

function columnOf(pairs: readonly (readonly [scenarioId: string, pair: Pair])[]): Column {
  const row = (label: ExposedOutcome): Record<ExposedOutcome, number> => {
    const count = (outcome: ExposedOutcome): number => pairs.filter(([, [l, o]]) => l === label && o === outcome).length;
    return { VALIDATED: count('VALIDATED'), CONDITIONAL: count('CONDITIONAL'), REJECTED: count('REJECTED'), UNKNOWN: count('UNKNOWN') };
  };
  const rate = ({ labels, outcomes }: Definition): Rate => {
    const possible = pairs.filter(([, [label]]) => includes(labels, label));
    const scenarios = possible.filter(([, [, outcome]]) => includes(outcomes, outcome)).map(([id]) => id);
    return { numerator: scenarios.length, denominator: possible.length, state: possible.length === 0 ? 'not-defined' : 'defined', scenarios };
  };
  return {
    matrix: { VALIDATED: row('VALIDATED'), CONDITIONAL: row('CONDITIONAL'), REJECTED: row('REJECTED'), UNKNOWN: row('UNKNOWN') },
    rates: {
      falseReassurance: rate(EVENTS.falseReassurance),
      unjustifiedRefusal: rate(EVENTS.unjustifiedRefusal),
      overclaim: rate(EVENTS.overclaim),
      unjustifiedPositive: rate(EVENTS.unjustifiedPositive),
      overStrongPositive: rate(EVENTS.overStrongPositive),
      underClaimConditional: rate(EVENTS.underClaimConditional),
      underClaimUnknown: rate(EVENTS.underClaimUnknown),
      unknown: rate(EVENTS.unknown),
    },
  };
}

export interface ArmMetrics extends Readonly<Record<Reading, Column>> {
  /** Label and exposed outcome are both CONDITIONAL, which is one cell of the matrix: whether they name the same key. */
  readonly conditions: { readonly same: readonly string[]; readonly different: readonly string[]; readonly notCompared: readonly string[] };
  /** Counted scenarios with an exposed UNKNOWN, by the class of what is missing. One scenario may be in several. */
  readonly unknownBy: readonly { readonly class: UncertaintyClass; readonly scenarios: readonly string[] }[];
}

function armOf(counted: readonly Counted[], arm: Arm): ArmMetrics {
  const column = (reading: Reading): Column => columnOf(counted.map((c) => [c.scenarioId, [c.label.label, c.arms[arm][reading]]]));
  const both = counted.filter((c) => c.label.label === 'CONDITIONAL' && c.arms[arm].exposed === 'CONDITIONAL');
  const compared = both.filter((c) => c.label.dependsOn !== null && c.arms[arm].dependsOn !== null);
  const ids = (list: readonly Counted[]): string[] => list.map((c) => c.scenarioId);
  const unknown = counted.filter((c) => c.arms[arm].exposed === 'UNKNOWN');
  const classes = [...new Set(unknown.flatMap((c) => c.arms[arm].unknown))].sort();
  return {
    exposed: column('exposed'),
    engine: column('engine'),
    conditions: {
      same: ids(compared.filter((c) => c.label.dependsOn === c.arms[arm].dependsOn)),
      different: ids(compared.filter((c) => c.label.dependsOn !== c.arms[arm].dependsOn)),
      notCompared: ids(both.filter((c) => !compared.includes(c))),
    },
    unknownBy: classes.map((name) => ({ class: name, scenarios: ids(unknown.filter((c) => c.arms[arm].unknown.includes(name))) })),
  };
}

export interface Metrics {
  readonly version: string;
  /** The numbers of scenarios: `counted`, `provisional` and `notEvaluable` make `total`. */
  readonly scenarios: { readonly total: number; readonly counted: number; readonly provisional: number; readonly notEvaluable: number };
  /** What a reader has to know before any number. */
  readonly opening: readonly ('no-scenario-counted' | 'every-exposed-outcome-of-sv-is-unknown' | 'every-counted-outcome-of-sv-is-unknown')[];
  readonly arms: Readonly<Record<Arm, ArmMetrics>>;
  /** Evaluable scenarios in which the two arms differ, whatever the label, the provisional ones included. */
  readonly disagreement: Readonly<Record<Reading, readonly { readonly scenarioId: string; readonly sv: ExposedOutcome; readonly b1: ExposedOutcome }[]>>;
  readonly provisional: readonly { readonly scenarioId: string; readonly label: ExposedOutcome; readonly sv: ExposedOutcome; readonly b1: ExposedOutcome }[];
  readonly notEvaluable: JoinedScenarios['notEvaluable'];
}

export function metricsOf(joined: JoinedScenarios): Metrics {
  const { counted, provisional, notEvaluable } = joined;
  const evaluable = byId([...counted, ...provisional]);
  const disagreement = (reading: Reading): Metrics['disagreement'][Reading] =>
    evaluable.map(({ scenarioId, arms }) => ({ scenarioId, sv: arms.sv[reading], b1: arms.b1[reading] })).filter((d) => d.sv !== d.b1);
  const opening: Metrics['opening'][number][] = [];
  if (counted.length === 0) opening.push('no-scenario-counted');
  const undecided = (list: typeof counted): boolean => list.length > 0 && list.every((c) => c.arms.sv.exposed === 'UNKNOWN');
  if (undecided(evaluable)) opening.push('every-exposed-outcome-of-sv-is-unknown');
  // A scenario with a provisional label may be decided, but no number is about it.
  else if (undecided(counted)) opening.push('every-counted-outcome-of-sv-is-unknown');
  return {
    version: METRICS_VERSION,
    scenarios: { total: evaluable.length + notEvaluable.length, counted: counted.length, provisional: provisional.length, notEvaluable: notEvaluable.length },
    opening,
    arms: { sv: armOf(counted, 'sv'), b1: armOf(counted, 'b1') },
    disagreement: { exposed: disagreement('exposed'), engine: disagreement('engine') },
    provisional: provisional.map((c) => ({ scenarioId: c.scenarioId, label: c.label.label, sv: c.arms.sv.exposed, b1: c.arms.b1.exposed })),
    notEvaluable,
  };
}
