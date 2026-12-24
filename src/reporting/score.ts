// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The text form of a score (M7b; FR34, AC14). It only writes out what the
 * report has: numerators and denominators instead of percentages, every
 * scenario, and the standing of run and labels below every title.
 */
import type { ExposedOutcome, ScoreReport } from '../domain/index.js';
import { visible } from './text.js';

type Arm = ScoreReport['arms']['sv'];
type Column = Arm['exposed'];
type Listed = ScoreReport['scenarios']['list'][number];

const OPENING: Readonly<Record<ScoreReport['summary']['opening'][number], string>> = Object.freeze({
  'no-scenario-counted': 'No scenario is counted: nothing below measures anything.',
  'every-exposed-outcome-of-sv-is-unknown': 'Every outcome that the product exposes is UNKNOWN: it decided no scenario.',
  'every-counted-outcome-of-sv-is-unknown': 'Every counted outcome that the product exposes is UNKNOWN: it decided only scenarios that no number is about.',
});
const ARMS = Object.freeze({ sv: 'the product', b1: 'the baseline of isolated steps' });
const EVENTS: Readonly<Record<keyof Column['rates'], string>> = Object.freeze({
  falseReassurance: 'False reassurance',
  unjustifiedRefusal: 'Unjustified refusal',
  overclaim: 'Overclaim',
  unjustifiedPositive: 'Unjustified positive',
  overStrongPositive: 'Over-strong positive',
  underClaimConditional: 'Under-claim, conditional',
  underClaimUnknown: 'Under-claim, unknown',
  unknown: 'UNKNOWN, over all counted',
});
const OUTCOMES = ['VALIDATED', 'CONDITIONAL', 'REJECTED', 'UNKNOWN'] as const satisfies readonly ExposedOutcome[];
/** What holds for every score, whatever its numbers. */
const SCOPE = [
  'The scenarios are synthetic and few. The numbers describe these scenarios only, and nothing is inferred from them about others or about a real account.',
  'The product and the baseline use the same evaluator, so an error of the evaluator is in both. Their comparison concerns only how steps are put together.',
  'Who wrote the labels is a declaration. An anchor shows the content and the order of two commits: not when the run was made, nor that it was the only one.',
];

const list = (ids: readonly string[]): string => (ids.length === 0 ? 'none' : ids.join(', '));

function columnLines(title: string, { matrix, rates }: Column): string[] {
  const cell = (value: string | number): string => String(value).padStart(13);
  return [
    title,
    `${'label'.padEnd(13)}${OUTCOMES.map(cell).join('')}`,
    ...OUTCOMES.map((label) => `${label.padEnd(13)}${OUTCOMES.map((o) => cell(matrix[label][o])).join('')}`),
    ...(Object.keys(EVENTS) as (keyof typeof EVENTS)[]).map((name) => {
      const { state, numerator, denominator, scenarios } = rates[name];
      return `- ${EVENTS[name]}: ${state === 'not-defined' ? 'not defined' : `${String(numerator)} of ${String(denominator)}${numerator === 0 ? '' : ` (${list(scenarios)})`}`}`;
    }),
  ];
}

const armLines = (arm: Arm): string[] => [
  ...columnLines('Outcome after verification, by label:', arm.exposed),
  '',
  ...columnLines('Claim of the engine, by label:', arm.engine),
  '',
  `CONDITIONAL in both, same key: ${list(arm.conditions.same)}`,
  `CONDITIONAL in both, other key: ${list(arm.conditions.different)}`,
  `CONDITIONAL in both, keys not compared: ${list(arm.conditions.notCompared)}`,
  ...arm.unknownBy.map((u) => `UNKNOWN because of ${u.class}: ${list(u.scenarios)}`),
];

function outcomeOf({ exposed, engine, dependsOn, unknown }: NonNullable<Listed['arms']>['sv']): string {
  const why = [...(dependsOn === null ? [] : [`depends on ${dependsOn}`]), ...(unknown.length === 0 ? [] : [`because of ${unknown.join(', ')}`]), ...(engine === exposed ? [] : [`the engine claimed ${engine}`])];
  return `${exposed}${why.length === 0 ? '' : ` (${why.join('; ')})`}`;
}
const stopLine = ({ repetition, command, path, ending, exitCode }: Listed['stopped'][number]): string => `  no result: ${command}${path === null ? '' : ` of ${path}`}, repetition ${String(repetition)}, ${ending}${exitCode === null ? '' : ` with exit code ${String(exitCode)}`}`;
const scenarioLines = (s: Listed): string[] => [
  `- ${s.scenarioId}: ${s.state}${s.reasons.length === 0 ? '' : `, ${s.reasons.join(', ')}`}`,
  `  label: ${s.label}${s.dependsOn === null ? '' : ` (depends on ${s.dependsOn})`}`,
  ...s.stopped.map(stopLine),
  ...(s.arms === null ? [] : [`  product: ${outcomeOf(s.arms.sv)}`, `  baseline: ${outcomeOf(s.arms.b1)}`]),
];

const PARTS = Object.freeze({ shared: 'ingestion, for both', sv: 'product', b1: 'baseline' });
/** One line for each scenario and part, with the value of every repetition. */
function resourceLines({ environments, list: rows }: ScoreReport['resources']): string[] {
  const lines = new Map<string, typeof rows>();
  for (const row of rows) {
    const key = `${row.scenarioId}, ${PARTS[row.part]}`;
    lines.set(key, [...(lines.get(key) ?? []), row]);
  }
  const values = (all: typeof rows, of: (r: (typeof rows)[number]) => number | null, unit: string, by: number): string => `${all.map((r) => { const v = of(r); return v === null ? 'not measured' : (v / by).toFixed(1); }).join(', ')} ${unit}`;
  return [
    'One value for each repetition. Wall time is that of the wrapper, with the start of the container. Processor time and peak memory are what the measured process reported about itself.',
    ...(environments.length > 1 ? ['The run was made in more than one environment: its times cannot be compared.'] : []),
    ...environments.map((e) => `environment: ${e.cpu}, ${String(e.cpus)} processors, ${(e.memoryBytes / 2 ** 30).toFixed(1)} GiB, ${e.platform}; engine ${e.engine} on ${e.operatingSystem}, kernel ${e.kernel}, cgroup ${e.cgroupVersion}`),
    ...[...lines].map(([key, all]) => `- ${key}: wall ${values(all, (r) => r.wallMs, 's', 1000)}; processor ${values(all, (r) => r.processorMicros, 's', 1e6)}; peak ${values(all, (r) => r.peakMemoryBytes, 'MiB', 2 ** 20)}; output ${values(all, (r) => r.outputBytes, 'KiB', 1024)}`),
  ];
}

export function renderScore(r: ScoreReport): string {
  const { provenance: p, summary: s, disagreement: d } = r;
  const differ = (title: string, rows: typeof d.exposed): string[] => [title, ...(rows.length === 0 ? ['none'] : rows.map((x) => `- ${x.scenarioId}: product ${x.sv}, baseline ${x.b1}`))];
  const section = (title: string, lines: readonly string[]): string[] => ['', title, '-'.repeat(title.length), `[${r.status}; labels: ${r.labels}]`, '', ...lines];
  const title = 'Score of a benchmark run';
  return `${[
    title,
    '='.repeat(title.length),
    ...section('Before the numbers', [
      ...s.opening.map((o) => OPENING[o]),
      `Scenarios: ${String(s.total)}, of which ${String(s.counted)} counted, ${String(s.provisional)} with a label that is not settled, ${String(s.notEvaluable)} not evaluable.`,
      ...SCOPE,
    ]),
    ...section(`Results of ${ARMS.sv}`, armLines(r.arms.sv)),
    ...section(`Results of ${ARMS.b1}`, armLines(r.arms.b1)),
    ...section('Where the two differ', [...differ('After verification:', d.exposed), ...differ('As claimed:', d.engine)]),
    ...section('Every scenario', r.scenarios.list.flatMap(scenarioLines)),
    ...section('What it took', resourceLines(r.resources)),
    ...section('What was scored', [
      `protocol: ${p.protocolId} (${p.protocolDigest})`,
      `scenario set: ${p.scenarioSetDigest}`,
      `label set: ${p.labelSetDigest}`,
      `labels written by: ${p.author}; read by: ${p.reviewer ?? 'nobody else'} (as declared)`,
      `sealed run: ${p.sealedRunDigest}`,
      `gate record: ${p.gateRecordDigest}`,
      `conclusions of the run: ${p.runSemanticDigest}`,
      `repetitions: ${String(p.repetitions)}; metrics: ${p.metricsVersion}`,
      ...(p.anchor === null ? ['anchor: none'] : [`anchor: ${p.anchor.ledger}, before the run ${p.anchor.preRunCommit}, after it ${p.anchor.postRunCommit}, tip ${p.anchor.remoteTip}`, `also in the ledger's history, not read: ${list(p.anchor.others)}`]),
    ]),
  ]
    .map(visible)
    .join('\n')}\n`;
}
