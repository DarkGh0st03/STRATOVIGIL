// SPDX-License-Identifier: AGPL-3.0-or-later
/** What the commands of a run used (M7b, FR35), by scenario, arm and repetition. No label is needed for it. */
import type { GateRecord, ScoreReport } from '../domain/index.js';

type Measurement = GateRecord['measurements'][number];
type Part = ScoreReport['resources']['list'][number];

const PARTS: Readonly<Record<Measurement['command'], Part['part']>> = Object.freeze({ ingest: 'shared', 'classify-path': 'sv', verify: 'sv', baseline: 'b1' });

/** Null when there is no value or one is missing: a part of a sum is not the sum. */
function over(values: readonly (number | null)[], combine: (a: number, b: number) => number): number | null {
  const known = values.filter((v) => v !== null);
  return known.length < values.length || known.length === 0 ? null : known.reduce(combine);
}
const sum = (a: number, b: number): number => a + b;
const larger = (a: number, b: number): number => Math.max(a, b);

export function resourcesOf(measurements: readonly Measurement[]): Part[] {
  const groups = new Map<string, Measurement[]>();
  for (const m of measurements) {
    const key = JSON.stringify([m.scenarioId, PARTS[m.command], m.repetition]);
    groups.set(key, [...(groups.get(key) ?? []), m]);
  }
  return [...groups].map(([key, all]) => {
    const [scenarioId, part, repetition] = JSON.parse(key) as [string, Part['part'], number];
    return {
      scenarioId,
      part,
      repetition,
      commands: all.length,
      wallMs: over(all.map((m) => m.wallMs), sum),
      processorMicros: over(all.map(({ resources: r }) => (r === null ? null : r.userMicros + r.systemMicros)), sum),
      peakMemoryBytes: over(all.map((m) => m.resources?.maxRssBytes ?? null), larger),
      outputBytes: over(all.map((m) => m.outputBytes), sum),
    };
  });
}
