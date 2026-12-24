// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The order of a benchmark run (M7b, FR35): a function of the scenario set
 * and of the number of repetitions, so that whoever checks a run makes it
 * again and compares. All scenarios are run once before any is run again, and
 * the arm that goes first changes with every repetition, so that a warm cache
 * or a busy hour does not favour one.
 */
import type { BenchmarkCommand } from '../domain/index.js';

export interface PlannedStep {
  readonly command: BenchmarkCommand;
  /** The path file, with its place among those of the scenario; null for the step that all paths share. */
  readonly path: { readonly name: string; readonly index: number } | null;
}
export interface PlannedPass {
  readonly scenarioId: string;
  /** From 0, in the order of the set. */
  readonly scenario: number;
  readonly repetition: number;
  readonly steps: readonly PlannedStep[];
}

const FIRST_SV = ['classify-path', 'verify', 'baseline'] as const;
const FIRST_B1 = ['baseline', 'classify-path', 'verify'] as const;
/** The command whose output a command needs. */
export const NEEDS: Readonly<Record<BenchmarkCommand, BenchmarkCommand | null>> = Object.freeze({ ingest: null, 'classify-path': 'ingest', verify: 'classify-path', baseline: 'ingest' });

export function planOf(scenarios: readonly { readonly scenarioId: string; readonly paths: readonly string[] }[], repetitions: number): PlannedPass[] {
  return Array.from({ length: repetitions }, (_, i) => i + 1).flatMap((repetition) =>
    scenarios.map(({ scenarioId, paths }, scenario) => ({
      scenarioId,
      scenario,
      repetition,
      steps: [{ command: 'ingest' as const, path: null }, ...paths.flatMap((name, index) => (repetition % 2 === 1 ? FIRST_SV : FIRST_B1).map((command) => ({ command, path: { name, index } })))],
    })),
  );
}

/** Where a pass or a step leaves its output, below the directory of the results. */
export const placeOfPass = (p: Pick<PlannedPass, 'scenario' | 'repetition'>): string => `passes/${String(p.scenario + 1).padStart(3, '0')}/${String(p.repetition)}`;
export const placeOfStep = (p: Pick<PlannedPass, 'scenario' | 'repetition'>, { command, path }: PlannedStep): string => `${placeOfPass(p)}/${path === null ? '' : `${String(path.index + 1).padStart(2, '0')}-`}${command}`;

/** The step of the same pass whose output a step is given. */
export const stepBefore = (steps: readonly PlannedStep[], step: PlannedStep): number => {
  const needed = NEEDS[step.command];
  return needed === null ? -1 : steps.findIndex((s) => s.command === needed && (s.path === null || s.path.index === step.path?.index));
};
