// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Whether a run can be used at all (M7b, FR34): what the journal says is
 * compared with the plan of the protocol, and every step with the record of
 * its confinement. A record is taken for a step only when it names what the
 * step had to be given and what is in the results now. The presence of a
 * record says nothing. No outcome is read here.
 */
import { stepBefore, type PlannedPass } from './plan.js';
import type { BenchmarkCommand, BenchmarkJournal, BenchmarkProtocol, ConfinedStepRecord, RUN_REASONS } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';

export type RunReasonCode = (typeof RUN_REASONS)[number];
export interface RunReason {
  readonly code: RunReasonCode;
  readonly scenarioId: string | null;
  readonly repetition: number | null;
  readonly command: BenchmarkCommand | null;
}

/** One step as it is found in the results. */
export interface FoundStep {
  /** The record that the journal names, when it is there and is what its name says. */
  readonly record: ConfinedStepRecord | null;
  /** The digest of each input that the step had to be given, by role. */
  readonly inputs: readonly { readonly role: string; readonly sha256: string }[];
  /** What the step left, as the record would say it; null when there is nothing. */
  readonly left: ConfinedStepRecord['outputs'];
}

export type StepEnd = 'result' | 'protocol-defect' | 'aborted' | 'not-run';
/** The exit code of a command that refuses its input. */
const INPUT_REFUSED = 65;
/** How a step ended. A refused input is a defect of what was frozen; any other end without a result is a stop. */
export function endOf(record: ConfinedStepRecord | null): StepEnd {
  if (record === null) return 'not-run';
  if (record.outputs !== null) return 'result';
  return record.ending === 'exited' && record.exitCode === INPUT_REFUSED ? 'protocol-defect' : 'aborted';
}

export const sameValue = (a: unknown, b: unknown): boolean => {
  const [x, y] = [canonicalDigest(a), canonicalDigest(b)];
  return x.ok && y.ok && x.value === y.value;
};

/** Whether the passes and the steps of a journal are those of the plan, in its order. Nothing else can be compared before that. */
export function followsPlan(journal: BenchmarkJournal, plan: readonly PlannedPass[]): boolean {
  const planned = plan.map(({ scenarioId, repetition, steps }) => ({ scenarioId, repetition, steps: steps.map((s) => [s.command, s.path?.name ?? null]) }));
  return sameValue(planned, journal.passes.map(({ scenarioId, repetition, steps }) => ({ scenarioId, repetition, steps: steps.map((s) => [s.command, s.path]) })));
}

function problemsOf(command: BenchmarkCommand, { record, inputs, left }: FoundStep, protocol: BenchmarkProtocol): RunReasonCode[] {
  if (record === null) return ['no-record'];
  const reasons: RunReasonCode[] = [];
  if (!sameValue(record.image, protocol.image)) reasons.push('other-image');
  if (!sameValue([...record.inputs].sort((a, b) => (a.role < b.role ? -1 : 1)), [...inputs].sort((a, b) => (a.role < b.role ? -1 : 1)))) reasons.push('other-input');
  // The engine was lost during the run: there is no result, and the record says no more than this.
  const lost = record.ending === 'lost' && record.outputs === null;
  if (record.profile.command !== command || (!lost && record.profileSha256 !== protocol.confinement.find((c) => c.command === command)?.profileSha256)) reasons.push('other-profile');
  if (!lost && !sameValue(record.build ?? null, protocol.builds.wrapper)) reasons.push('other-build');
  if (!sameValue(record.outputs, left)) reasons.push('other-output');
  return reasons;
}

/** Every reason against the confinement of a run whose journal follows its plan. `found` has the steps of the plan in their order. */
export function confinementProblems(plan: readonly PlannedPass[], found: readonly (readonly FoundStep[])[], protocol: BenchmarkProtocol): RunReason[] {
  return plan.flatMap(({ scenarioId, repetition, steps }, i) =>
    steps.flatMap((step, j) => {
      const at = found[i]?.[j] ?? { record: null, inputs: [], left: null };
      const before = stepBefore(steps, step);
      const blocked = before >= 0 && endOf(found[i]?.[before]?.record ?? null) !== 'result';
      // After a failure a step is not run, and then it leaves nothing.
      const codes = blocked ? (at.record === null && at.left === null ? [] : (['other-plan'] as const)) : problemsOf(step.command, at, protocol);
      return codes.map((code) => ({ code, scenarioId, repetition, command: step.command }));
    }),
  );
}
