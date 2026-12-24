// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a score says (M7b; FR28, FR34, AC14, MC8b). Every group repeats
 * whether the run was anchored and who declares to have written the labels,
 * so that no group can be quoted without them. There is no field for a single
 * score, an average or a ranking. See docs/phase-08/m7b/BENCHMARK_SCORE.md.
 */
import { z } from 'zod';
import { ANCHOR_LIMITS, AnchorProof, GitObjectId } from './benchmark-anchor.js';
import { BENCHMARK_RUN_LIMITS, BenchmarkCommand, BenchmarkEnvironment, BenchmarkImage, GatedScenario, SCENARIO_REASONS } from './benchmark-run.js';
import { SCENARIO_LIMITS } from './benchmark-scenario.js';
import { LabelOrigin } from './label-set.js';
import { BuildIdentity } from './path.js';
import { LocalId, Sha256Hex } from './primitives.js';
import { ExposedOutcome } from './request-classification.js';
import { UncertaintyClass } from './uncertainty.js';

export const SCORE_REPORT_SCHEMA = 'stratovigil.score-report/v0.2';
export const SCORE_STATUSES = ['ANCHORED', 'UNANCHORED, DEVELOPMENT'] as const;
export const LABEL_STANDINGS = ['declared independent, not proven', 'development data, not independent'] as const;

const Standing = { status: z.enum(SCORE_STATUSES), labels: z.enum(LABEL_STANDINGS) };
const Count = z.number().int().min(0).max(SCENARIO_LIMITS.maxScenarios);
const Amount = z.number().min(0).max(Number.MAX_SAFE_INTEGER);
const Ids = z.array(LocalId).max(SCENARIO_LIMITS.maxScenarios);

const Row = z.strictObject({ VALIDATED: Count, CONDITIONAL: Count, REJECTED: Count, UNKNOWN: Count });
const Rate = z
  .strictObject({ numerator: Count, denominator: Count, state: z.enum(['defined', 'not-defined']), scenarios: Ids })
  .refine((r) => r.numerator <= r.denominator && r.scenarios.length === r.numerator && (r.state === 'defined') === r.denominator > 0, 'a rate that does not add up');
const Column = z.strictObject({
  matrix: z.strictObject({ VALIDATED: Row, CONDITIONAL: Row, REJECTED: Row, UNKNOWN: Row }),
  rates: z.strictObject({
    falseReassurance: Rate,
    unjustifiedRefusal: Rate,
    overclaim: Rate,
    unjustifiedPositive: Rate,
    overStrongPositive: Rate,
    underClaimConditional: Rate,
    underClaimUnknown: Rate,
    unknown: Rate,
  }),
});
const Arm = z.strictObject({
  ...Standing,
  exposed: Column,
  engine: Column,
  conditions: z.strictObject({ same: Ids, different: Ids, notCompared: Ids }),
  unknownBy: z.array(z.strictObject({ class: UncertaintyClass, scenarios: Ids })),
});
const Differences = z.array(z.strictObject({ scenarioId: LocalId, sv: ExposedOutcome, b1: ExposedOutcome })).max(SCENARIO_LIMITS.maxScenarios);

export const ScoreReport = z
  .strictObject({
    schema: z.literal(SCORE_REPORT_SCHEMA),
    ...Standing,
    provenance: z.strictObject({
      ...Standing,
      protocolId: LocalId,
      protocolDigest: Sha256Hex,
      scenarioSetDigest: Sha256Hex,
      labelSetDigest: Sha256Hex,
      sealedRunDigest: Sha256Hex,
      gateRecordDigest: Sha256Hex,
      /** What the run concluded, without times and run ids. */
      runSemanticDigest: Sha256Hex,
      author: LabelOrigin,
      reviewer: z.union([LabelOrigin, z.null()]),
      image: BenchmarkImage,
      build: BuildIdentity,
      metricsVersion: z.string().min(1).max(32),
      repetitions: z.number().int().min(BENCHMARK_RUN_LIMITS.minRepetitions).max(BENCHMARK_RUN_LIMITS.maxRepetitions),
      anchor: z.union([z.strictObject({ ledger: AnchorProof.shape.ledger, preRunCommit: GitObjectId, postRunCommit: GitObjectId, remoteTip: GitObjectId, /** Every other name at the top of the ledger's history or in its directory: other runs may be there. */ others: z.array(z.string().min(1).max(4096)).max(ANCHOR_LIMITS.maxObjects) }), z.null()]),
    }),
    summary: z.strictObject({
      ...Standing,
      /** What has to be read before any number. */
      opening: z.array(z.enum(['no-scenario-counted', 'every-exposed-outcome-of-sv-is-unknown', 'every-counted-outcome-of-sv-is-unknown'])),
      total: Count,
      counted: Count,
      provisional: Count,
      notEvaluable: Count,
    }),
    arms: z.strictObject({ sv: Arm, b1: Arm }),
    disagreement: z.strictObject({ ...Standing, exposed: Differences, engine: Differences }),
    /** Every repetition of every scenario: nothing is averaged and nothing is left out. */
    resources: z.strictObject({
      ...Standing,
      environments: z.array(BenchmarkEnvironment).max(BENCHMARK_RUN_LIMITS.maxReasons),
      list: z.array(
        z.strictObject({
          scenarioId: LocalId,
          /** The ingestion that both arms share, or the commands of one arm. */
          part: z.enum(['shared', 'sv', 'b1']),
          repetition: z.number().int().min(1),
          /** The commands that ran. A sum over them is null when one of them has no value. */
          commands: Count,
          wallMs: z.union([Amount, z.null()]),
          processorMicros: z.union([Amount, z.null()]),
          /** The largest of the commands, not their sum. */
          peakMemoryBytes: z.union([Amount, z.null()]),
          outputBytes: z.union([Amount, z.null()]),
        }),
      ),
    }),
    /** Every scenario of the set, whatever its result. */
    scenarios: z.strictObject({
      ...Standing,
      list: z
        .array(
          z.strictObject({
            scenarioId: LocalId,
            state: z.enum(['counted', 'provisional', 'not-evaluable']),
            label: ExposedOutcome,
            dependsOn: z.union([z.string().min(1).max(1024), z.null()]),
            reasons: z.array(z.enum(SCENARIO_REASONS)),
            /** The commands that gave no result, and how each ended. */
            stopped: z.array(z.strictObject({ repetition: z.number().int().min(1), command: BenchmarkCommand, path: z.union([z.string().min(1).max(1024), z.null()]), ending: z.string().min(1).max(64), exitCode: z.union([z.number().int(), z.null()]) })),
            /** Null when the scenario is not evaluable: what it gave then says nothing. */
            arms: GatedScenario.shape.arms,
          }),
        )
        .min(1)
        .max(SCENARIO_LIMITS.maxScenarios),
    }),
  })
  .superRefine((r, ctx) => {
    const issue = (message: string, field: string): void => {
      ctx.addIssue({ code: 'custom', message, path: [field] });
    };
    for (const [name, group] of Object.entries({ provenance: r.provenance, summary: r.summary, sv: r.arms.sv, b1: r.arms.b1, disagreement: r.disagreement, resources: r.resources, scenarios: r.scenarios }))
      if (group.status !== r.status || group.labels !== r.labels) issue('every group has the standing of the report', name);
    if ((r.status === 'ANCHORED') !== (r.provenance.anchor !== null)) issue('an anchored report, and only one, names its anchor', 'provenance');
    if ((r.labels === 'development data, not independent') !== (r.provenance.author === 'project-member')) issue('the standing of the labels follows from their author', 'labels');
    if (r.status !== 'ANCHORED' && r.provenance.author !== 'project-member') issue('only development data are scored without an anchor', 'status');
    const { total, counted, provisional, notEvaluable } = r.summary;
    const count = (state: string): number => r.scenarios.list.filter((s) => s.state === state).length;
    if (total !== r.scenarios.list.length || counted !== count('counted') || provisional !== count('provisional') || notEvaluable !== count('not-evaluable')) issue('the numbers are those of the list', 'summary');
    for (const s of r.scenarios.list) if ((s.state === 'not-evaluable') !== (s.arms === null) || (s.state === 'not-evaluable') !== s.reasons.length > 0) issue('a scenario that is not evaluable, and only one, has reasons and no outcome', 'scenarios');
  });

export type ScoreReport = z.infer<typeof ScoreReport>;
