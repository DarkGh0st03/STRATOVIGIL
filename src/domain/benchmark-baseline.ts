// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The result of the baseline of isolated steps (M7b): what a declared path
 * gets when each of its requests is asked on its own, on the initial
 * snapshot, and the answers are only counted together. It exists to be
 * compared with the classification of the whole path. See
 * docs/phase-08/m7b/ISOLATED_STEP_BASELINE.md.
 *
 * The file names codes, digests and identifiers of the path. It repeats no
 * value of a condition, of the declared context or of a parameter.
 */
import { z } from 'zod';
import { LocalId, NameValue, Sha256Hex } from './primitives.js';
import { ClassificationReason, ExposedOutcome } from './request-classification.js';
import { BuildIdentity } from './path.js';

export const BASELINE_RESULT_SCHEMA = 'stratovigil.baseline-result/v0.1';
export const BASELINE_LIMITS = Object.freeze({ maxSteps: 2000, maxReasons: 256 });

/**
 * The outcome of a path from the outcomes of its steps, without any order
 * among them: one denied step refutes it, then one unknown step leaves it
 * unknown, then one conditional step makes it conditional.
 */
export function isolatedOutcome(steps: readonly ExposedOutcome[]): ExposedOutcome {
  for (const outcome of ['REJECTED', 'UNKNOWN', 'CONDITIONAL'] as const) if (steps.includes(outcome)) return outcome;
  return steps.length === 0 ? 'UNKNOWN' : 'VALIDATED';
}

export const BaselineReason = ClassificationReason.pick({ code: true, stage: true });

export const BaselineStep = z
  .strictObject({
    /** From 1, in the order of the path; the requests for what a step needs beside its action come after it, each with a place of its own. */
    position: z.number().int().min(1).max(BASELINE_LIMITS.maxSteps),
    /** Null when the candidate has more transitions than the path has steps. */
    stepId: z.union([LocalId, z.null()]),
    requestDigest: z.union([Sha256Hex, z.null()]),
    /** The snapshot the request was asked on; null when it was not asked. */
    snapshotDigest: z.union([Sha256Hex, z.null()]),
    /** The snapshot asked is the initial one with the identity of the session that asks, and nothing else. */
    sessionAdded: z.boolean(),
    engineOutcome: ExposedOutcome,
    classificationDigest: z.union([Sha256Hex, z.null()]),
    /** Null when there was no claim to verify. */
    verificationStatus: z.union([z.enum(['VERIFIED', 'FAILED', 'INCONCLUSIVE']), z.null()]),
    outcome: ExposedOutcome,
    dependsOn: z.union([z.string().min(1).max(1024), z.null()]),
    reasons: z.array(BaselineReason).max(BASELINE_LIMITS.maxReasons),
  })
  .superRefine((s, ctx) => {
    const issue = (message: string, field: string): void => {
      ctx.addIssue({ code: 'custom', message, path: [field] });
    };
    if (s.outcome !== 'UNKNOWN' && s.verificationStatus !== 'VERIFIED') issue('only a verified claim has an outcome', 'outcome');
    if ((s.outcome === 'CONDITIONAL') !== (s.dependsOn !== null)) issue('a conditional outcome, and only one, names its key', 'dependsOn');
    if (s.outcome === 'UNKNOWN' && s.reasons.length === 0) issue('unknown needs a reason', 'reasons');
    if ((s.classificationDigest === null) !== (s.verificationStatus === null)) issue('a claim, and only one, has a verification', 'verificationStatus');
    if (s.classificationDigest === null && s.engineOutcome !== 'UNKNOWN') issue('an outcome of the engine needs its claim', 'engineOutcome');
    if (s.sessionAdded && s.snapshotDigest === null) issue('a session is added to a snapshot', 'sessionAdded');
  });

export const BaselineResult = z
  .strictObject({
    schema: z.literal(BASELINE_RESULT_SCHEMA),
    baseline: z.literal('isolated-steps'),
    baselineVersion: z.string().min(1).max(32),
    ingestRun: Sha256Hex,
    /** The initial snapshot. */
    snapshotDigest: Sha256Hex,
    /** RFC 8785 digest of the path file: the one `classify-path` prints for the same file. */
    pathDigest: Sha256Hex,
    candidateId: LocalId,
    groupEvidenceDigest: z.union([Sha256Hex, z.null()]),
    profileDigest: Sha256Hex,
    versions: z.array(NameValue).max(64),
    /** The build that verified the claims. */
    build: BuildIdentity,
    steps: z.array(BaselineStep).min(1).max(BASELINE_LIMITS.maxSteps),
    /** From the claims of the engine, as the baseline is defined. */
    engineOutcome: ExposedOutcome,
    /** From the verified outcomes, to be compared with an outcome that was exposed. */
    outcome: ExposedOutcome,
    authorization: z.literal('not-established'),
  })
  .superRefine((r, ctx) => {
    if (r.steps.some((s, i) => s.position !== i + 1)) ctx.addIssue({ code: 'custom', message: 'the steps are not numbered in their order', path: ['steps'] });
    if (r.engineOutcome !== isolatedOutcome(r.steps.map((s) => s.engineOutcome))) ctx.addIssue({ code: 'custom', message: 'not the outcome of the steps', path: ['engineOutcome'] });
    if (r.outcome !== isolatedOutcome(r.steps.map((s) => s.outcome))) ctx.addIssue({ code: 'custom', message: 'not the outcome of the steps', path: ['outcome'] });
  });

export type BaselineReason = z.infer<typeof BaselineReason>;
export type BaselineStep = z.infer<typeof BaselineStep>;
export type BaselineResult = z.infer<typeof BaselineResult>;
