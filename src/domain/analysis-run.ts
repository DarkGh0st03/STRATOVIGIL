// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The run manifest of a classification and of its later verification (M5;
 * FR38, NFR03, ST11). It is an envelope: it names the inputs, the runs it
 * depends on, the complete configuration, the semantic profile and the
 * outputs, and it does not repeat what an output says. Everything that has
 * to be equal when the run is repeated is in `semantic`, and `semanticDigest`
 * is the digest of that part alone.
 *
 * A manifest in a store is a claim. Its outcome is the word of whoever wrote
 * it until the run is verified again. See
 * docs/phase-08/m5/ANALYSIS_RUN_MODEL.md.
 */
import { z } from 'zod';
import { BuildIdentity } from './path.js';
import { NameValue, Sha256Hex } from './primitives.js';
import { CanonicalRef, RawRef } from './refs.js';
import { ExposedOutcome } from './request-classification.js';
import { RunExecution } from './run-execution.js';
import { SemanticProfileName } from './supplied-history.js';

export const ANALYSIS_RUN_SCHEMA = 'stratovigil.analysis-run/v0.1';
export const CLASSIFY_CONFIG_SCHEMA = 'stratovigil.classify-config/v0.1';
export const VERIFY_CLASSIFICATION_CONFIG_SCHEMA = 'stratovigil.verify-classification-config/v0.1';
export const CLASSIFICATION_CHECK_SCHEMA = 'stratovigil.classification-check/v0.2';

const Role = z.string().regex(/^[a-z][a-z0-9-]{0,63}$/u);

/** Entries by role: in ascending order, each role once. */
const inOrder = (entries: readonly { readonly role: string }[]): boolean => entries.every((e, i) => i === 0 || (entries[i - 1]?.role ?? '') < e.role);
const byRole = <T extends z.ZodType<{ role: string }>>(entry: T) => z.array(entry).max(16).refine(inOrder, 'roles are unique and in ascending order');

/** Whether conditions were read under a semantic profile, and which; never left out. */
export const ProfileUse = z.discriminatedUnion('state', [
  z.strictObject({ state: z.literal('used'), schema: SemanticProfileName.shape.schema, digest: Sha256Hex }),
  z.strictObject({ state: z.literal('not-used'), reason: z.string().min(1).max(256) }),
]);

const common = {
  inputs: byRole(z.strictObject({ role: Role, ref: z.union([RawRef, CanonicalRef]) })),
  /** The runs this one rests on, by semantic digest. Their ids hash times as well, so they are in `provenance`. */
  dependsOn: byRole(z.strictObject({ role: Role, semanticDigest: Sha256Hex })),
  configuration: CanonicalRef,
  semanticConfigDigest: Sha256Hex,
  profile: ProfileUse,
  versions: z.array(NameValue).max(64),
  outputs: byRole(z.strictObject({ role: Role, ref: CanonicalRef })),
};

export const CheckStatus = z.enum(['VERIFIED', 'FAILED', 'INCONCLUSIVE']);

export const AnalysisRunSemantic = z.discriminatedUnion('command', [
  z.strictObject({ command: z.literal('classify'), ...common, outcome: ExposedOutcome }),
  z.strictObject({ command: z.literal('verify-classification'), ...common, outcome: CheckStatus }),
]);

/**
 * How the process was told it is confined. Null: it was told nothing. It is
 * what was declared, not evidence that a confinement held.
 */
export const DeclaredConfinement = z.union([z.strictObject({ profileId: z.string().min(1).max(128), imageId: z.string().min(1).max(256) }), z.null()]);
export type DeclaredConfinement = z.infer<typeof DeclaredConfinement>;

export const AnalysisRunManifest = z.strictObject({
  schema: z.literal(ANALYSIS_RUN_SCHEMA),
  semantic: AnalysisRunSemantic,
  semanticDigest: Sha256Hex,
  execution: RunExecution.extend({ declaredConfinement: DeclaredConfinement }),
  /** Run ids of the runs in `semantic.dependsOn`, with the same roles. */
  provenance: z.strictObject({ dependsOnRuns: byRole(z.strictObject({ role: Role, runId: Sha256Hex })) }),
});

export const CLASSIFICATION_CHECK_IDS = [
  /** The run rests on the ingest run it names, and the snapshot is the one of that run. */
  'ingest-run',
  /** The envelope says the same as the classification it names. */
  'envelope',
  /** The group evidence was made from its own source and from the ingest run; passes when there is none. */
  'group-evidence',
  /** The independent verifier, over the stored inputs, now. */
  'classification',
  /** The stored verification record is the one obtained now. */
  'verification-record',
  'uncertainty-report',
  'outcome',
  /** The declared path of the run is bound to its history as the run says, and has the outcome obtained now; passes when there is none. */
  'path',
] as const;

/** What a stored classification was verified as, by whom, and what it is exposed as. */
export const ClassificationCheck = z
  .strictObject({
    schema: z.literal(CLASSIFICATION_CHECK_SCHEMA),
    classifyRunSemantic: Sha256Hex,
    /** The classification of the run (`classification-run`). */
    classification: CanonicalRef,
    build: BuildIdentity,
    checks: z.array(z.strictObject({ id: z.enum(CLASSIFICATION_CHECK_IDS), status: z.enum(['pass', 'fail', 'inconclusive']), detail: z.string().max(1024) })).length(CLASSIFICATION_CHECK_IDS.length),
    verificationStatus: CheckStatus,
    outcome: ExposedOutcome,
    authorization: z.literal('not-established'),
  })
  .superRefine((r, ctx) => {
    const has = (s: 'fail' | 'inconclusive'): boolean => r.checks.some((c) => c.status === s);
    const status = has('fail') ? 'FAILED' : has('inconclusive') ? 'INCONCLUSIVE' : 'VERIFIED';
    if (r.checks.some((c, i) => c.id !== CLASSIFICATION_CHECK_IDS[i])) ctx.addIssue({ code: 'custom', path: ['checks'], message: 'every check once, in order' });
    if (r.verificationStatus !== status) ctx.addIssue({ code: 'custom', path: ['verificationStatus'], message: 'follows from the checks' });
    if (status !== 'VERIFIED' && r.outcome !== 'UNKNOWN') ctx.addIssue({ code: 'custom', path: ['outcome'], message: 'only a verified classification has an outcome other than UNKNOWN' });
  });

export type AnalysisRunSemantic = z.infer<typeof AnalysisRunSemantic>;
export type AnalysisRunManifest = z.infer<typeof AnalysisRunManifest>;
export type ClassificationCheck = z.infer<typeof ClassificationCheck>;
export type ClassificationCheckId = (typeof CLASSIFICATION_CHECK_IDS)[number];
