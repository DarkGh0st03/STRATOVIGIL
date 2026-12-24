// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `baseline` command (M7b): the baseline of isolated steps for the path file
 * that `classify-path` takes, over the same ingest run, the same group
 * evidence and the same build. The workspace is opened for reading only, and
 * the result is one new file outside it.
 *
 * Every claim of the engine is verified as for a request classified alone, so
 * the file has two outcomes: the one of the claims and the one that was
 * verified. An outcome is compared only with one of the same kind.
 */
import { writeNewFile } from '../../adapters/index.js';
import { ISOLATED_STEP_BASELINE_VERSION, claimOf, isolatedSteps, type IsolatedStep } from '../../benchmark/index.js';
import { BASELINE_LIMITS, BASELINE_RESULT_SCHEMA, BaselineResult, BaselineStep, PathSpec, STEP_PARTS, currentFragmentProfileDigest, decryptPartId, isolatedOutcome, launchPartId, partId, type ArtifactRef, type BaselineReason, type BuildIdentity, type ExposedOutcome, type Snapshot, type StepPart } from '../../domain/index.js';
import { canonicalBytes, canonicalDigest, sha256Hex } from '../../foundation/index.js';
import { prepareGroupSources, type GroupSources } from '../../validation/index.js';
import { EvidenceView, serviceOpensSession } from '../../verification/index.js';
import { analysisVersions } from '../analysis-run.js';
import { classificationBuildIdentity } from '../build-info.js';
import { withClassificationInputs, type ClassificationInputOptions, type ClassificationInputs } from '../classification-inputs.js';
import { fail } from '../path-common.js';
import { exposeClassification } from '../request-exposure.js';
import type { CommandOutcome } from '../validate.js';
import { directoriesOf } from '../workspace.js';

export interface BaselineOptions extends Omit<ClassificationInputOptions, 'request' | 'domains'> {
  /** The declared path (`path-spec` contract). */
  readonly path: string;
  /** A file that does not exist yet, outside the workspace. */
  readonly output: string;
  /** Test seam: the running build. */
  readonly build?: BuildIdentity;
}

const digest = (v: unknown): string => {
  const d = canonicalDigest(v);
  return d.ok ? d.value : fail('input-error', 'path', { code: 'not-canonical', message: d.error });
};

/** Each reason once, in the order of the texts; what does not fit is said. */
export function reasonsOf(list: readonly BaselineReason[]): BaselineReason[] {
  const all = [...new Map(list.map(({ code, stage }) => [`${stage}\u0000${code}`, { code, stage }])).entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, r]) => r);
  return all.length <= BASELINE_LIMITS.maxReasons ? all : [...all.slice(0, BASELINE_LIMITS.maxReasons - 1), { code: 'reasons-truncated', stage: 'input' }];
}

/** The verifier's own answer to whether Amazon EC2 can assume the role that a launch passes, for a claim that has an outcome. */
async function untrusted({ step, part }: IsolatedStep, snapshot: Snapshot, claimed: ExposedOutcome, { store }: ClassificationInputs['input']): Promise<BaselineReason | null> {
  if (part !== null || step?.kind !== 'launch-instance' || (claimed !== 'VALIDATED' && claimed !== 'CONDITIONAL')) return null;
  const role = snapshot.identities.find((i) => i.arn === step.roleArn && i.existence === 'current');
  const read = async (ref: ArtifactRef): Promise<Uint8Array | null> => {
    const r = await store.read(ref);
    return r.ok ? r.value : null;
  };
  const open = role === undefined ? 'no role' : await serviceOpensSession(new EvidenceView(snapshot), read, role, role.accountId ?? '');
  return open === null ? null : { code: 'service-trust-not-established', stage: 'verification' };
}

async function answer(s: IsolatedStep, input: ClassificationInputs['input'], groups: GroupSources | undefined): Promise<BaselineStep> {
  const base = { position: s.position, stepId: (s.part ?? s.step)?.stepId ?? null, requestDigest: s.request === null ? null : digest(s.request.spec) };
  const unasked = (reason: BaselineReason, asked: { readonly snapshotDigest: string | null; readonly sessionAdded: boolean } = { snapshotDigest: null, sessionAdded: false }): BaselineStep =>
    BaselineStep.parse({ ...base, ...asked, engineOutcome: 'UNKNOWN', classificationDigest: null, verificationStatus: null, outcome: 'UNKNOWN', dependsOn: null, reasons: [reason] });
  const { question } = s;
  if (!question.ask) return unasked(question.reason);
  const { spec, domains, snapshot, sessionAdded } = question;
  const asked = { snapshotDigest: digest(snapshot), sessionAdded };
  const claim = await claimOf(s, question, { store: input.store, evaluator: input.evaluator, groups });
  if (!claim.ok) return unasked(claim.reason, asked);
  const e = await exposeClassification(claim.classification, { ...input, snapshot, spec, domains, groupEvidence: sessionAdded ? undefined : input.groupEvidence }, s.apart);
  if (!e.ok) return fail('input-error', 'path', ...e.issues.map((message) => ({ code: 'not-classified', message })));
  const { verification, reasons } = e.value;
  const open = claim.open ?? (await untrusted(s, snapshot, claim.outcome, input));
  const exposed = open !== null ? { outcome: 'UNKNOWN' as const, dependsOn: null } : { outcome: e.value.outcome, dependsOn: e.value.dependsOn };
  return BaselineStep.parse({
    ...base,
    ...asked,
    engineOutcome: claim.outcome,
    classificationDigest: verification.classificationDigest,
    verificationStatus: verification.verificationStatus,
    ...exposed,
    reasons: reasonsOf([...reasons, ...(open === null ? [] : [open])]),
  });
}

async function baselineOf({ input, about }: ClassificationInputs, options: BaselineOptions): Promise<Record<string, unknown>> {
  const parsed = PathSpec.safeParse(input.spec);
  if (!parsed.success) return fail('input-error', 'path', ...parsed.error.issues.slice(0, 20).map((i) => ({ code: 'malformed-path', message: `${i.path.map(String).join('/').slice(0, 256)}: ${i.code}` })));
  const spec = parsed.data;
  const steps = new Set(spec.steps.flatMap((s) => [s.stepId, ...(s.kind === 'assume-role' ? (Object.keys(STEP_PARTS) as StepPart[]).map((p) => partId(s.stepId, p)) : s.kind === 'launch-instance' ? s.resources.map((_r, i) => launchPartId(s.stepId, i + 1)) : s.kind === 'read-object' && s.encryption.state === 'kms' ? [decryptPartId(s.stepId)] : [])]));
  // The files that the classification of the path refuses for their requests are refused here too.
  if (new Set(spec.requests.map((r) => r.stepId)).size !== spec.requests.length || spec.requests.some((r) => !steps.has(r.stepId))) return fail('input-error', 'path', { code: 'requests', message: 'the requests are one for each step at most, and each is of a step' });
  const groups = input.groupEvidence === undefined ? undefined : prepareGroupSources(input.groupEvidence, input.snapshot);
  if (groups?.ok === false) return fail('input-error', 'groups', ...groups.issues.map((message) => ({ code: 'not-joined', message })));

  const answers: BaselineStep[] = [];
  for (const step of isolatedSteps(spec, input.snapshot)) answers.push(await answer(step, input, groups?.value));
  const result = BaselineResult.parse({
    schema: BASELINE_RESULT_SCHEMA,
    baseline: 'isolated-steps',
    baselineVersion: ISOLATED_STEP_BASELINE_VERSION,
    ingestRun: about.ingestRun,
    snapshotDigest: about.snapshotDigest,
    pathDigest: about.requestDigest,
    candidateId: spec.candidate.candidateId,
    groupEvidenceDigest: input.groupEvidence === undefined ? null : digest(input.groupEvidence.evidence),
    profileDigest: currentFragmentProfileDigest(),
    versions: analysisVersions(),
    build: options.build ?? (await classificationBuildIdentity()),
    steps: answers,
    engineOutcome: isolatedOutcome(answers.map((s) => s.engineOutcome)),
    outcome: isolatedOutcome(answers.map((s) => s.outcome)),
    authorization: 'not-established',
  });
  const bytes = canonicalBytes(result);
  if (!bytes.ok) return fail('input-error', 'output', { code: 'not-canonical', message: bytes.error });
  const written = await writeNewFile(options.output, bytes.value, directoriesOf(options.workspace));
  if (!written.ok) return fail(written.code === 'io' ? 'store-error' : 'input-error', 'output', { code: written.code, message: written.message });
  return {
    result: 'baseline-written',
    command: 'baseline',
    sha256: sha256Hex(bytes.value),
    ingestRun: about.ingestRun,
    snapshotDigest: about.snapshotDigest,
    pathDigest: about.requestDigest,
    groupEvidence: about.groupEvidence,
    candidate: result.candidateId,
    steps: answers.map(({ stepId, engineOutcome, outcome, dependsOn }) => ({ stepId, engineOutcome, outcome, dependsOn })),
    engineOutcome: result.engineOutcome,
    outcome: result.outcome,
    authorization: result.authorization,
  };
}

export function baseline(options: BaselineOptions): Promise<CommandOutcome> {
  return withClassificationInputs({ ...options, request: options.path, domains: null }, (inputs) => baselineOf(inputs, options), 'read');
}
