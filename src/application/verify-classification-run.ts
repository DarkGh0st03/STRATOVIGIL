// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The verification of a published classify run (M5; FR38, MC4, MC8a, ST04).
 *
 * Everything the run names is read from the store and checked: the ingest
 * run with its full integrity, the lineage of the group evidence, and the
 * classification, which the independent verifier repeats over the stored
 * inputs. The envelope, the record, the report and the outcome have to be
 * the ones obtained now. The result is published as a run of its own. The
 * engine is not reachable from this module.
 *
 * A run of another build, profile or configuration is refused: nothing was
 * checked, so there is nothing to call FAILED.
 */
import {
  CLASSIFICATION_CHECK_IDS,
  CLASSIFICATION_CHECK_SCHEMA,
  ClassificationCheck,
  ClassificationRunManifest,
  Snapshot,
  type BuildIdentity,
  type CanonicalRef,
  type ClassificationCheckId,
  type ExposedOutcome,
} from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import { analysisVersions, classifyConfiguration, classifyOutputs, type DeclaredPathRefs, envelopeInputs, profileUse, publishAnalysisRun, readAnalysisRun } from './analysis-run.js';
import { profileOfThisBuild } from './classification-objects.js';
import { repeatClassification, suppliedHistoryOf } from './classification-use.js';
import { verifyGroupAdapterLineage } from './group-lineage.js';
import { verifyPublishedRun } from './integrity.js';
import { fail, readJson, storeCanonical } from './path-common.js';
import { exposePath } from './path-exposure.js';
import { classificationCheckConfiguration, classificationCheckVersions } from './classification-record-binding.js';

type Status = 'VERIFIED' | 'FAILED' | 'INCONCLUSIVE';
type Check = ClassificationCheck['checks'][number];
const equal = (a: unknown, b: unknown): boolean => {
  const [x, y] = [canonicalDigest(a), canonicalDigest(b)];
  return x.ok && y.ok && x.value === y.value;
};

export async function verifyClassificationRun(store: ArtifactStore, runId: string, evaluator: Evaluator, build: BuildIdentity, started: Date): Promise<Record<string, unknown>> {
  const run = await readAnalysisRun(store, runId, 'classify');
  const { semantic } = run;
  const { classification: output, path } = classifyOutputs(semantic);
  const parsed = ClassificationRunManifest.safeParse(await readJson(store, output, 'classification'));
  if (!parsed.success) return fail('input-error', 'classification', { code: 'malformed-manifest', message: 'the classification does not follow the contract this build reads' });
  const m = parsed.data;

  // The run it rests on, with its full integrity.
  const [named] = run.provenance.dependsOnRuns;
  if (run.provenance.dependsOnRuns.length !== 1 || named?.role !== 'ingest-run') return fail('input-error', 'classify-run', { code: 'no-ingest-run', message: 'the run does not name one ingest run' });
  const ingest = await verifyPublishedRun(store, named.runId);
  if (!ingest.ok) return fail(ingest.stage === 'store' ? 'store-error' : 'input-error', `ingest-run-${ingest.stage}`, ...ingest.issues);
  const from = ingest.value.manifest;

  // What this build cannot judge.
  const configuration = canonicalDigest(classifyConfiguration(from.semantic.semanticConfigDigest));
  if (!configuration.ok) throw new Error(configuration.error);
  const other = [
    ...(equal(m.build, build) ? [] : ['other-build']),
    ...(equal(m.profile, profileOfThisBuild()) ? [] : ['other-profile']),
    ...(semantic.configuration.sha256 === configuration.value && semantic.semanticConfigDigest === configuration.value ? [] : ['other-configuration']),
    ...(equal(semantic.versions, analysisVersions()) ? [] : ['other-versions']),
  ];
  if (other.length > 0) return fail('input-error', 'classify-run', ...other.map((code) => ({ code, message: 'not verified: this build has another one; classify the request again' })));

  const checks: Check[] = [];
  const check = (id: ClassificationCheckId, same: boolean, detail: string): void => void checks.push({ id, status: same ? 'pass' : 'fail', detail });
  const snapshot = from.semantic.outputs.find((o) => o.role === 'snapshot')?.ref ?? null;
  check('ingest-run', equal(semantic.dependsOn, [{ role: 'ingest-run', semanticDigest: from.semanticDigest }]) && equal(m.inputs.snapshot, snapshot), 'the ingest run and the snapshot are those the run rests on');

  const groupManifest = (semantic.inputs.find((i) => i.role === 'group-evidence-manifest')?.ref ?? null) as CanonicalRef | null;
  check('envelope', equal(semantic.inputs, envelopeInputs(m.inputs, groupManifest, path?.candidate ?? null)) && equal(semantic.profile, profileUse(m.profile)) && (path !== null || semantic.outcome === m.outcome), 'the run says what its classification says');
  checks.push(await groupCheck(store, m, groupManifest, named.runId));

  const r = await repeatClassification({ store, manifest: output, inputs: m.inputs, profile: m.profile, build, evaluator });
  if (!r.ok) return fail(r.issue.code === 'object' || r.issue.code === 'store' ? 'store-error' : 'input-error', 'classification', r.issue);
  const { now, notReproduced } = r.value;
  const v = now.exposed.verification;
  const failed = v.checks.filter((c) => c.status !== 'pass').map((c) => c.id);
  checks.push({ id: 'classification', status: v.verificationStatus === 'VERIFIED' ? 'pass' : v.verificationStatus === 'FAILED' ? 'fail' : 'inconclusive', detail: failed.length === 0 ? 'the independent verifier obtains the classification' : `not passed: ${failed.join(', ')}`.slice(0, 1024) });
  // A verifier that could not conclude has nothing to compare: a difference then shows no alteration.
  const differs = v.verificationStatus === 'INCONCLUSIVE' ? 'inconclusive' : 'fail';
  const again = (id: ClassificationCheckId, what: (typeof notReproduced)[number]): void => void checks.push({ id, status: notReproduced.includes(what) ? differs : 'pass', detail: `the stored ${what} is the one obtained now` });
  again('verification-record', 'verification');
  again('uncertainty-report', 'uncertainty report');
  again('outcome', 'outcome');
  const declared = await pathCheck(store, m, path, semantic.outcome, evaluator, v.verificationStatus);
  checks.push(declared.check);
  const answer = path === null ? now.exposed : declared;

  const has = (s: Check['status']): boolean => checks.some((c) => c.status === s);
  const verificationStatus = has('fail') ? 'FAILED' : has('inconclusive') ? 'INCONCLUSIVE' : 'VERIFIED';
  const record = ClassificationCheck.parse({
    schema: CLASSIFICATION_CHECK_SCHEMA,
    classifyRunSemantic: run.semanticDigest,
    classification: output,
    build,
    checks: CLASSIFICATION_CHECK_IDS.map((id) => checks.find((c) => c.id === id)),
    verificationStatus,
    outcome: verificationStatus === 'VERIFIED' ? answer.outcome : 'UNKNOWN',
    authorization: 'not-established',
  });
  const versions = classificationCheckVersions();
  const recordRef = await storeCanonical(store, record, null, 'classification-check');
  const configRef = await storeCanonical(store, classificationCheckConfiguration(run.semanticDigest, build), null, 'configuration');
  const published = await publishAnalysisRun(
    store,
    { command: 'verify-classification', inputs: [], configuration: configRef, profile: semantic.profile, versions, outputs: [{ role: 'classification-check', ref: recordRef }], outcome: verificationStatus },
    [
      { role: 'classify-run', runId, semanticDigest: run.semanticDigest },
      { role: 'ingest-run', runId: named.runId, semanticDigest: from.semanticDigest },
    ],
    started,
  );
  return {
    result: 'run-published',
    command: 'verify',
    kind: path === null ? m.inputs.scope : 'path',
    ...published,
    classifyRun: runId,
    verificationStatus,
    outcome: record.outcome,
    dependsOn: verificationStatus === 'VERIFIED' ? answer.dependsOn : null,
    authorization: 'not-established',
    failed: checks.filter((c) => c.status === 'fail').map((c) => c.id),
    inconclusive: checks.filter((c) => c.status === 'inconclusive').map((c) => c.id),
    record: recordRef.sha256,
  };
}

/** The declared path of the run: its binding verified again over the stored candidate, history and requests, with the outcome obtained now. */
async function pathCheck(store: ArtifactStore, m: ClassificationRunManifest, path: DeclaredPathRefs | null, claimed: string, evaluator: Evaluator, status: Status): Promise<{ readonly check: Check; readonly outcome: ExposedOutcome; readonly dependsOn: string | null }> {
  const answer = (s: Check['status'], detail: string, outcome: ExposedOutcome = 'UNKNOWN', dependsOn: string | null = null) => ({ check: { id: 'path' as const, status: s, detail: detail.slice(0, 1024) }, outcome, dependsOn });
  if (path === null) return answer('pass', 'no declared path takes part');
  if (m.inputs.scope !== 'history') return answer('fail', 'the classification is not one of a history');
  // The outcome of a path rests on the one of its history: without that there is nothing to compare.
  if (status === 'INCONCLUSIVE') return answer('inconclusive', 'the classification of the history was not verified');
  const snapshot = Snapshot.parse(await readJson(store, m.inputs.snapshot, 'snapshot'));
  const candidate = await readJson(store, path.candidate, 'candidate');
  const r = await exposePath(await readJson(store, path.binding, 'path-binding'), await readJson(store, m.classification, 'classification'), { ...(await suppliedHistoryOf(store, m, snapshot, evaluator)), candidate });
  if (!r.ok) return answer('fail', 'the binding of the path does not follow its contract');
  const { outcome, dependsOn, verification } = r.value;
  if (r.value.history.verification.verificationStatus === 'INCONCLUSIVE') return answer('inconclusive', 'the classification of the history was not verified');
  const same = verification.verificationStatus === 'VERIFIED' && equal(verification, await readJson(store, path.verification, 'path-verification')) && claimed === outcome;
  return answer(same ? 'pass' : 'fail', 'the path is bound to its history as the run says, and the outcome is the one obtained now', outcome, dependsOn);
}

/** The group evidence was made from the source its manifest names and from this ingest run. */
async function groupCheck(store: ArtifactStore, m: ClassificationRunManifest, manifest: CanonicalRef | null, ingestRunId: string): Promise<Check> {
  const { groups } = m.inputs;
  const answer = (status: Check['status'], detail: string): Check => ({ id: 'group-evidence', status, detail: detail.slice(0, 1024) });
  if (groups === null) return answer(manifest === null ? 'pass' : 'fail', 'no group evidence takes part');
  if (manifest === null) return answer('fail', 'the run does not say where its group evidence comes from');
  const r = await verifyGroupAdapterLineage({ store, groupManifest: manifest, output: await readJson(store, groups.output, 'group-adapter-output'), allowUnavailableDocuments: true });
  if (!r.ok) return answer(r.status === 'inconsistent' ? 'fail' : 'inconclusive', `the group evidence was not reproduced: ${r.issues[0]?.message ?? r.status}`);
  return answer(equal(r.value.group.evidence, groups.evidence) && r.value.m1.run.runId === ingestRunId ? 'pass' : 'fail', 'the group evidence was reproduced from its source and from the ingest run');
}
