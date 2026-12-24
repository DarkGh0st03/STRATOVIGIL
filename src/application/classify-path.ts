// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `classify-path` command (M4d, M5): classifies one declared path of several
 * steps over an ingest run and publishes the result as a run, for `verify`,
 * `report` and `explain`. The caller supplies the candidate, every step and
 * every request. The command looks for no path, step or request, and completes
 * none of them.
 *
 * The history is stored and verified, its requests are classified, and the
 * candidate is bound to both. Each of the three is a claim of the engine that
 * the verifier has obtained again before anything is published.
 */
import { PathSpec, type BuildIdentity } from '../domain/index.js';
import { bindPath, recordTransitionHistory } from '../validation/index.js';
import { analysisVersions, classifyConfiguration, envelopeInputs, profileUse, publishAnalysisRun } from './analysis-run.js';
import { classificationBuildIdentity, historyBuildIdentity } from './build-info.js';
import { ingestSource, withClassificationInputs, type ClassificationInputOptions, type ClassificationInputs } from './classification-inputs.js';
import { publishHistoryClassification } from './classification-run.js';
import { profileOfThisBuild } from './classification-objects.js';
import { fail, readJson, storeCanonical } from './path-common.js';
import { exposePath } from './path-exposure.js';
import { storeDeclaredHistory } from './path-history.js';
import { verifySuppliedHistory } from './supplied-history.js';
import type { CommandOutcome } from './validate.js';

export interface ClassifyPathOptions extends Omit<ClassificationInputOptions, 'request' | 'domains'> {
  /** The declared path (`path-spec` contract). */
  readonly path: string;
  /** Test seams: the running builds. */
  readonly build?: BuildIdentity;
  readonly historyBuild?: BuildIdentity;
}

async function publish({ input, ingest, groupManifest, about }: ClassificationInputs, options: ClassifyPathOptions, started: Date): Promise<Record<string, unknown>> {
  const { store, evaluator } = input;
  const parsed = PathSpec.safeParse(input.spec);
  if (!parsed.success) return fail('input-error', 'path', ...parsed.error.issues.slice(0, 20).map((i) => ({ code: 'malformed-path', message: `${i.path.map(String).join('/').slice(0, 256)}: ${i.code}` })));
  const spec = parsed.data;
  const snapshot = input.snapshot;
  const { history, documents } = await storeDeclaredHistory({ store, runId: ingest.runId, spec, m1: await ingestSource(store, ingest.manifest, snapshot) });

  const historyBuild = options.historyBuild ?? (await historyBuildIdentity());
  const v = await verifySuppliedHistory({ store, suppliedHistory: history.ref, record: recordTransitionHistory(history.history, history.context), build: historyBuild });
  if (!v.ok) return fail('input-error', 'history', { code: v.issue.code, message: v.issue.message });

  const supplied = { store, evaluator, suppliedHistory: history.ref, verification: v.value.ref, profile: profileOfThisBuild(), build: historyBuild, snapshot, requests: spec.requests, documents, groupEvidence: input.groupEvidence };
  // Refuses a history whose record is not VERIFIED now.
  const c = await publishHistoryClassification({ ...supplied, classificationBuild: options.build ?? (await classificationBuildIdentity()) });
  if (!c.ok) return fail(c.issue.code === 'store' || c.issue.code === 'object' ? 'store-error' : 'input-error', 'classification', c.issue);
  const { ref, manifest } = c.value;

  const { candidate } = spec;
  const bound = bindPath({ candidate, history: history.history, suppliedHistory: history.ref, startOverlay: history.manifest.context.startOverlay, snapshot, requests: spec.requests, documents });
  if (!bound.ok) return fail('input-error', 'path', ...bound.issues.map((message) => ({ code: 'not-bound', message })));
  const e = await exposePath(bound.value, await readJson(store, manifest.classification, 'classification'), { ...supplied, candidate });
  if (!e.ok) return fail('input-error', 'path', ...e.issues.map((message) => ({ code: 'not-classified', message })));
  const { outcome, dependsOn, binding, verification } = e.value;

  const candidateRef = await storeCanonical(store, candidate, null, 'candidate');
  const outputs = [
    { role: 'classification', ref },
    { role: 'path-binding', ref: await storeCanonical(store, binding, null, 'path-binding') },
    { role: 'path-verification', ref: await storeCanonical(store, verification, null, 'path-verification') },
  ];
  const configuration = await storeCanonical(store, classifyConfiguration(ingest.manifest.semantic.semanticConfigDigest), null, 'configuration');
  const published = await publishAnalysisRun(
    store,
    { command: 'classify', inputs: envelopeInputs(manifest.inputs, groupManifest, candidateRef), configuration, profile: profileUse(manifest.profile), versions: analysisVersions(), outputs, outcome },
    [{ role: 'ingest-run', runId: ingest.runId, semanticDigest: ingest.manifest.semanticDigest }],
    started,
  );
  return {
    result: 'run-published',
    command: 'classify-path',
    ...published,
    ingestRun: about.ingestRun,
    snapshotDigest: about.snapshotDigest,
    pathDigest: about.requestDigest,
    groupEvidence: about.groupEvidence,
    candidate: candidate.candidateId,
    steps: spec.steps.length,
    bound: binding.bound,
    differences: binding.issues,
    outcome,
    dependsOn,
    authorization: 'not-established',
  };
}

export function classifyPath(options: ClassifyPathOptions): Promise<CommandOutcome> {
  const started = new Date();
  return withClassificationInputs({ ...options, request: options.path, domains: null }, (inputs) => publish(inputs, options, started), 'write');
}
