// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `classify` command: classifies one supplied request over an ingest run. It
 * takes one request and never looks for, completes or proposes another one.
 *
 * `--output summary` prints what was independently verified, and `--output
 * claim` the claim of the engine, for `verify-classification`; a claim is not
 * an outcome. Both write nothing. `--output run` publishes the classification
 * with everything it rests on as a run, for `verify`.
 */
import type { BuildIdentity } from '../domain/index.js';
import { analysisVersions, classifyConfiguration, envelopeInputs, profileUse, publishAnalysisRun } from './analysis-run.js';
import { classificationBuildIdentity } from './build-info.js';
import { withClassificationInputs, type ClassificationInputOptions, type ClassificationInputs } from './classification-inputs.js';
import { publishRequestClassification } from './classification-run.js';
import { classificationSummary } from './classification-summary.js';
import { fail, storeCanonical } from './path-common.js';
import { classifySuppliedRequest } from './request-classification.js';
import type { CommandOutcome } from './validate.js';

export interface ClassifyOptions extends ClassificationInputOptions {
  readonly output: 'summary' | 'claim' | 'run';
  /** Test seam: the running build. */
  readonly build?: BuildIdentity;
}

/** Stores the inputs, the claim, its verification and the report, then the run that names them. */
async function publish({ input, ingest, groupManifest, about }: ClassificationInputs, build: BuildIdentity, started: Date): Promise<Record<string, unknown>> {
  const { store } = input;
  const r = await publishRequestClassification({ ...input, build });
  if (!r.ok) return fail(r.issue.code === 'store' || r.issue.code === 'object' ? 'store-error' : 'input-error', 'classification', r.issue);
  const { ref, manifest } = r.value;
  const configuration = await storeCanonical(store, classifyConfiguration(ingest.manifest.semantic.semanticConfigDigest), null, 'configuration');
  const published = await publishAnalysisRun(
    store,
    { command: 'classify', inputs: envelopeInputs(manifest.inputs, groupManifest), configuration, profile: profileUse(manifest.profile), versions: analysisVersions(), outputs: [{ role: 'classification', ref }], outcome: manifest.outcome },
    [{ role: 'ingest-run', runId: ingest.runId, semanticDigest: ingest.manifest.semanticDigest }],
    started,
  );
  return { result: 'run-published', command: 'classify', ...published, ...about, outcome: manifest.outcome, authorization: 'not-established', classification: ref.sha256 };
}

export function classify(options: ClassifyOptions): Promise<CommandOutcome> {
  const started = new Date();
  return withClassificationInputs(
    options,
    async (inputs) => {
      if (options.output === 'run') return publish(inputs, options.build ?? (await classificationBuildIdentity()), started);
      const { input, about } = inputs;
      const r = await classifySuppliedRequest(input);
      if (!r.ok) return fail('input-error', 'classification', ...r.issues.map((message) => ({ code: 'not-classified', message })));
      return options.output === 'claim' ? r.value.classification : classificationSummary('classify', r.value, about, input.snapshot);
    },
    options.output === 'run' ? 'write' : 'read',
  );
}
