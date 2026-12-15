// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `validate` command (M3.2): verified ingest run + validation specification
 * → single-step path validation → content-addressed path artefacts → path
 * run manifest, published last.
 *
 * The ingest run is read only after its full transitive integrity check; the
 * specification is stored raw before it is interpreted. The evaluator is the
 * production worker adapter with the specification's deadline. A malformed
 * specification is an input error and publishes nothing. Every engine
 * outcome, including UNKNOWN and INPUT_ERROR of a bound candidate, is
 * published with its blockers. No AWS access, no credential.
 */
import { FsArtifactStore, WorkerEvaluator, readOperatorFile } from '../adapters/index.js';
import {
  PATH_LIMITS,
  PATH_RUN_MANIFEST_SCHEMA,
  SPEC_JSON_LIMITS,
  VALIDATE_CONFIG_SCHEMA,
  ValidationSpec,
  type CanonicalRef,
  type PathRunManifest,
  type PathRunSemantic,
  type ValidateConfiguration,
} from '../domain/index.js';
import { canonicalDigest, decodeJson } from '../foundation/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import { CONCLUSION_RULES_VERSION, CONTEXT_BUILDER_VERSION, PATH_ENGINE_VERSION, RESOLVER_VERSION, canonicalRefOf, validatePath } from '../validation/index.js';
import { CommandFailure, evaluatorIdentity, execution, fail, pathVersions, readVerifiedIngestRun, storeCanonical } from './path-common.js';
import { workspaceProblem } from './workspace.js';

export interface ValidateOptions {
  readonly workspace: string;
  /** Run id of a published ingest run in the workspace. */
  readonly run: string;
  readonly spec: string;
  /** Test seam: builds the evaluator for the specification's deadline instead of the production worker (disposed here). */
  readonly evaluatorFactory?: (deadlineMs: number) => Evaluator;
}

export type CommandOutcome =
  | { readonly kind: 'published'; readonly summary: Record<string, unknown> }
  | { readonly kind: 'input-error'; readonly stage: string; readonly issues: readonly unknown[] }
  | { readonly kind: 'store-error'; readonly stage: string; readonly issues: readonly unknown[] };

export function validateVersions(): ReturnType<typeof pathVersions> {
  return pathVersions([
    { name: 'path-engine', value: PATH_ENGINE_VERSION },
    { name: 'resolver', value: RESOLVER_VERSION },
    { name: 'context-builder', value: CONTEXT_BUILDER_VERSION },
    { name: 'conclusion-rules', value: CONCLUSION_RULES_VERSION },
  ]);
}

async function run(options: ValidateOptions, store: ArtifactStore, started: Date): Promise<Record<string, unknown>> {
  const ingestRun = await readVerifiedIngestRun(store, options.run);

  const read = await readOperatorFile(options.spec, PATH_LIMITS.maxSpecBytes);
  if (read.state !== 'read') return fail('input-error', 'validation-spec', { code: `file-${read.state}` });
  const specRaw = await store.putRaw(read.bytes);
  if (!specRaw.ok) return fail('store-error', 'validation-spec', { code: specRaw.error.code, message: specRaw.error.message });
  const decoded = decodeJson(read.bytes, SPEC_JSON_LIMITS);
  if (!decoded.ok) return fail('input-error', 'validation-spec', decoded.error);
  const parsed = ValidationSpec.safeParse(decoded.value);
  if (!parsed.success) return fail('input-error', 'validation-spec', ...parsed.error.issues.slice(0, 20).map((i) => ({ path: i.path.join('/'), message: i.message })));
  const spec = parsed.data;

  const deadlineMs = spec.bounds.evaluationDeadlineMs;
  const evaluator = options.evaluatorFactory === undefined ? new WorkerEvaluator({ deadlineMs }) : options.evaluatorFactory(deadlineMs);
  let artefacts;
  try {
    artefacts = await validatePath({
      snapshot: ingestRun.snapshot,
      bindings: {
        ingestRunSemantic: ingestRun.manifest.semanticDigest,
        snapshot: ingestRun.snapshotRef,
        candidateRecords: ingestRun.recordsRef,
        spec: specRaw.value,
        ingestSemanticConfigDigest: ingestRun.manifest.semantic.semanticConfigDigest,
      },
      candidateRecords: ingestRun.records.records,
      candidates: ingestRun.candidates,
      spec,
      store,
      evaluator,
      evaluatorIdentity: evaluatorIdentity(),
    });
  } finally {
    await evaluator.dispose();
  }

  const outputs: PathRunSemantic['outputs'] = [];
  const put = async (role: string, value: unknown): Promise<void> => {
    if (value === null) return;
    outputs.push({ role, ref: await storeCanonical(store, value, canonicalRefOf(value), role) });
  };
  await put('initial-state', artefacts.initialState);
  await put('transition-record', artefacts.transition);
  await put('evaluation-record', artefacts.evaluation);
  await put('final-state', artefacts.finalState);
  await put('certificate', artefacts.certificate);
  await put('path-result', artefacts.result);

  const versions = validateVersions();
  const configuration = { schema: VALIDATE_CONFIG_SCHEMA, spec, ingestRunSemantic: ingestRun.manifest.semanticDigest, ingestSemanticConfigDigest: ingestRun.manifest.semantic.semanticConfigDigest, versions, limits: PATH_LIMITS } satisfies ValidateConfiguration;
  const configRef: CanonicalRef = await storeCanonical(store, configuration, null, 'configuration');
  const semantic: PathRunSemantic = {
    command: 'validate',
    inputs: [
      { role: 'validation-spec', ref: specRaw.value },
      { role: 'snapshot', ref: ingestRun.snapshotRef },
      { role: 'candidate-records', ref: ingestRun.recordsRef },
      ...(artefacts.result.bindings.candidate === null ? [] : [{ role: 'candidate', ref: artefacts.result.bindings.candidate }]),
    ],
    dependsOn: [{ role: 'ingest-run', semanticDigest: ingestRun.manifest.semanticDigest }],
    configuration: configRef,
    semanticConfigDigest: configRef.sha256,
    versions,
    outputs,
    outcome: artefacts.result.engineLabel,
  };
  const semanticDigest = canonicalDigest(semantic);
  if (!semanticDigest.ok) throw new Error(semanticDigest.error);
  const manifest: PathRunManifest = {
    schema: PATH_RUN_MANIFEST_SCHEMA,
    semantic,
    semanticDigest: semanticDigest.value,
    execution: execution(started),
    provenance: { dependsOnRuns: [{ role: 'ingest-run', runId: ingestRun.runId }] },
  };
  const published = await store.publishRun(manifest);
  if (!published.ok) return fail('store-error', 'publish-run', { code: published.error.code, message: published.error.message });
  const r = artefacts.result;
  return {
    result: 'run-published',
    command: 'validate',
    runId: published.value.runId,
    semanticDigest: semanticDigest.value,
    semanticConfigDigest: configRef.sha256,
    candidateId: r.candidateId,
    engineLabel: r.engineLabel,
    verificationStatus: r.verificationStatus,
    exposed: r.exposed,
    requestConclusion: artefacts.evaluation === null ? null : artefacts.evaluation.conclusion.result,
    blockers: r.blockers.map((b) => b.code),
    outputs: Object.fromEntries(outputs.map((o) => [o.role, o.ref.sha256])),
    note: 'engine label only: the certificate is not verified until `verify` runs (MC4, MC8a)',
  };
}

export async function validate(options: ValidateOptions): Promise<CommandOutcome> {
  const started = new Date();
  try {
    const problem = await workspaceProblem(options.workspace);
    if (problem !== null) return { kind: 'input-error', stage: 'workspace', issues: [problem] };
    let store: FsArtifactStore;
    try {
      store = await FsArtifactStore.open(options.workspace);
    } catch (error) {
      return { kind: 'store-error', stage: 'workspace', issues: [{ message: error instanceof Error ? error.message : String(error) }] };
    }
    try {
      return { kind: 'published', summary: await run(options, store, started) };
    } finally {
      await store.dispose();
    }
  } catch (error) {
    if (error instanceof CommandFailure) return error.kind === 'input-error' ? { kind: 'input-error', stage: error.stage, issues: error.issues } : { kind: 'store-error', stage: error.stage, issues: error.issues };
    throw error;
  }
}
