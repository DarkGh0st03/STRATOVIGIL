// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `verify` command (M3.3): one published validate run → the independent
 * verifier → a VerificationRecord, published as a `verify` run (manifest last).
 *
 * This module only moves bytes: it reads the validate run (the store checks
 * the manifest schema and every reference), the ingest run its provenance
 * names (full transitive integrity check), the artefact and specification
 * bytes, and hands them to `verification`. It imports nothing from the
 * validation engine. Any verification status is a published record; the exit
 * code never encodes a verdict.
 */
import { FsArtifactStore, WorkerEvaluator } from '../adapters/index.js';
import {
  PATH_RUN_MANIFEST_SCHEMA,
  VERIFY_CONFIG_SCHEMA,
  type BuildIdentity,
  type CanonicalRef,
  type ComponentVersions,
  type PathRunManifest,
  type PathRunSemantic,
} from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import { VERIFIER_VERSION, verifyPath, type VerifyPathInput } from '../verification/index.js';
import { buildIdentity } from './build-info.js';
import { CommandFailure, componentVersions, execution, fail, pathVersions, readPathRun, readVerifiedIngestRun, storeCanonical } from './path-common.js';
import type { CommandOutcome } from './validate.js';
import { workspaceProblem } from './workspace.js';

/** Deadline of the verifier's own evaluator call (verify configuration, not the engine's). */
export const VERIFY_EVALUATION_DEADLINE_MS = 10_000;

export interface VerifyOptions {
  readonly workspace: string;
  /** Run id of a published validate run in the workspace. */
  readonly run: string;
  /** Test seam: evaluator for the replay (disposed here). */
  readonly evaluatorFactory?: (deadlineMs: number) => Evaluator;
  /** Test seams: the running build's component versions and identity. */
  readonly components?: ComponentVersions;
  readonly build?: BuildIdentity;
}

export type VerifyInputs = Omit<VerifyPathInput, 'evaluator' | 'components' | 'build'> & { readonly ingestRunId: string };

/** Loads everything the verifier needs from a validate run; never interprets it. */
export async function loadVerifyInputs(store: ArtifactStore, runId: string): Promise<VerifyInputs> {
  const { manifest } = await readPathRun(store, runId, 'validate');
  const ingestRunId = manifest.provenance.dependsOnRuns.find((d) => d.role === 'ingest-run')?.runId;
  if (ingestRunId === undefined) return fail('input-error', 'validate-run', { code: 'no-ingest-provenance', message: 'the validate run names no ingest run' });
  const ingest = await readVerifiedIngestRun(store, ingestRunId);
  const artefacts = new Map<string, Uint8Array>();
  for (const o of manifest.semantic.outputs) {
    const bytes = await store.read(o.ref);
    if (!bytes.ok) return fail('store-error', `artefact-${o.role}`, { code: bytes.error.code, message: bytes.error.message });
    artefacts.set(o.role, bytes.value);
  }
  const specInput = manifest.semantic.inputs.find((i) => i.role === 'validation-spec');
  if (specInput === undefined || specInput.ref.kind !== 'raw') return fail('input-error', 'validate-run', { code: 'no-spec', message: 'the validate run names no raw validation specification' });
  const specBytes = await store.read(specInput.ref);
  if (!specBytes.ok) return fail('store-error', 'validation-spec', { code: specBytes.error.code, message: specBytes.error.message });
  // Bytes only (M3-R1, M3-R2): the configuration of the validate run, the candidate records of the verified ingest
  // run and the candidate objects they and the validate run name. The verifier interprets them; a missing object
  // is passed as absent, so that the verifier reports it.
  const bytesOf = async (ref: CanonicalRef): Promise<Uint8Array | null> => {
    const r = await store.read(ref);
    return r.ok ? r.value : null;
  };
  const candidates = new Map<string, Uint8Array>();
  const candidateRefs: CanonicalRef[] = ingest.records.records.flatMap((r) => (r.canonical === null ? [] : [r.canonical]));
  const named = manifest.semantic.inputs.find((i) => i.role === 'candidate')?.ref;
  if (named?.kind === 'canonical') candidateRefs.push(named);
  for (const ref of candidateRefs) {
    if (candidates.has(ref.sha256)) continue;
    const bytes = await bytesOf(ref);
    if (bytes !== null) candidates.set(ref.sha256, bytes);
  }
  return {
    configuration: await bytesOf(manifest.semantic.configuration),
    candidateRecords: await bytesOf(ingest.recordsRef),
    candidates,
    ingestRunId,
    manifest,
    artefacts,
    ingest: { semanticDigest: ingest.manifest.semanticDigest, semanticConfigDigest: ingest.manifest.semantic.semanticConfigDigest, snapshot: ingest.snapshotRef, candidateRecords: ingest.recordsRef },
    snapshot: ingest.snapshot,
    spec: { ref: specInput.ref, bytes: specBytes.value },
    readCanonical: async (ref: CanonicalRef) => {
      const read = await store.read(ref);
      return read.ok ? read.value : null;
    },
  };
}

async function run(options: VerifyOptions, store: ArtifactStore, started: Date): Promise<Record<string, unknown>> {
  const inputs = await loadVerifyInputs(store, options.run);
  const components = options.components ?? componentVersions();
  const build = options.build ?? (await buildIdentity());
  const evaluator = options.evaluatorFactory === undefined ? new WorkerEvaluator({ deadlineMs: VERIFY_EVALUATION_DEADLINE_MS }) : options.evaluatorFactory(VERIFY_EVALUATION_DEADLINE_MS);
  let record;
  try {
    record = await verifyPath({ ...inputs, evaluator, components, build });
  } finally {
    await evaluator.dispose();
  }
  const recordRef = await storeCanonical(store, record, null, 'verification-record');
  const versions = pathVersions([{ name: 'verifier', value: VERIFIER_VERSION }]);
  const configuration = { schema: VERIFY_CONFIG_SCHEMA, validateRunSemantic: inputs.manifest.semanticDigest, versions, build, evaluationDeadlineMs: VERIFY_EVALUATION_DEADLINE_MS };
  const configRef = await storeCanonical(store, configuration, null, 'configuration');
  const semantic: PathRunSemantic = {
    command: 'verify',
    inputs: [],
    dependsOn: [
      { role: 'validate-run', semanticDigest: inputs.manifest.semanticDigest },
      { role: 'ingest-run', semanticDigest: inputs.ingest.semanticDigest },
    ],
    configuration: configRef,
    semanticConfigDigest: configRef.sha256,
    versions,
    outputs: [{ role: 'verification-record', ref: recordRef }],
    outcome: record.verificationStatus,
  };
  const semanticDigest = canonicalDigest(semantic);
  if (!semanticDigest.ok) throw new Error(semanticDigest.error);
  const manifest: PathRunManifest = {
    schema: PATH_RUN_MANIFEST_SCHEMA,
    semantic,
    semanticDigest: semanticDigest.value,
    execution: execution(started),
    provenance: {
      dependsOnRuns: [
        { role: 'validate-run', runId: options.run },
        { role: 'ingest-run', runId: inputs.ingestRunId },
      ],
    },
  };
  const published = await store.publishRun(manifest);
  if (!published.ok) return fail('store-error', 'publish-run', { code: published.error.code, message: published.error.message });
  return {
    result: 'run-published',
    command: 'verify',
    runId: published.value.runId,
    semanticDigest: semanticDigest.value,
    validateRun: options.run,
    engineLabel: record.engineLabel,
    verificationStatus: record.verificationStatus,
    exposed: record.exposed,
    failed: record.checks.filter((c) => c.status === 'fail').map((c) => c.checkId),
    inconclusive: record.checks.filter((c) => c.status === 'inconclusive').map((c) => c.checkId),
    record: recordRef.sha256,
  };
}

export async function verify(options: VerifyOptions): Promise<CommandOutcome> {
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
