// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `import-exposure` command: internet exposure as another tool reported it,
 * stored next to the ingest run it is about. Its bytes are stored before they
 * are read. Nothing is scanned, resolved or checked, and no command that
 * gives an outcome takes what is published here. See
 * docs/phase-08/network/IMPORTED_EXPOSURE_MODEL.md.
 */
import { readOperatorFile } from '../adapters/index.js';
import { EXPOSURE_EVIDENCE_SCHEMA, EXPOSURE_JSON_LIMITS, EXPOSURE_RECORD_SCHEMA, EXPOSURE_RUN_SCHEMA, ExposureEvidence, IngestConfig, type CanonicalRef, type ExposureRecord, type ExposureRunManifest, type NameValue, type RawRef, type RunManifest } from '../domain/index.js';
import { EXPOSURE_RULE_VERSION, NORMALIZER_VERSION, exposureRecord } from '../evidence/index.js';
import { PRODUCT_NAME, PRODUCT_VERSION, canonicalDigest, decodeJson } from '../foundation/index.js';
import type { ArtifactStore } from '../ports/index.js';
import { declaredConfinement } from './declared-confinement.js';
import { verifyPublishedRun } from './integrity.js';
import { CommandFailure, execution, fail, readJson, readSnapshot, storeCanonical } from './path-common.js';
import type { CommandOutcome } from './validate.js';
import { openWorkspace, workspaceProblem, type WorkspaceLocation } from './workspace.js';

export interface ImportExposureOptions {
  readonly workspace: WorkspaceLocation;
  /** The ingest run whose resources the claims are about. */
  readonly run: string;
  readonly exposure: string;
}

const exposureVersions = (): NameValue[] => [
  { name: 'product', value: `${PRODUCT_NAME}@${PRODUCT_VERSION}` },
  { name: 'exposure-rule', value: EXPOSURE_RULE_VERSION },
  { name: 'normalizer', value: NORMALIZER_VERSION },
  { name: 'canonicalization', value: 'RFC8785' },
  { name: 'digest', value: 'SHA-256' },
  { name: 'schema.exposure-evidence', value: EXPOSURE_EVIDENCE_SCHEMA },
  { name: 'schema.exposure-record', value: EXPOSURE_RECORD_SCHEMA },
  { name: 'schema.exposure-run', value: EXPOSURE_RUN_SCHEMA },
];

/** The record that the bytes give over an ingest run whose integrity the caller has checked. */
export async function recordOf(store: ArtifactStore, bytes: Uint8Array, ingest: RunManifest): Promise<ExposureRecord> {
  const decoded = decodeJson(bytes, EXPOSURE_JSON_LIMITS);
  if (!decoded.ok) return fail('input-error', 'exposure', decoded.error);
  const evidence = ExposureEvidence.safeParse(decoded.value);
  if (!evidence.success) return fail('input-error', 'exposure', ...evidence.error.issues.slice(0, 20).map((i) => ({ code: 'malformed-evidence', path: i.path.join('/'), message: i.message })));
  const configuration = (await readJson(store, ingest.semantic.configuration, 'ingest-configuration')) as { readonly config?: unknown };
  const snapshot = ingest.semantic.outputs.find((o) => o.role === 'snapshot');
  if (snapshot === undefined) return fail('input-error', 'ingest-run', { code: 'no-snapshot', message: 'the ingest run has no snapshot' });
  return exposureRecord(evidence.data, await readSnapshot(store, snapshot.ref), snapshot.ref, IngestConfig.parse(configuration.config));
}

/** Everything the run says that does not depend on when it was made. */
export const semanticOf = (ingest: RunManifest, raw: RawRef, record: ExposureRecord, recordRef: CanonicalRef): ExposureRunManifest['semantic'] => ({
  command: 'import-exposure',
  inputs: [{ role: 'exposure-evidence', ref: raw }, { role: 'snapshot', ref: record.snapshot }],
  dependsOn: [{ role: 'ingest-run', semanticDigest: ingest.semanticDigest }],
  configuration: ingest.semantic.configuration,
  semanticConfigDigest: ingest.semantic.semanticConfigDigest,
  versions: exposureVersions(),
  outputs: [{ role: 'exposure-record', ref: recordRef }],
  outcome: 'recorded-not-validated',
});

async function run({ run: runId, exposure }: ImportExposureOptions, store: ArtifactStore, started: Date): Promise<Record<string, unknown>> {
  const verified = await verifyPublishedRun(store, runId);
  if (!verified.ok) return fail(verified.stage === 'store' ? 'store-error' : 'input-error', `ingest-run-${verified.stage}`, ...verified.issues);
  // Only an ingest run passes that check.
  const ingest = verified.value.manifest as RunManifest;

  const read = await readOperatorFile(exposure, EXPOSURE_JSON_LIMITS.maxBytes);
  if (read.state !== 'read') return fail('input-error', 'exposure', { code: `file-${read.state}` });
  const raw = await store.putRaw(read.bytes);
  if (!raw.ok) return fail('store-error', 'exposure', { code: raw.error.code, message: raw.error.message });
  const record = await recordOf(store, read.bytes, ingest);

  const semantic = semanticOf(ingest, raw.value, record, await storeCanonical(store, record, null, 'exposure-record'));
  const digest = canonicalDigest(semantic);
  if (!digest.ok) throw new Error(digest.error);
  const published = await store.publishRun({
    schema: EXPOSURE_RUN_SCHEMA,
    semantic,
    semanticDigest: digest.value,
    execution: { ...execution(started), declaredConfinement: declaredConfinement() },
    provenance: { dependsOnRuns: [{ role: 'ingest-run', runId }] },
  });
  if (!published.ok) return fail('store-error', 'publish-run', { code: published.error.code, message: published.error.message });
  const states: Record<string, number> = {};
  for (const { state } of record.resources) states[state] = (states[state] ?? 0) + 1;
  const { snapshotResources, withClaim, withoutClaim } = record.coverage;
  return {
    result: 'run-published',
    command: 'import-exposure',
    note: 'imported as the source reported it; nothing was checked and no outcome depends on it',
    runId: published.value.runId,
    semanticDigest: digest.value,
    validation: record.validation,
    evidenceId: record.evidenceId,
    resources: states,
    notInSnapshot: record.resources.filter((r) => !r.inSnapshot).length,
    coverage: { snapshotResources, withClaim, withoutClaim },
  };
}

export async function importExposure(options: ImportExposureOptions): Promise<CommandOutcome> {
  const started = new Date();
  const problem = await workspaceProblem(options.workspace);
  if (problem !== null) return { kind: 'input-error', stage: 'workspace', issues: [problem] };
  const opened = await openWorkspace(options.workspace, 'write');
  if (!opened.ok) return opened.outcome;
  const { store } = opened;
  try {
    return { kind: 'published', summary: await run(options, store, started) };
  } catch (error) {
    if (error instanceof CommandFailure) return { kind: error.kind, stage: error.stage, issues: error.issues };
    throw error;
  } finally {
    await store.dispose();
  }
}
