// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Shared plumbing of the M3 path commands (`validate`, `verify`, `inspect`):
 * reading a verified ingest run, versions, execution metadata and artefact
 * storage. No semantics: the engine is in `validation`, the verifier in
 * `verification`.
 */
import process from 'node:process';
import {
  ADAPTER_NAME,
  ADAPTER_VERSION,
  EVALUATOR_NAME,
  EVALUATOR_VERSION,
} from '../adapters/index.js';
import {
  ARTEFACT_JSON_LIMITS,
  CandidatePath,
  CandidateRecords,
  EVALUATION_CONTRACT_VERSION,
  PATH_CONTRACT_VERSION,
  PATH_RUN_MANIFEST_SCHEMA,
  SNAPSHOT_JSON_LIMITS,
  Snapshot as SnapshotSchema,
  type CandidateRecords as CandidateRecordsType,
  type CanonicalRef,
  type ComponentVersions,
  type NameValue,
  type PathRunManifest,
  type RunExecution,
  type RunManifest,
  type Snapshot,
} from '../domain/index.js';
import { PRODUCT_NAME, PRODUCT_VERSION, decodeJson, type JsonLimits } from '../foundation/index.js';
import type { ArtifactRef } from '../domain/index.js';
import type { ArtifactStore, PublishedRun } from '../ports/index.js';
import { ASSUME_ROLE_MODEL_VERSION, CATALOG_VERSION, KEY_APPLICABILITY_VERSION, REGISTRY_VERSION } from '../transitions/index.js';
import { verifyPublishedRun } from './integrity.js';

export class CommandFailure extends Error {
  readonly kind: 'input-error' | 'store-error';
  readonly stage: string;
  readonly issues: readonly unknown[];
  constructor(kind: 'input-error' | 'store-error', stage: string, issues: readonly unknown[]) {
    super(`${kind} at ${stage}`);
    this.kind = kind;
    this.stage = stage;
    this.issues = issues;
  }
}

export const fail = (kind: 'input-error' | 'store-error', stage: string, ...issues: unknown[]): never => {
  throw new CommandFailure(kind, stage, issues);
};

export function evaluatorIdentity(): { evaluator: ComponentVersions['evaluator']; adapter: ComponentVersions['adapter'] } {
  return { evaluator: { name: EVALUATOR_NAME, version: EVALUATOR_VERSION }, adapter: { name: ADAPTER_NAME, version: ADAPTER_VERSION } };
}

export function componentVersions(): ComponentVersions {
  return {
    product: `${PRODUCT_NAME}@${PRODUCT_VERSION}`,
    pathContract: PATH_CONTRACT_VERSION,
    evaluationContract: EVALUATION_CONTRACT_VERSION,
    catalog: CATALOG_VERSION,
    registry: REGISTRY_VERSION,
    keyApplicability: KEY_APPLICABILITY_VERSION,
    ...evaluatorIdentity(),
  };
}

/** Versions recorded in path run manifests and configurations. */
export function pathVersions(extra: readonly NameValue[]): NameValue[] {
  const v = componentVersions();
  return [
    { name: 'product', value: v.product },
    { name: 'path-contract', value: v.pathContract },
    { name: 'evaluation-contract', value: v.evaluationContract },
    { name: 'transition-catalog', value: v.catalog },
    { name: 'assume-role-model', value: ASSUME_ROLE_MODEL_VERSION },
    { name: 'policy-source-registry', value: v.registry },
    { name: 'key-applicability', value: v.keyApplicability },
    { name: 'evaluator', value: `${v.evaluator.name}@${v.evaluator.version}` },
    { name: 'adapter', value: `${v.adapter.name}@${v.adapter.version}` },
    { name: 'canonicalization', value: 'RFC8785' },
    { name: 'digest', value: 'SHA-256' },
    { name: 'toolchain-required', value: 'node >=26.14.0 <27' },
    { name: 'schema.path-run-manifest', value: PATH_RUN_MANIFEST_SCHEMA },
    ...extra,
  ];
}

export function execution(started: Date): RunExecution {
  const finished = new Date();
  return {
    startedAt: started.toISOString(),
    finishedAt: finished.toISOString(),
    durationMs: finished.getTime() - started.getTime(),
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    peakRssBytes: process.resourceUsage().maxRSS * 1024,
  };
}

export async function readJson(store: ArtifactStore, ref: ArtifactRef, stage: string, limits: JsonLimits = ARTEFACT_JSON_LIMITS): Promise<unknown> {
  const bytes = await store.read(ref);
  if (!bytes.ok) fail('store-error', stage, { code: bytes.error.code, message: bytes.error.message });
  const decoded = decodeJson(bytes.ok ? bytes.value : new Uint8Array(), limits);
  if (!decoded.ok) fail('store-error', stage, { code: 'decode', message: decoded.error.code });
  return decoded.ok ? decoded.value : null;
}

/** A stored snapshot, whatever size the store admits. */
export const readSnapshot = async (store: ArtifactStore, ref: ArtifactRef): Promise<Snapshot> => SnapshotSchema.parse(await readJson(store, ref, 'snapshot', SNAPSHOT_JSON_LIMITS));

export async function storeCanonical(store: ArtifactStore, value: unknown, expected: CanonicalRef | null, stage: string): Promise<CanonicalRef> {
  const put = await store.putCanonical(value);
  if (!put.ok) return fail('store-error', stage, { code: put.error.code, message: put.error.message });
  if (expected !== null && (put.value.sha256 !== expected.sha256 || put.value.size !== expected.size)) fail('store-error', stage, { code: 'ref-mismatch', message: 'stored reference differs from the content reference' });
  return put.value;
}

export interface IngestRunView {
  readonly runId: string;
  readonly manifest: RunManifest;
  readonly snapshot: Snapshot;
  readonly snapshotRef: CanonicalRef;
  readonly recordsRef: CanonicalRef;
  readonly records: CandidateRecordsType;
  readonly candidates: Map<string, { ref: CanonicalRef; candidate: CandidatePath }>;
}

/** Reads an ingest run after its full transitive integrity check (M1-R4); never bypassed. */
export async function readVerifiedIngestRun(store: ArtifactStore, runId: string): Promise<IngestRunView> {
  const verified = await verifyPublishedRun(store, runId);
  if (!verified.ok) return fail(verified.stage === 'store' ? 'store-error' : 'input-error', `ingest-run-${verified.stage}`, ...verified.issues);
  const manifest = verified.value.manifest;
  if (manifest.schema !== 'stratovigil.run-manifest/v0.1') return fail('input-error', 'ingest-run', { code: 'not-an-ingest-run', message: 'the run is not an ingest run' });
  const output = (role: string): CanonicalRef | null => manifest.semantic.outputs.find((o) => o.role === role)?.ref ?? null;
  const snapshotRef = output('snapshot');
  const recordsRef = output('candidate-records');
  if (snapshotRef === null) return fail('input-error', 'ingest-run', { code: 'no-snapshot', message: 'the ingest run has no snapshot' });
  if (recordsRef === null) return fail('input-error', 'ingest-run', { code: 'no-candidates', message: 'the ingest run was published without a candidate set' });
  const snapshot = await readSnapshot(store, snapshotRef);
  const records = CandidateRecords.parse(await readJson(store, recordsRef, 'candidate-records'));
  const candidates = new Map<string, { ref: CanonicalRef; candidate: CandidatePath }>();
  for (const r of records.records) {
    if (r.canonical === null || r.candidateId === null) continue;
    candidates.set(r.candidateId, { ref: r.canonical, candidate: CandidatePath.parse(await readJson(store, r.canonical, 'candidate')) });
  }
  return { runId, manifest, snapshot, snapshotRef, recordsRef, records, candidates };
}

/** Reads a published path run (`validate` or `verify`); the store verifies the manifest and every reference. */
export async function readPathRun(store: ArtifactStore, runId: string, command: 'validate' | 'verify'): Promise<{ run: PublishedRun; manifest: PathRunManifest }> {
  const run = await store.readRun(runId);
  if (!run.ok) return fail('store-error', `${command}-run`, { code: run.error.code, message: run.error.message });
  const manifest = run.value.manifest;
  if (manifest.schema !== PATH_RUN_MANIFEST_SCHEMA || manifest.semantic.command !== command) return fail('input-error', `${command}-run`, { code: 'wrong-run-kind', message: `run ${runId} is not a ${command} run` });
  return { run: run.value, manifest };
}

export function outputRef(manifest: PathRunManifest, role: string): CanonicalRef | null {
  const found = manifest.semantic.outputs.filter((o) => o.role === role);
  return found.length === 1 && found[0] !== undefined ? found[0].ref : null;
}
