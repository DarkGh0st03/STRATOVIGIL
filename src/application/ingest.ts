// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `ingest` command (M1d): synthetic fixture -> raw store -> normalised
 * snapshot and coverage -> structural graph -> candidate records -> run
 * manifest. Offline only (FR03); no AWS access, no evaluator, no verdict.
 *
 * Every raw input is stored before it is interpreted. Any input error stops
 * the run before a manifest exists, so a failure never yields a published
 * (complete) run. Semantic artefacts are deterministic; times and resource
 * use go only into the manifest's execution section. The run manifest is
 * published only after the transitive integrity check (M1-R4) passes.
 */
import path from 'node:path';
import process from 'node:process';
import { FsArtifactStore, FsInputReader, readOperatorFile } from '../adapters/index.js';
import {
  BUNDLE_LIMITS,
  CANDIDATE_LIMITS,
  CONFIG_LIMITS,
  IngestConfig,
  MAX_DOCUMENT_FILES,
  MAX_RETAINED_DOCUMENT_BYTES,
  MAX_TOTAL_DOCUMENT_BYTES,
  RUN_MANIFEST_SCHEMA,
  SNAPSHOT_MANIFEST_SCHEMA,
  Snapshot as SnapshotSchema,
  type AcquisitionStatus,
  type CanonicalRef,
  type DocumentDisposition,
  type RawRef,
  type RunManifest,
  type SnapshotManifest,
} from '../domain/index.js';
import { classifyDocument, normalize, validateBundle } from '../evidence/index.js';
import { canonicalDigest, decodeJson, sha256Hex, type JsonValue } from '../foundation/index.js';
import { buildGraph, validateCandidates } from '../graph/index.js';
import type { InputReadResult, StoreResult } from '../ports/index.js';
import { publishVerifiedRun } from './integrity.js';
import { workspaceProblem } from './workspace.js';
import { INGEST_PROTOCOL, coverageSummaryOf, semanticConfigDigest, semanticConfigOf, semanticVersions } from './semantic-config.js';

export const BUNDLE_FILE = 'bundle.json';

export interface IngestOptions {
  readonly fixture: string;
  readonly config: string;
  readonly workspace: string;
  readonly candidates: string | null;
}

export type IngestOutcome =
  | { readonly kind: 'published'; readonly summary: Record<string, unknown> }
  | { readonly kind: 'input-error'; readonly stage: string; readonly issues: readonly unknown[] }
  | { readonly kind: 'store-error'; readonly stage: string; readonly message: string };

class StageFailure extends Error {
  readonly outcome: IngestOutcome;
  constructor(outcome: IngestOutcome) {
    super('stage failure');
    this.outcome = outcome;
  }
}

function inputError(stage: string, issues: readonly unknown[]): never {
  throw new StageFailure({ kind: 'input-error', stage, issues });
}

function must<T>(stage: string, result: StoreResult<T>): T {
  if (!result.ok) throw new StageFailure({ kind: 'store-error', stage, message: `${result.error.code}: ${result.error.message}` });
  return result.value;
}

/** The workspace must lie outside the tracked source tree, except the ignored `.stratovigil/` folder. */
async function checkWorkspace(workspace: string): Promise<void> {
  const problem = await workspaceProblem(workspace);
  if (problem !== null) inputError('workspace', [problem]);
}

function decodeOrFail(stage: string, bytes: Uint8Array, limits: typeof BUNDLE_LIMITS): JsonValue {
  const decoded = decodeJson(bytes, limits);
  if (!decoded.ok) inputError(stage, [decoded.error]);
  return decoded.value;
}

async function readOrFail(stage: string, read: Promise<InputReadResult>): Promise<Uint8Array> {
  const result = await read;
  if (result.state === 'read') return result.bytes;
  inputError(stage, [{ code: `file-${result.state}`, ...result }]);
}

async function runIngest(options: IngestOptions, started: Date): Promise<Record<string, unknown>> {
  await checkWorkspace(options.workspace);

  const configBytes = await readOrFail('config', readOperatorFile(options.config, CONFIG_LIMITS.maxBytes));
  const parsedConfig = IngestConfig.safeParse(decodeOrFail('config', configBytes, CONFIG_LIMITS));
  if (!parsedConfig.success) inputError('config', parsedConfig.error.issues.slice(0, 20));
  const config = parsedConfig.data;

  let reader: FsInputReader;
  try {
    reader = await FsInputReader.open(options.fixture);
  } catch (error) {
    inputError('fixture', [{ code: 'fixture-directory', message: error instanceof Error ? error.message : String(error) }]);
  }
  let store: FsArtifactStore;
  try {
    store = await FsArtifactStore.open(options.workspace);
  } catch (error) {
    throw new StageFailure({ kind: 'store-error', stage: 'open-store', message: error instanceof Error ? error.message : String(error) });
  }
  try {
    const configRaw = must('store-config', await store.putRaw(configBytes));
    const bundleBytes = await readOrFail('bundle', reader.read(BUNDLE_FILE, BUNDLE_LIMITS.maxBytes));
    const bundleRaw = must('store-bundle', await store.putRaw(bundleBytes));
    const validated = validateBundle(decodeOrFail('bundle', bundleBytes, BUNDLE_LIMITS));
    if (!validated.ok) inputError('bundle', validated.issues);
    if (validated.value.documentFiles.length > MAX_DOCUMENT_FILES) {
      inputError('documents', [{ code: 'limit-document-files', message: `more than ${String(MAX_DOCUMENT_FILES)} document files` }]);
    }

    const digest = semanticConfigDigest(config);
    const configuration = must('store-semantic-config', await store.putCanonical(semanticConfigOf(config)));

    // Documents: raw bytes first, then classification. Rejected bytes are kept; oversized ones are not.
    const documents = new Map<string, DocumentDisposition>();
    const documentInputs: { role: string; file: string; ref: RawRef }[] = [];
    let retained = 0;
    for (const file of validated.value.documentFiles) {
      const read = await reader.read(file, MAX_RETAINED_DOCUMENT_BYTES);
      if (read.state !== 'read') {
        const reason = read.state === 'over-bound' ? 'over-retention-bound' : read.state === 'refused' ? 'path-refused' : read.state === 'missing' ? 'missing-file' : 'unreadable';
        const message = read.state === 'refused' ? read.reason : read.state === 'unreadable' ? read.message : read.state;
        documents.set(file, { state: 'not-retained', file, reason, observedSize: read.state === 'over-bound' ? read.size : null, message });
        continue;
      }
      if (retained + read.bytes.byteLength > MAX_TOTAL_DOCUMENT_BYTES) {
        documents.set(file, { state: 'not-retained', file, reason: 'over-retention-bound', observedSize: read.bytes.byteLength, message: 'aggregate retention bound reached' });
        continue;
      }
      retained += read.bytes.byteLength;
      const raw = must('store-document', await store.putRaw(read.bytes));
      documentInputs.push({ role: 'policy-document', file, ref: raw });
      const classified = classifyDocument(read.bytes);
      if (classified.state === 'accepted') {
        const canonical = must('store-document', await store.putCanonical(classified.value));
        if (canonical.sha256 !== sha256Hex(classified.canonical)) throw new Error('internal: canonical digest mismatch');
        documents.set(file, { state: 'accepted', file, raw, canonical, grammar: 'not-validated' });
      } else {
        const e = classified.error;
        documents.set(file, { state: 'rejected', file, raw, category: e.category, code: e.code, message: e.message, pointer: e.pointer });
      }
    }

    const snapshot = normalize({ validated: validated.value, bundleRaw, config, semanticConfigDigest: digest, documents });
    if (!SnapshotSchema.safeParse(snapshot).success) throw new Error('internal: snapshot violates its schema');
    const snapshotRef = must('store-snapshot', await store.putCanonical(snapshot));

    const byStatus = new Map<AcquisitionStatus, number>();
    for (const entry of snapshot.coverage) byStatus.set(entry.status, (byStatus.get(entry.status) ?? 0) + 1);
    const rawInputs = [{ role: 'fixture-bundle', file: BUNDLE_FILE, ref: bundleRaw }, ...documentInputs];
    const snapshotManifest: SnapshotManifest = {
      schema: SNAPSHOT_MANIFEST_SCHEMA,
      protocol: { ...INGEST_PROTOCOL },
      inputOrigin: 'synthetic',
      analysisAsOf: config.analysisAsOf,
      rawInputs,
      snapshot: snapshotRef,
      coverageSummary: coverageSummaryOf(snapshot.coverage),
      versions: semanticVersions(),
      assumptions: config.assumptions,
      semanticConfigDigest: digest,
    };
    const snapshotManifestRef = must('store-snapshot-manifest', await store.putCanonical(snapshotManifest));
    const graph = buildGraph(snapshot, snapshotRef);
    const graphRef = must('store-graph', await store.putCanonical(graph));

    const inputs = [{ role: 'ingest-config', file: path.basename(options.config), ref: configRaw }, ...rawInputs];
    const outputs: { role: string; ref: CanonicalRef }[] = [
      { role: 'snapshot', ref: snapshotRef },
      { role: 'snapshot-manifest', ref: snapshotManifestRef },
      { role: 'graph', ref: graphRef },
    ];
    let candidateSummary: Record<string, number> | null = null;
    if (options.candidates !== null) {
      const candidateBytes = await readOrFail('candidates', readOperatorFile(options.candidates, CANDIDATE_LIMITS.maxBytes));
      const candidateRaw = must('store-candidates', await store.putRaw(candidateBytes));
      inputs.push({ role: 'candidate-set', file: path.basename(options.candidates), ref: candidateRaw });
      const result = validateCandidates(decodeOrFail('candidates', candidateBytes, CANDIDATE_LIMITS), snapshot, snapshotRef, candidateRaw);
      if (!result.ok) inputError('candidates', result.issues);
      for (const value of result.value.canonicalValues) must('store-candidate', await store.putCanonical(value));
      for (const record of result.value.records.records) {
        if (record.canonical !== null) must('verify-candidate', await store.verify(record.canonical));
      }
      outputs.push({ role: 'candidate-records', ref: must('store-candidate-records', await store.putCanonical(result.value.records)) });
      candidateSummary = {};
      for (const record of result.value.records.records) candidateSummary[record.outcome] = (candidateSummary[record.outcome] ?? 0) + 1;
    }

    const semantic: RunManifest['semantic'] = {
      command: 'ingest',
      inputs,
      configuration,
      semanticConfigDigest: digest,
      versions: semanticVersions(),
      outputs,
      outcome: snapshot.blockers.length === 0 ? 'snapshot-published' : 'snapshot-published-with-gaps',
      validityGates: [{ gate: 'evidence-profile-gate (MC7)', status: 'not-run', note: 'not implemented in M1' }],
    };
    const semanticDigest = canonicalDigest(semantic);
    if (!semanticDigest.ok) throw new Error(semanticDigest.error);
    const finished = new Date();
    const manifest: RunManifest = {
      schema: RUN_MANIFEST_SCHEMA,
      semantic,
      semanticDigest: semanticDigest.value,
      execution: {
        startedAt: started.toISOString(),
        finishedAt: finished.toISOString(),
        durationMs: finished.getTime() - started.getTime(),
        node: process.version,
        platform: `${process.platform}-${process.arch}`,
        peakRssBytes: process.resourceUsage().maxRSS * 1024,
      },
    };
    // Published only after the transitive integrity of every artefact holds (M1-R4).
    const verified = await publishVerifiedRun(store, manifest);
    if (!verified.ok) {
      throw new StageFailure({ kind: 'store-error', stage: verified.stage === 'integrity' ? 'integrity' : 'publish-run', message: verified.issues.map((i) => `${i.code}: ${i.message}`).join('; ') });
    }
    const published = verified.value;
    const slotStatus: Record<string, number> = {};
    for (const slot of snapshot.policySlots) slotStatus[slot.status] = (slotStatus[slot.status] ?? 0) + 1;
    return {
      result: 'run-published',
      note: 'ingestion only: no authorisation verdict is produced in M1',
      runId: published.runId,
      semanticDigest: semanticDigest.value,
      semanticConfigDigest: digest,
      outcome: semantic.outcome,
      outputs: Object.fromEntries(outputs.map((o) => [o.role, o.ref.sha256])),
      counts: {
        observations: snapshot.observations.length,
        outOfScopeObservations: snapshot.observations.filter((o) => o.scope.state === 'out-of-scope').length,
        identities: snapshot.identities.length,
        conflicts: snapshot.conflicts.length,
        policySlots: slotStatus,
        coverage: Object.fromEntries(byStatus),
        graphNodes: graph.nodes.length,
        graphEdges: graph.edges.length,
        candidates: candidateSummary,
      },
      blockers: snapshot.blockers.map((b) => b.code),
    };
  } finally {
    await store.dispose();
  }
}

export async function ingest(options: IngestOptions): Promise<IngestOutcome> {
  try {
    return { kind: 'published', summary: await runIngest(options, new Date()) };
  } catch (error) {
    if (error instanceof StageFailure) return error.outcome;
    throw error;
  }
}
