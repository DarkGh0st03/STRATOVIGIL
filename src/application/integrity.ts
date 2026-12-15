// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Transitive artefact integrity of an ingest run (M1-R4).
 *
 * The store verifies the objects a run manifest names directly. This module
 * also follows the references inside those objects, for the M1 artefact
 * types only, and checks that the artefacts agree with one another:
 *
 *  - role cardinality of the manifest inputs and outputs;
 *  - the semantic configuration: raw configuration, stored semantic
 *    configuration object and every recorded digest agree;
 *  - the snapshot: bundle and document references, raw and canonical policy
 *    documents (reclassified from their raw bytes), and the snapshot itself
 *    re-derived from the stored inputs;
 *  - the snapshot manifest, the graph (re-derived) and the candidate records
 *    (re-derived; every candidate object present and matching its record).
 *
 * Traversal is schema-driven and bounded (INTEGRITY_LIMITS): no object is
 * discovered by recursive search. This is artefact integrity verification for
 * this build, not the independent semantic verifier of later milestones;
 * hash integrity is not source authenticity, and a document that was not
 * retained (over the bound, refused, missing) cannot be re-checked against
 * the original file.
 */
import {
  CANDIDATE_LIMITS,
  CONFIG_LIMITS,
  BUNDLE_LIMITS,
  CandidatePath,
  CandidateRecords,
  GraphModel,
  IngestConfig,
  MAX_STORED_OBJECT_BYTES,
  Snapshot as SnapshotSchema,
  SnapshotManifest as SnapshotManifestSchema,
  type ArtifactRef,
  type CanonicalRef,
  type DocumentDisposition,
  RUN_MANIFEST_SCHEMA,
  type AnyRunManifest,
  type RunManifest,
  type Snapshot,
} from '../domain/index.js';
import { classifyDocument, normalize, validateBundle } from '../evidence/index.js';
import { canonicalDigest, canonicalize, decodeJson, sha256Hex, type JsonLimits, type JsonValue } from '../foundation/index.js';
import { buildGraph, validateCandidates } from '../graph/index.js';
import type { ArtifactStore, PublishedRun, StoreResult } from '../ports/index.js';
import { INGEST_PROTOCOL, coverageSummaryOf, semanticConfigDigest, semanticConfigOf, semanticVersions } from './semantic-config.js';

/** Explicit traversal bounds. */
export const INTEGRITY_LIMITS = Object.freeze({
  /** References named by the manifest plus references followed inside artefacts. */
  maxReferences: 20_000,
  /** Object reads (each verified by the store). */
  maxObjectReads: 20_000,
});

const OBJECT_LIMITS: JsonLimits = Object.freeze({
  maxBytes: MAX_STORED_OBJECT_BYTES,
  maxDepth: 64,
  maxStringLength: MAX_STORED_OBJECT_BYTES,
  maxMembers: 100_000,
  maxElements: 10_000_000,
  maxNodes: 50_000_000,
  maxNumberLength: 64,
});

export interface IntegrityIssue {
  readonly code: string;
  readonly message: string;
}

export type IntegrityResult =
  | { readonly ok: true; readonly value: { readonly referencesChecked: number; readonly objectReads: number } }
  | { readonly ok: false; readonly issues: readonly IntegrityIssue[] };

class IntegrityFailure extends Error {
  readonly issue: IntegrityIssue;
  constructor(issue: IntegrityIssue) {
    super(issue.message);
    this.issue = issue;
  }
}

function fail(code: string, message: string): never {
  throw new IntegrityFailure({ code, message });
}

function text(value: unknown): string {
  const t = canonicalize(value);
  if (!t.ok) fail('not-canonical', t.error);
  return t.value;
}

function digest(value: unknown): string {
  const d = canonicalDigest(value);
  if (!d.ok) fail('not-canonical', d.error);
  return d.value;
}

const sameRef = (a: ArtifactRef, b: ArtifactRef): boolean => a.kind === b.kind && a.sha256 === b.sha256 && a.size === b.size;

class Walker {
  references = 0;
  reads = 0;
  private readonly store: ArtifactStore;
  constructor(store: ArtifactStore) {
    this.store = store;
  }

  count(n = 1): void {
    this.references += n;
    if (this.references > INTEGRITY_LIMITS.maxReferences) fail('limit-references', `more than ${String(INTEGRITY_LIMITS.maxReferences)} references`);
  }

  async bytes(ref: ArtifactRef, what: string): Promise<Uint8Array> {
    this.reads += 1;
    if (this.reads > INTEGRITY_LIMITS.maxObjectReads) fail('limit-reads', `more than ${String(INTEGRITY_LIMITS.maxObjectReads)} object reads`);
    const read = await this.store.read(ref);
    if (!read.ok) fail(`${what}-${read.error.code}`, `${what} ${ref.kind}:${ref.sha256}: ${read.error.message}`);
    return read.value;
  }

  async json(ref: ArtifactRef, what: string, limits: JsonLimits = OBJECT_LIMITS): Promise<JsonValue> {
    const decoded = decodeJson(await this.bytes(ref, what), limits);
    if (!decoded.ok) fail(`${what}-decode`, `${what} does not decode: ${decoded.error.code}`);
    return decoded.value;
  }

  async parsed<T>(ref: ArtifactRef, what: string, schema: { safeParse(v: unknown): { success: true; data: T } | { success: false } }, limits?: JsonLimits): Promise<T> {
    const result = schema.safeParse(await this.json(ref, what, limits));
    if (!result.success) fail(`${what}-schema`, `${what} does not match its schema`);
    return result.data;
  }
}

function one<T extends { role: string }>(list: readonly T[], role: string, where: string): T {
  const found = list.filter((e) => e.role === role);
  const first = found[0];
  if (found.length !== 1 || first === undefined) fail('role-cardinality', `${where} must have exactly one ${role} (found ${String(found.length)})`);
  return first;
}

/** Dispositions named by the snapshot, keyed by file; one file has one disposition. */
function dispositionsOf(snapshot: Snapshot): Map<string, DocumentDisposition> {
  const out = new Map<string, DocumentDisposition>();
  const all = [
    ...snapshot.observations.flatMap((o) => o.documents),
    ...snapshot.policySlots.flatMap((s) => (s.content.state === 'document' ? [s.content.document] : [])),
  ];
  for (const d of all) {
    const existing = out.get(d.file);
    if (existing !== undefined && text(existing) !== text(d)) fail('snapshot-documents', `document ${d.file} has inconsistent dispositions`);
    out.set(d.file, d);
  }
  return out;
}

async function check(store: ArtifactStore, manifest: RunManifest): Promise<{ referencesChecked: number; objectReads: number }> {
  const w = new Walker(store);
  const { semantic } = manifest;
  w.count(semantic.inputs.length + semantic.outputs.length + 1);

  // Role cardinality.
  const allowedInputs = new Set(['ingest-config', 'fixture-bundle', 'policy-document', 'candidate-set']);
  for (const input of semantic.inputs) if (!allowedInputs.has(input.role)) fail('role-cardinality', `unexpected input role ${input.role}`);
  const allowedOutputs = new Set(['snapshot', 'snapshot-manifest', 'graph', 'candidate-records']);
  for (const output of semantic.outputs) if (!allowedOutputs.has(output.role)) fail('role-cardinality', `unexpected output role ${output.role}`);
  const configInput = one(semantic.inputs, 'ingest-config', 'inputs');
  const bundleInput = one(semantic.inputs, 'fixture-bundle', 'inputs');
  const candidateInputs = semantic.inputs.filter((i) => i.role === 'candidate-set');
  const candidateOutputs = semantic.outputs.filter((o) => o.role === 'candidate-records');
  if (candidateInputs.length > 1 || candidateInputs.length !== candidateOutputs.length) {
    fail('role-cardinality', 'candidate records exist exactly when one candidate set was given');
  }
  const snapshotRef = one(semantic.outputs, 'snapshot', 'outputs').ref;
  const snapshotManifestRef = one(semantic.outputs, 'snapshot-manifest', 'outputs').ref;
  const graphRef = one(semantic.outputs, 'graph', 'outputs').ref;

  // Versions: this verifier re-derives artefacts with this build only.
  if (text(semantic.versions) !== text(semanticVersions())) fail('version-mismatch', 'run versions differ from this build; re-derivation is not possible');

  // Semantic configuration.
  const config = await w.parsed(configInput.ref, 'ingest-config', IngestConfig, CONFIG_LIMITS);
  const configDigest = semanticConfigDigest(config);
  if (semantic.semanticConfigDigest !== configDigest) fail('config-digest', 'manifest semantic configuration digest does not match the raw configuration');
  if (semantic.configuration.sha256 !== configDigest) fail('config-digest', 'configuration object is not the semantic configuration of the raw configuration');
  const stored = await w.json(semantic.configuration, 'semantic-config');
  // Equality with the semantic configuration also fixes its schema (SEMANTIC_CONFIG_SCHEMA).
  if (text(stored) !== text(semanticConfigOf(config))) fail('config-digest', 'configuration object differs from the semantic configuration');

  // Snapshot and its documents.
  const snapshot = await w.parsed(snapshotRef, 'snapshot', SnapshotSchema);
  if (snapshot.semanticConfigDigest !== configDigest) fail('config-digest', 'snapshot semantic configuration digest differs');
  if (snapshot.analysisAsOf !== config.analysisAsOf) fail('snapshot-config', 'snapshot analysis time differs from the configuration');
  if (text(snapshot.scope) !== text(config.scope)) fail('snapshot-config', 'snapshot scope differs from the configuration');
  if (!sameRef(snapshot.bundleRaw, bundleInput.ref)) fail('snapshot-inputs', 'snapshot bundle reference is not the run bundle input');
  w.count(snapshot.observations.length);
  for (const o of snapshot.observations) if (!sameRef(o.bundleRaw, bundleInput.ref)) fail('snapshot-inputs', `observation ${o.observationId} names another bundle`);

  const documentInputs = semantic.inputs.filter((i) => i.role === 'policy-document');
  const dispositions = dispositionsOf(snapshot);
  w.count(dispositions.size);
  const matched = new Set<number>();
  for (const d of [...dispositions.values()].sort((a, b) => (a.file < b.file ? -1 : 1))) {
    if (d.state === 'not-retained') {
      if (documentInputs.some((i) => i.file === d.file)) fail('snapshot-documents', `document ${d.file} is not retained but is a run input`);
      continue;
    }
    const index = documentInputs.findIndex((i) => i.file === d.file && sameRef(i.ref, d.raw));
    if (index < 0) fail('snapshot-documents', `document ${d.file} raw reference is not a run input`);
    matched.add(index);
    const bytes = await w.bytes(d.raw, 'policy-document');
    const classified = classifyDocument(bytes);
    if (d.state === 'accepted') {
      if (classified.state !== 'accepted') fail('document-classification', `document ${d.file} no longer classifies as accepted`);
      const expected: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(classified.canonical), size: classified.canonical.byteLength };
      if (!sameRef(expected, d.canonical)) fail('document-classification', `document ${d.file} canonical reference does not match its raw bytes`);
      await w.bytes(d.canonical, 'canonical-document');
    } else if (classified.state !== 'rejected' || classified.error.code !== d.code) {
      fail('document-classification', `document ${d.file} rejection does not reproduce`);
    }
  }
  if (matched.size !== documentInputs.length) fail('snapshot-documents', 'a policy-document input is not named by the snapshot');

  // Re-derive the snapshot from the stored inputs.
  const bundle = validateBundle(await w.json(bundleInput.ref, 'fixture-bundle', BUNDLE_LIMITS));
  if (!bundle.ok) fail('snapshot-inputs', 'stored bundle no longer validates');
  if (text(bundle.value.documentFiles) !== text([...dispositions.keys()].sort())) fail('snapshot-documents', 'snapshot documents differ from the bundle document files');
  const again = normalize({ validated: bundle.value, bundleRaw: bundleInput.ref, config, semanticConfigDigest: configDigest, documents: dispositions });
  if (digest(again) !== snapshotRef.sha256) fail('snapshot-not-reproducible', 'snapshot does not re-derive from its inputs');

  // Snapshot manifest.
  const sm = await w.parsed(snapshotManifestRef, 'snapshot-manifest', SnapshotManifestSchema);
  if (!sameRef(sm.snapshot, snapshotRef)) fail('snapshot-manifest', 'snapshot manifest names another snapshot');
  const rawInputs = semantic.inputs.filter((i) => i.role === 'fixture-bundle' || i.role === 'policy-document');
  if (text(sm.rawInputs) !== text(rawInputs)) fail('snapshot-manifest', 'snapshot manifest raw inputs differ from the run inputs');
  if (sm.semanticConfigDigest !== configDigest) fail('config-digest', 'snapshot manifest semantic configuration digest differs');
  if (sm.analysisAsOf !== config.analysisAsOf) fail('snapshot-manifest', 'snapshot manifest analysis time differs');
  if (text(sm.versions) !== text(semantic.versions)) fail('snapshot-manifest', 'snapshot manifest versions differ');
  if (text(sm.assumptions) !== text(config.assumptions)) fail('snapshot-manifest', 'snapshot manifest assumptions differ');
  // M1-R4.1: summary and protocol metadata must match the snapshot and this ingestion protocol
  // (the input origin is the schema literal 'synthetic').
  if (text(sm.protocol) !== text(INGEST_PROTOCOL)) fail('snapshot-manifest-protocol', 'snapshot manifest protocol identity or version differs from the ingestion protocol');
  if (text(sm.coverageSummary) !== text(coverageSummaryOf(snapshot.coverage))) fail('snapshot-manifest-coverage', 'snapshot manifest coverage summary differs from the snapshot coverage');

  // Graph.
  const graph = await w.parsed(graphRef, 'graph', GraphModel);
  if (!sameRef(graph.snapshot, snapshotRef)) fail('graph', 'graph is bound to another snapshot');
  w.count(graph.edges.length);
  const nodes = new Set(graph.nodes.map((n) => n.nodeId));
  for (const e of graph.edges) if (!nodes.has(e.from) || !nodes.has(e.to)) fail('graph', `edge ${e.edgeId} has a dangling endpoint`);
  if (digest(buildGraph(snapshot, snapshotRef)) !== graphRef.sha256) fail('graph-not-reproducible', 'graph does not re-derive from the snapshot');

  // Candidate records and candidate objects.
  const candidateInput = candidateInputs[0];
  const recordsOutput = candidateOutputs[0];
  if (candidateInput !== undefined && recordsOutput !== undefined) {
    const records = await w.parsed(recordsOutput.ref, 'candidate-records', CandidateRecords);
    if (!sameRef(records.snapshot, snapshotRef)) fail('candidate-records', 'candidate records are bound to another snapshot');
    if (!sameRef(records.candidateSetRaw, candidateInput.ref)) fail('candidate-records', 'candidate records name another candidate set');
    w.count(records.records.length);
    for (const record of records.records) {
      if (record.canonical === null) continue;
      const candidate = await w.parsed(record.canonical, 'candidate', CandidatePath);
      if (candidate.candidateId !== record.candidateId) fail('candidate-records', `candidate object ${record.canonical.sha256} has another id`);
    }
    const result = validateCandidates(await w.json(candidateInput.ref, 'candidate-set', CANDIDATE_LIMITS), snapshot, snapshotRef, candidateInput.ref);
    if (!result.ok || digest(result.value.records) !== recordsOutput.ref.sha256) fail('candidates-not-reproducible', 'candidate records do not re-derive from the candidate set');
  }

  // Run outcome follows the snapshot blockers.
  const outcome = snapshot.blockers.length === 0 ? 'snapshot-published' : 'snapshot-published-with-gaps';
  if (semantic.outcome !== outcome) fail('run-outcome', 'run outcome does not follow the snapshot blockers');
  return { referencesChecked: w.references, objectReads: w.reads };
}

/** Checks the transitive integrity and mutual consistency of an ingest run's artefacts. */
export async function checkRunIntegrity(store: ArtifactStore, manifest: AnyRunManifest): Promise<IntegrityResult> {
  if (manifest.schema !== RUN_MANIFEST_SCHEMA) return { ok: false, issues: [{ code: 'not-an-ingest-run', message: `run manifest ${manifest.schema} is not an ingest run` }] };
  try {
    return { ok: true, value: await check(store, manifest) };
  } catch (error) {
    if (error instanceof IntegrityFailure) return { ok: false, issues: [error.issue] };
    throw error;
  }
}

export type VerifiedRunResult =
  | { readonly ok: true; readonly value: PublishedRun }
  | { readonly ok: false; readonly stage: 'store' | 'integrity'; readonly issues: readonly IntegrityIssue[] };

function storeFailure(result: StoreResult<unknown> & { ok: false }): VerifiedRunResult {
  return { ok: false, stage: 'store', issues: [{ code: result.error.code, message: result.error.message }] };
}

/** Publishes a run only after its transitive integrity holds. */
export async function publishVerifiedRun(store: ArtifactStore, manifest: RunManifest): Promise<VerifiedRunResult> {
  const checked = await checkRunIntegrity(store, manifest);
  if (!checked.ok) return { ok: false, stage: 'integrity', issues: checked.issues };
  const published = await store.publishRun(manifest);
  return published.ok ? { ok: true, value: published.value } : storeFailure(published);
}

/** Reads a published run and verifies it transitively. */
export async function verifyPublishedRun(store: ArtifactStore, runId: string): Promise<VerifiedRunResult> {
  const run = await store.readRun(runId);
  if (!run.ok) return storeFailure(run);
  const checked = await checkRunIntegrity(store, run.value.manifest);
  return checked.ok ? { ok: true, value: run.value } : { ok: false, stage: 'integrity', issues: checked.issues };
}
