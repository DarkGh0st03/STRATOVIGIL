// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Group-evidence manifest and lineage of a v0.2 adapter output (M4a).
 *
 * `publishGroupEvidence` links normalized IAM group evidence to one verified
 * ingest run: it verifies the run (`verifyIngestRunAnchor`), normalizes the group
 * bundle under its configuration, checks that the group evidence is judged at
 * the time and in the scope of the run, stores the group bundle, the
 * configuration, the retained documents and the normalized evidence, and
 * stores a group-evidence manifest (`domain/group-overlay-adapter.ts`) that
 * binds them. The manifest is a canonical object: its identity is the
 * SHA-256 of its RFC 8785 bytes, computed here: a reference the store answers
 * with is only compared with it. The ingest run manifest is not changed and
 * does not contain group evidence.
 *
 * `verifyGroupAdapterLineage` takes that identity as its trust anchor and a
 * v0.2 output. It establishes, or rejects with a typed status:
 *
 * - the manifest is the canonical object the anchor names, of a supported
 *   schema;
 * - the M1 part: the embedded v0.1 output passes the accepted v0.1 lineage
 *   verification (`verifyM1AdapterLineage`) against the ingest run the
 *   manifest names, with the M1 document selection the v0.2 output records,
 *   and the run's semantic digest is the one the manifest names;
 * - the group part: the bundle, configuration, documents and evidence the
 *   manifest names are read and checked against their references; the
 *   configuration digest is derived again from the configuration; the
 *   normalization version is supported; the v0.2 output names the same
 *   bundle, configuration digest and evidence; every retained group
 *   document is bound by the manifest and reproduced from its bytes;
 * - reproduction: the output is computed again from the verified material
 *   and the recorded selections, and its canonical bytes must equal the
 *   supplied output's canonical bytes, compared byte by byte.
 *
 * Coverage: complete only when every document of both sources was
 * reproduced from its bytes. Partial coverage needs an explicit request and
 * is reported as such; a missing retained object is missing evidence.
 *
 * Trust boundary: the anchor is the manifest identity the caller supplies.
 * Every digest inside the manifest and the output is checked against bytes
 * read from the store; no caller-supplied digest combination is trusted.
 * Recording the selection binds the artefact to it; it does not
 * authenticate the historical execution, its sources or the store.
 */
import {
  BUNDLE_LIMITS,
  CONFIG_LIMITS,
  GROUP_EVIDENCE_MANIFEST_LIMITS,
  GROUP_EVIDENCE_MANIFEST_SCHEMA,
  GROUP_OVERLAY_ADAPTER_SCHEMA,
  GroupEvidence,
  GroupEvidenceConfig,
  GroupEvidenceManifest,
  IngestConfig,
  MAX_DOCUMENT_FILES,
  MAX_RETAINED_DOCUMENT_BYTES,
  MAX_STORED_OBJECT_BYTES,
  MAX_TOTAL_DOCUMENT_BYTES,
  type ArtifactRef,
  type CanonicalRef,
  type DocumentDisposition,
  type GroupOverlayAdapterOutput,
  type RawRef,
} from '../domain/index.js';
import {
  GROUP_EVIDENCE_VERSION,
  adaptGroupEvidenceOver,
  checkDocument,
  classifyDocument,
  groupConfigDigest,
  isValidatedGroupAdapterOutput,
  normalizeGroupEvidence,
  readGroupAdapterOutput,
  serializeGroupAdapterOutput,
  validateGroupAdapterOutput,
  validateGroupBundle,
} from '../evidence/index.js';
import { canonicalBytes, decodeJson, sha256Hex, type JsonLimits } from '../foundation/index.js';
import type { ArtifactStore, StoreError } from '../ports/index.js';
import { verifyIngestRunAnchor, verifyM1AdapterLineage, type M1AdapterLineage } from './adapter-lineage.js';

/** Version of the group lineage rules implemented here. */
export const GROUP_ADAPTER_LINEAGE_VERSION = '0.3.0';

/** Bounds of one group lineage verification (the M1 part keeps the v0.1 lineage bounds). */
export const GROUP_ADAPTER_LINEAGE_LIMITS = Object.freeze({
  maxManifestBytes: 4 * 1024 * 1024,
  maxOutputBytes: 32 * 1024 * 1024,
  maxDocuments: MAX_DOCUMENT_FILES,
  /**
   * Bytes read for the group part: manifest, bundle, group and ingest configuration, evidence and documents, each counted
   * before it is read. The nested v0.1 lineage counts its own reads against its own bound; the two are not one shared limit.
   */
  maxReadBytes: 4 * 1024 * 1024 + BUNDLE_LIMITS.maxBytes + 2 * CONFIG_LIMITS.maxBytes + MAX_STORED_OBJECT_BYTES + MAX_TOTAL_DOCUMENT_BYTES,
});

const L = GROUP_ADAPTER_LINEAGE_LIMITS;

export type GroupAdapterLineageStatus = 'verified' | 'inconsistent' | 'insufficient-evidence' | 'unsupported' | 'bounds';

export const GROUP_ADAPTER_LINEAGE_ISSUE_CODES = [
  'invalid-request',
  'output-invalid',
  'output-version',
  'manifest-unavailable',
  'manifest-mismatch',
  'manifest-version',
  'ingest-lineage',
  'run-mismatch',
  'object-unavailable',
  'object-mismatch',
  'bundle-mismatch',
  'config-mismatch',
  'normalization-version',
  'evidence-mismatch',
  'documents-mismatch',
  'selection-not-bound',
  'documents-unavailable',
  'not-reproduced',
  'limit',
] as const;

export type GroupAdapterLineageIssueCode = (typeof GROUP_ADAPTER_LINEAGE_ISSUE_CODES)[number];

export interface GroupAdapterLineageIssue {
  readonly code: GroupAdapterLineageIssueCode;
  readonly message: string;
}

export interface GroupAdapterLineageRequest {
  readonly store: ArtifactStore;
  /** The trust anchor: the reference of the group-evidence manifest (SHA-256 of its canonical bytes, and size). */
  readonly groupManifest: CanonicalRef;
  /** A v0.2 output: serialized bytes or an in-memory value. */
  readonly output: unknown;
  /** Accept group or M1 documents that were never retained (partial coverage). Default false. */
  readonly allowUnavailableDocuments?: boolean;
}

export interface GroupDocumentLineage {
  readonly file: string;
  readonly state: DocumentDisposition['state'];
  readonly verification: 'reproduced' | 'unavailable';
  /** Whether the file is in the selection the output records (bound by its digest). */
  readonly inSelection: boolean;
}

export interface GroupAdapterLineage {
  readonly status: 'verified';
  readonly verifierVersion: string;
  readonly groupManifest: CanonicalRef;
  /** The v0.1 lineage of the embedded M1 output, with the recorded M1 selection. */
  readonly m1: M1AdapterLineage;
  readonly group: {
    readonly bundle: RawRef;
    readonly configuration: { readonly raw: RawRef; readonly semanticConfigDigest: string };
    readonly normalizationVersion: string;
    readonly evidence: CanonicalRef;
  };
  readonly output: { readonly artifactDigest: string; readonly bytes: number };
  /** `complete` only when every document of both sources was reproduced from its bytes. */
  readonly coverage: 'complete' | 'partial';
  readonly documents: {
    readonly named: number;
    readonly reproduced: number;
    readonly unavailable: number;
    /** The selection as the output records it: bound by the artefact digest, by name. */
    readonly selection: { readonly source: 'recorded'; readonly binding: 'files'; readonly files: readonly string[] };
    readonly entries: readonly GroupDocumentLineage[];
  };
}

export type GroupAdapterLineageResult =
  | { readonly ok: true; readonly value: GroupAdapterLineage }
  | { readonly ok: false; readonly status: Exclude<GroupAdapterLineageStatus, 'verified'>; readonly issues: readonly GroupAdapterLineageIssue[] };

// ---------------------------------------------------------------------------
// Helpers

class Failure extends Error {
  readonly status: Exclude<GroupAdapterLineageStatus, 'verified'>;
  readonly issue: GroupAdapterLineageIssue;
  constructor(status: Exclude<GroupAdapterLineageStatus, 'verified'>, issue: GroupAdapterLineageIssue) {
    super(issue.message);
    this.status = status;
    this.issue = issue;
  }
}

function fail(status: Exclude<GroupAdapterLineageStatus, 'verified'>, code: GroupAdapterLineageIssueCode, message: string): never {
  throw new Failure(status, { code, message: message.length > 1024 ? message.slice(0, 1024) : message });
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

const sameRef = (a: ArtifactRef, b: ArtifactRef): boolean => a.kind === b.kind && a.sha256 === b.sha256 && a.size === b.size;
const refText = (r: ArtifactRef): string => `${r.kind}:${r.sha256}:${String(r.size)}`;

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

function storeStatus(error: StoreError): Exclude<GroupAdapterLineageStatus, 'verified'> {
  if (error.code === 'missing' || error.code === 'io') return 'insufficient-evidence';
  if (error.code === 'too-large') return 'bounds';
  return 'inconsistent';
}

/** Reads through the store, checking each object against its reference and counting it against the read bound before the read. */
class BudgetedReader {
  private readonly store: ArtifactStore;
  private readBytes = 0;
  constructor(store: ArtifactStore) {
    this.store = store;
  }
  async read(ref: ArtifactRef, what: string, maxBytes: number): Promise<Uint8Array> {
    if (ref.size > maxBytes) fail('bounds', 'limit', `${what} ${refText(ref)} exceeds ${String(maxBytes)} bytes`);
    if (this.readBytes + ref.size > L.maxReadBytes) fail('bounds', 'limit', `the verification would read more than ${String(L.maxReadBytes)} bytes`);
    this.readBytes += ref.size;
    const read = await this.store.read(ref);
    if (!read.ok) {
      const status = storeStatus(read.error);
      return fail(status, status === 'inconsistent' ? 'object-mismatch' : status === 'bounds' ? 'limit' : 'object-unavailable', `${what} ${refText(ref)}: ${read.error.message}`);
    }
    if (read.value.byteLength !== ref.size || sha256Hex(read.value) !== ref.sha256) fail('inconsistent', 'object-mismatch', `${what} ${refText(ref)}: the store returned bytes that are not the referenced object`);
    return read.value;
  }
}

function decoded(bytes: Uint8Array, limits: JsonLimits, what: string): unknown {
  const d = decodeJson(bytes, limits);
  if (!d.ok) return fail(d.error.category === 'out-of-bound' ? 'bounds' : 'inconsistent', d.error.category === 'out-of-bound' ? 'limit' : 'object-mismatch', `${what} does not decode: ${d.error.message}`);
  return d.value;
}

const STORED_LIMITS: JsonLimits = Object.freeze({ maxBytes: MAX_STORED_OBJECT_BYTES, maxDepth: 64, maxStringLength: 1024 * 1024, maxMembers: 100_000, maxElements: 1_000_000, maxNodes: 20_000_000, maxNumberLength: 64 });
const MANIFEST_LIMITS: JsonLimits = Object.freeze({ maxBytes: L.maxManifestBytes, maxDepth: 8, maxStringLength: 4096, maxMembers: 16, maxElements: L.maxDocuments, maxNodes: 200_000, maxNumberLength: 32 });

/** The v0.2 output, validated by the adapter module; the version is told apart from other defects. */
function adapterOutput(output: unknown): GroupOverlayAdapterOutput {
  if (isValidatedGroupAdapterOutput(output)) return output;
  let value: unknown = output;
  if (output instanceof Uint8Array) {
    if (output.byteLength > L.maxOutputBytes) fail('bounds', 'limit', `the output exceeds ${String(L.maxOutputBytes)} bytes`);
    const read = readGroupAdapterOutput(output);
    if (read.ok) return read.value;
    const d = decodeJson(output, { maxBytes: L.maxOutputBytes, maxDepth: 64, maxStringLength: 8192, maxMembers: 64, maxElements: 100_000, maxNodes: 4_000_000, maxNumberLength: 64 });
    value = d.ok ? d.value : null;
    if (!d.ok) fail('inconsistent', 'output-invalid', `the output does not decode: ${read.issues[0]?.message ?? ''}`);
  }
  const schema = typeof value === 'object' && value !== null ? (value as { schema?: unknown }).schema : undefined;
  if (typeof schema === 'string' && schema !== GROUP_OVERLAY_ADAPTER_SCHEMA && schema.startsWith('stratovigil.m1-group-overlay-adapter/')) fail('unsupported', 'output-version', `output schema ${schema} is not supported (supported: ${GROUP_OVERLAY_ADAPTER_SCHEMA})`);
  const checked = validateGroupAdapterOutput(value);
  const unsupported = checked.ok ? undefined : checked.issues.find((i) => i.code === 'unsupported' && i.pointer === '/contractVersion');
  if (unsupported !== undefined) fail('unsupported', 'output-version', unsupported.message);
  if (!checked.ok) return fail('inconsistent', 'output-invalid', `the output is not a valid v0.2 output: ${checked.issues[0]?.code ?? ''}: ${checked.issues[0]?.message ?? ''}`);
  return checked.value;
}

/** The manifest the anchor names: read and checked against the anchor, bounded, of a supported schema, in canonical form. */
async function anchoredManifest(reader: BudgetedReader, anchor: CanonicalRef): Promise<GroupEvidenceManifest> {
  const bytes = await (async () => {
    try {
      return await reader.read(anchor, 'group-evidence manifest', L.maxManifestBytes);
    } catch (caught) {
      if (caught instanceof Failure && caught.issue.code === 'object-unavailable') fail('insufficient-evidence', 'manifest-unavailable', caught.issue.message);
      if (caught instanceof Failure && caught.issue.code === 'object-mismatch') fail('inconsistent', 'manifest-mismatch', caught.issue.message);
      throw caught;
    }
  })();
  const value = decoded(bytes, MANIFEST_LIMITS, 'the group-evidence manifest');
  const schema = typeof value === 'object' && value !== null ? (value as { schema?: unknown }).schema : undefined;
  if (schema !== GROUP_EVIDENCE_MANIFEST_SCHEMA) fail(typeof schema === 'string' && schema.startsWith('stratovigil.group-evidence-manifest/') ? 'unsupported' : 'inconsistent', typeof schema === 'string' && schema.startsWith('stratovigil.group-evidence-manifest/') ? 'manifest-version' : 'manifest-mismatch', `not a supported group-evidence manifest (${String(schema)})`);
  const parsed = GroupEvidenceManifest.safeParse(value);
  if (!parsed.success) return fail('inconsistent', 'manifest-mismatch', 'the group-evidence manifest does not match its schema');
  const canonical = canonicalBytes(parsed.data);
  if (!canonical.ok || !sameBytes(canonical.value, bytes)) fail('inconsistent', 'manifest-mismatch', 'the group-evidence manifest is not in canonical form');
  const files = parsed.data.documents.map((d) => d.file);
  for (let i = 1; i < files.length; i += 1) if (!((files[i - 1] ?? '') < (files[i] ?? ''))) fail('inconsistent', 'manifest-mismatch', 'the manifest documents are not sorted and unique');
  return parsed.data;
}

function dispositionsOf(evidence: GroupEvidence): Map<string, DocumentDisposition> {
  const out = new Map<string, DocumentDisposition>();
  for (const o of evidence.observations) for (const d of o.documents) out.set(d.file, d);
  return out;
}

async function lineage(request: GroupAdapterLineageRequest): Promise<GroupAdapterLineage> {
  if (typeof request !== 'object' || (request as unknown) === null) return fail('inconsistent', 'invalid-request', 'the request must be an object');
  const anchor = request.groupManifest as unknown;
  if (typeof anchor !== 'object' || anchor === null || (anchor as { kind?: unknown }).kind !== 'canonical' || typeof (anchor as { sha256?: unknown }).sha256 !== 'string' || !/^[0-9a-f]{64}$/.test((anchor as { sha256: string }).sha256) || !Number.isSafeInteger((anchor as { size?: unknown }).size)) {
    fail('inconsistent', 'invalid-request', 'the group manifest must be a canonical reference');
  }
  const allow = request.allowUnavailableDocuments ?? false;
  if (typeof allow !== 'boolean') fail('inconsistent', 'invalid-request', 'allowUnavailableDocuments must be a boolean');
  const output = adapterOutput(request.output);
  const reader = new BudgetedReader(request.store);
  const manifest = await anchoredManifest(reader, request.groupManifest);

  // M1 part: the accepted v0.1 lineage, against the run the manifest names, with the recorded selection.
  const m1Lineage = await verifyM1AdapterLineage({
    store: request.store,
    runId: manifest.ingestRun.runId,
    output: output.m1,
    documentSelection: output.input.m1.documents.files,
    allowUnavailableDocuments: allow,
  });
  if (!m1Lineage.ok) {
    const i = m1Lineage.issues[0];
    return fail(m1Lineage.status, 'ingest-lineage', `the M1 part does not verify against run ${manifest.ingestRun.runId}: ${i?.code ?? ''}: ${i?.message ?? ''}`);
  }
  if (m1Lineage.value.run.semanticDigest !== manifest.ingestRun.semanticDigest) fail('inconsistent', 'run-mismatch', 'the manifest names another semantic digest of the ingest run');

  // Group part.
  if (manifest.normalization.version !== GROUP_EVIDENCE_VERSION) fail('unsupported', 'normalization-version', `group evidence normalized by version ${manifest.normalization.version}; this verifier supports ${GROUP_EVIDENCE_VERSION}`);
  if (!sameRef(manifest.groupBundle, output.input.group.bundleRaw)) fail('inconsistent', 'bundle-mismatch', 'the output names another group bundle than the manifest');
  if (manifest.documents.length > L.maxDocuments) fail('bounds', 'limit', `the manifest names more than ${String(L.maxDocuments)} documents`);
  const configBytes = await reader.read(manifest.configuration.raw, 'group configuration', CONFIG_LIMITS.maxBytes);
  const config = GroupEvidenceConfig.safeParse(decoded(configBytes, CONFIG_LIMITS, 'the group configuration'));
  if (!config.success) return fail('inconsistent', 'config-mismatch', 'the group configuration does not match its schema');
  const derived = groupConfigDigest(config.data);
  if (derived !== manifest.configuration.semanticConfigDigest) fail('inconsistent', 'config-mismatch', `the manifest names configuration digest ${manifest.configuration.semanticConfigDigest}; the configuration gives ${derived}`);
  if (derived !== output.input.group.configDigest) fail('inconsistent', 'config-mismatch', `the output names configuration digest ${output.input.group.configDigest}; the configuration gives ${derived}`);
  if (output.input.group.evidenceDigest !== manifest.groupEvidence.sha256) fail('inconsistent', 'evidence-mismatch', 'the output names other group evidence than the manifest');
  const bundleBytes = await reader.read(manifest.groupBundle, 'group bundle', BUNDLE_LIMITS.maxBytes);
  const evidenceBytes = await reader.read(manifest.groupEvidence, 'group evidence', MAX_STORED_OBJECT_BYTES);
  const evidence = GroupEvidence.safeParse(decoded(evidenceBytes, STORED_LIMITS, 'the group evidence'));
  if (!evidence.success) return fail('inconsistent', 'evidence-mismatch', 'the stored group evidence does not match its schema');
  const canonical = canonicalBytes(evidence.data);
  if (!canonical.ok || !sameBytes(canonical.value, evidenceBytes)) fail('inconsistent', 'evidence-mismatch', 'the stored group evidence is not in canonical form');
  if (!sameRef(evidence.data.bundleRaw, manifest.groupBundle) || evidence.data.configDigest !== derived) fail('inconsistent', 'evidence-mismatch', 'the stored group evidence names another bundle or configuration than the manifest');

  // Documents: every retained document is bound by the manifest; every bound one is reproduced from its bytes.
  const dispositions = dispositionsOf(evidence.data);
  const bound = new Map(manifest.documents.map((d) => [d.file, d.ref] as const));
  for (const [file, d] of dispositions) {
    if (d.state === 'not-retained') {
      if (bound.has(file)) fail('inconsistent', 'documents-mismatch', `document ${file} is not retained, but the manifest binds bytes for it`);
    } else if (!bound.has(file) || !sameRef(bound.get(file) ?? d.raw, d.raw)) fail('inconsistent', 'documents-mismatch', `retained document ${file} is not bound by the manifest to its recorded bytes`);
  }
  for (const file of bound.keys()) if (!dispositions.has(file)) fail('inconsistent', 'documents-mismatch', `the manifest binds document ${file}, which the group evidence does not name`);
  const selected = output.input.group.documents.files;
  for (const file of selected) if (!bound.has(file)) fail('inconsistent', 'selection-not-bound', `the recorded selection names ${file}, which the manifest does not bind`);
  if (output.input.group.documents.named !== dispositions.size) fail('inconsistent', 'documents-mismatch', 'the output names another number of group documents than the group evidence');
  const unavailable = [...dispositions.values()].filter((d) => d.state === 'not-retained').map((d) => d.file).sort();
  const unavailableM1 = m1Lineage.value.documents.unavailable;
  if ((unavailable.length > 0 || unavailableM1 > 0) && !allow) fail('insufficient-evidence', 'documents-unavailable', `${String(unavailable.length)} group document(s) were never retained; partial coverage was not requested`);
  const documents = new Map<string, Uint8Array>();
  let total = 0;
  for (const [file, ref] of bound) {
    total += ref.size;
    if (total > MAX_TOTAL_DOCUMENT_BYTES) fail('bounds', 'limit', `the group documents exceed ${String(MAX_TOTAL_DOCUMENT_BYTES)} bytes`);
    const bytes = await reader.read(ref, `group document ${file}`, MAX_RETAINED_DOCUMENT_BYTES);
    const d = dispositions.get(file);
    const problem = d === undefined ? `document ${file} is not named` : checkDocument(file, bytes, d);
    if (problem !== null) fail('inconsistent', 'documents-mismatch', problem);
    documents.set(file, bytes);
  }

  // Reproduction from the verified material and the recorded selections.
  const m1ConfigBytes = await reader.read(m1Lineage.value.configuration.raw, 'ingest configuration', CONFIG_LIMITS.maxBytes);
  const m1Config = IngestConfig.safeParse(decoded(m1ConfigBytes, CONFIG_LIMITS, 'the ingest configuration'));
  if (!m1Config.success) return fail('inconsistent', 'object-mismatch', 'the ingest configuration does not match its schema');
  const again = adaptGroupEvidenceOver({
    m1: output.m1,
    m1DocumentFiles: output.input.m1.documents.files,
    m1Scope: m1Config.data.scope,
    group: { evidence: evidence.data, bundleBytes, config: config.data, documents: new Map(selected.map((f) => [f, documents.get(f) ?? new Uint8Array()] as const)) },
  });
  if (!again.ok) return fail('inconsistent', 'not-reproduced', `the output cannot be derived again from the verified material: ${again.issues[0]?.code ?? ''}: ${again.issues[0]?.message ?? ''}`);
  const expected = serializeGroupAdapterOutput(again.value);
  const actual = serializeGroupAdapterOutput(output);
  if (!expected.ok || !actual.ok) return fail('inconsistent', 'not-reproduced', 'an output does not serialize');
  if (!sameBytes(expected.value, actual.value)) fail('inconsistent', 'not-reproduced', `the output is not the output derived again from the verified material (derived ${again.value.artifactDigest}, supplied ${output.artifactDigest})`);

  const selectedSet = new Set(selected);
  const entries: GroupDocumentLineage[] = [...dispositions.values()]
    .map((d) => ({ file: d.file, state: d.state, verification: d.state === 'not-retained' ? ('unavailable' as const) : ('reproduced' as const), inSelection: selectedSet.has(d.file) }))
    .sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
  return deepFreeze({
    status: 'verified',
    verifierVersion: GROUP_ADAPTER_LINEAGE_VERSION,
    groupManifest: { ...request.groupManifest },
    m1: m1Lineage.value,
    group: {
      bundle: { ...manifest.groupBundle },
      configuration: { raw: { ...manifest.configuration.raw }, semanticConfigDigest: derived },
      normalizationVersion: manifest.normalization.version,
      evidence: { ...manifest.groupEvidence },
    },
    output: { artifactDigest: output.artifactDigest, bytes: actual.value.byteLength },
    coverage: unavailable.length === 0 && m1Lineage.value.coverage === 'complete' ? 'complete' : 'partial',
    documents: {
      named: dispositions.size,
      reproduced: entries.filter((e) => e.verification === 'reproduced').length,
      unavailable: unavailable.length,
      selection: { source: 'recorded', binding: 'files', files: [...selected] },
      entries,
    },
  });
}

/** Verifies the lineage of a v0.2 output from the group-evidence manifest it names. Never throws for a verification failure. */
export async function verifyGroupAdapterLineage(request: GroupAdapterLineageRequest): Promise<GroupAdapterLineageResult> {
  try {
    return { ok: true, value: await lineage(request) };
  } catch (caught) {
    if (caught instanceof Failure) return { ok: false, status: caught.status, issues: Object.freeze([Object.freeze({ ...caught.issue })]) };
    throw caught;
  }
}

// ---------------------------------------------------------------------------
// Publication

export interface GroupEvidencePublication {
  readonly store: ArtifactStore;
  /** The ingest run the group evidence is linked to; verified before anything is written. */
  readonly runId: string;
  readonly bundleBytes: Uint8Array;
  readonly configBytes: Uint8Array;
  /** The document files the group bundle names, by file name; a file not supplied is recorded as not retained (missing). */
  readonly documents: ReadonlyMap<string, Uint8Array>;
}

export type GroupEvidencePublicationResult =
  | { readonly ok: true; readonly value: { readonly manifest: GroupEvidenceManifest; readonly ref: CanonicalRef; readonly evidence: GroupEvidence } }
  | { readonly ok: false; readonly issues: readonly { readonly code: string; readonly message: string }[] };

const stop = (code: string, message: string): GroupEvidencePublicationResult => ({ ok: false, issues: [{ code, message }] });

/**
 * Links group evidence to a verified ingest run: verifies the run, validates
 * and normalizes the group bundle, checks time and scope against the run's
 * configuration, then stores the bundle, the configuration, the retained
 * documents, the normalized evidence and the manifest. Returns the manifest
 * reference, the trust anchor of `verifyGroupAdapterLineage`.
 */
export async function publishGroupEvidence(p: GroupEvidencePublication): Promise<GroupEvidencePublicationResult> {
  // The caller's bytes as they are now: later changes of its buffers do not reach what is checked or stored.
  const bundleBytes = Uint8Array.from(p.bundleBytes);
  const configBytes = Uint8Array.from(p.configBytes);
  const run = await verifyIngestRunAnchor(p.store, p.runId);
  if (!run.ok) return stop(`run-${run.status}`, `${run.issues[0]?.code ?? ''}: ${run.issues[0]?.message ?? 'the ingest run does not verify'}`);
  const { manifest, config: ingestConfig } = run.value;

  const configValue = decodeJson(configBytes, CONFIG_LIMITS);
  if (!configValue.ok) return stop('config', configValue.error.message);
  const config = GroupEvidenceConfig.safeParse(configValue.value);
  if (!config.success) return stop('config', 'the group configuration does not match its schema');
  if (config.data.analysisAsOf !== ingestConfig.analysisAsOf) return stop('scope-mismatch', 'the group evidence is not judged at the analysis time of the ingest run');
  if (config.data.scope.partition !== ingestConfig.scope.partition) return stop('scope-mismatch', 'the group evidence is not in the partition of the ingest run');
  const accounts = new Set(ingestConfig.scope.accountIds);
  if (config.data.scope.accountIds.some((a) => !accounts.has(a))) return stop('scope-mismatch', 'the group evidence names accounts outside the scope of the ingest run');
  const bundleValue = decodeJson(bundleBytes, BUNDLE_LIMITS);
  if (!bundleValue.ok) return stop('bundle', bundleValue.error.message);
  const validated = validateGroupBundle(bundleValue.value);
  if (!validated.ok) return stop('bundle', validated.issues[0]?.message ?? 'the group bundle does not validate');
  if (validated.value.documentFiles.length > MAX_DOCUMENT_FILES) return stop('limit-document-files', `more than ${String(MAX_DOCUMENT_FILES)} document files`);

  // References are computed here; a store that answers with another one is refused.
  const putRaw = async (bytes: Uint8Array): Promise<RawRef | null> => {
    const ref: RawRef = { kind: 'raw', sha256: sha256Hex(bytes), size: bytes.byteLength };
    const r = await p.store.putRaw(bytes);
    return r.ok && sameRef(r.value, ref) ? ref : null;
  };
  const putCanonical = async (value: unknown): Promise<CanonicalRef | null> => {
    const bytes = canonicalBytes(value);
    if (!bytes.ok) return null;
    const ref: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(bytes.value), size: bytes.value.byteLength };
    const r = await p.store.putCanonical(value);
    return r.ok && sameRef(r.value, ref) ? ref : null;
  };
  const bundleRaw = await putRaw(bundleBytes);
  const configRaw = await putRaw(configBytes);
  if (bundleRaw === null || configRaw === null) return stop('store', 'the group bundle or configuration could not be stored under its reference');
  // Documents: as in `access-review` (same bounds, same classification).
  const dispositions = new Map<string, DocumentDisposition>();
  const bound: { file: string; ref: RawRef }[] = [];
  let retained = 0;
  for (const file of validated.value.documentFiles) {
    const supplied = p.documents.get(file);
    if (supplied === undefined) {
      dispositions.set(file, { state: 'not-retained', file, reason: 'missing-file', observedSize: null, message: 'missing' });
      continue;
    }
    if (supplied.byteLength > MAX_RETAINED_DOCUMENT_BYTES || retained + supplied.byteLength > MAX_TOTAL_DOCUMENT_BYTES) {
      dispositions.set(file, { state: 'not-retained', file, reason: 'over-retention-bound', observedSize: supplied.byteLength, message: supplied.byteLength > MAX_RETAINED_DOCUMENT_BYTES ? 'over-bound' : 'aggregate retention bound reached' });
      continue;
    }
    const bytes = Uint8Array.from(supplied);
    retained += bytes.byteLength;
    const raw = await putRaw(bytes);
    if (raw === null) return stop('store', `document ${file} could not be stored under its reference`);
    bound.push({ file, ref: raw });
    const classified = classifyDocument(bytes);
    if (classified.state === 'accepted') dispositions.set(file, { state: 'accepted', file, raw, canonical: { kind: 'canonical', sha256: sha256Hex(classified.canonical), size: classified.canonical.byteLength }, grammar: 'not-validated' });
    else {
      const e = classified.error;
      dispositions.set(file, { state: 'rejected', file, raw, category: e.category, code: e.code, message: e.message, pointer: e.pointer });
    }
  }
  const evidence = normalizeGroupEvidence({ config: config.data, validated: validated.value, bundleRaw, documents: dispositions });
  const evidenceRef = await putCanonical(evidence);
  if (evidenceRef === null) return stop('store', 'the group evidence could not be stored under its reference');
  const groupManifest: GroupEvidenceManifest = {
    schema: GROUP_EVIDENCE_MANIFEST_SCHEMA,
    ingestRun: { runId: run.value.runId, semanticDigest: manifest.semanticDigest },
    groupBundle: bundleRaw,
    configuration: { raw: configRaw, semanticConfigDigest: groupConfigDigest(config.data) },
    normalization: { component: 'stratovigil-group-evidence', version: GROUP_EVIDENCE_VERSION },
    documents: bound.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0)),
    groupEvidence: evidenceRef,
  };
  if (groupManifest.documents.some((d) => d.file.length > GROUP_EVIDENCE_MANIFEST_LIMITS.maxFileNameLength)) return stop('limit', 'a document file name is too long');
  const ref = await putCanonical(groupManifest);
  if (ref === null) return stop('store', 'the group-evidence manifest could not be stored under its reference');
  return { ok: true, value: { manifest: groupManifest, ref, evidence } };
}

