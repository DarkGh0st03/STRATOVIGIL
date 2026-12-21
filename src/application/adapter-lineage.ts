// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Lineage of an M1 overlay adapter output (M4a): binds an adapter output to
 * the published ingest run whose snapshot it translates, and reproduces it.
 *
 * Trust anchor: the run id the caller supplies, that is the SHA-256 of the
 * canonical run manifest, obtained by the caller through a channel it trusts.
 * Nothing else is trusted:
 *
 * - the store is untrusted storage: this module bounds and checks the manifest
 *   the store returns against the run id, checks every object it reads against
 *   the reference that names it, whatever the store implementation checks, and
 *   never writes to it. The work the store does inside `readRun` before it
 *   returns the manifest is bounded by the store, not by this module;
 * - the manifest is not accepted for being internally consistent: the
 *   configuration digest is derived again from the raw configuration of the
 *   run, and the transitive integrity check of the run (`checkRunIntegrity`)
 *   re-derives the snapshot from the raw bundle and documents and reproduces
 *   every retained document disposition from its bytes;
 * - the adapter output is not accepted for its self-digest: it is computed
 *   again from the run material, and its canonical bytes must equal the
 *   supplied output's canonical bytes, compared byte by byte.
 *
 * A verified lineage establishes that the output is exactly what this build
 * of the adapter derives from the material of the named run, and which
 * documents of the run were available as bytes. A v0.1 output records only
 * how many documents the adapter checked: a declared selection is shown to
 * reproduce the output, not to be the selection used when it was produced.
 * It does not establish that
 * the material is authentic (who produced it), fresh, or true of any real
 * account: content addressing and re-derivation give integrity, consistency
 * and reproducibility, not authenticity. A run id obtained from the same
 * untrusted place as the store binds nothing.
 */
import {
  ARTEFACT_JSON_LIMITS,
  AnyRunManifest,
  BUNDLE_LIMITS,
  CONFIG_LIMITS,
  IngestConfig,
  MAX_DOCUMENT_FILES,
  MAX_STORED_OBJECT_BYTES,
  MAX_TOTAL_DOCUMENT_BYTES,
  M1_ADAPTER_LIMITS,
  M1_OVERLAY_ADAPTER_CONTRACT_VERSION,
  M1_OVERLAY_ADAPTER_SCHEMA,
  RUN_MANIFEST_SCHEMA,
  Snapshot as SnapshotSchema,
  type ArtifactRef,
  type CanonicalRef,
  type DocumentDisposition,
  type M1OverlayAdapterOutput,
  type RawRef,
  type RunManifest,
  type Snapshot,
} from '../domain/index.js';
import { M1_ADAPTER_READ_LIMITS, NORMALIZER_VERSION, adaptM1Snapshot, isValidatedM1AdapterOutput, serializeM1AdapterOutput, validateM1AdapterOutput } from '../evidence/index.js';
import { canonicalBytes, canonicalDigest, canonicalize, decodeJson, isSha256Hex, sha256Hex, type JsonLimits } from '../foundation/index.js';
import type { ArtifactStore, PublishedRun, StoreError, StoreResult } from '../ports/index.js';
import { checkRunIntegrity, type IntegrityIssue } from './integrity.js';
import { semanticConfigDigest, semanticVersions } from './semantic-config.js';

export const M1_ADAPTER_LINEAGE_VERSION = '0.1.0';

/** Bounds of a lineage request, checked before the material they bound is read or processed. */
export const M1_ADAPTER_LINEAGE_LIMITS = Object.freeze({
  /** Inputs of the run manifest: configuration, bundle, candidate set and one per retained document; checked before the manifest is parsed. */
  maxRunInputs: MAX_DOCUMENT_FILES + 3,
  maxRunOutputs: 8,
  /** Shape of the manifest value the store returns, checked by a bounded walk before it is parsed or canonicalized. */
  maxManifestValues: 200_000,
  maxManifestDepth: 16,
  maxManifestStringLength: 65_536,
  /** Canonical size of the manifest, counted in the read budget. */
  maxManifestBytes: 4 * 1024 * 1024,
  /** Files of a declared document selection, and the length of each name. */
  maxSelectedDocuments: MAX_DOCUMENT_FILES,
  maxFileNameLength: 1024,
  /** Serialized adapter output. */
  maxOutputBytes: M1_ADAPTER_LIMITS.maxSerializedBytes,
  /** Material the run names directly (configuration, bundle, snapshot, documents), summed from the references before any read. */
  maxMaterialBytes: CONFIG_LIMITS.maxBytes + BUNDLE_LIMITS.maxBytes + MAX_STORED_OBJECT_BYTES + MAX_TOTAL_DOCUMENT_BYTES,
  /**
   * Bytes of one verification: the canonical manifest and every object read
   * through the checked view of the store, the run integrity check included,
   * each counted before the read. Not counted: the work of the store itself
   * inside `readRun` (its own bounds apply).
   */
  maxReadBytes: 512 * 1024 * 1024,
  /** File names quoted in one diagnostic. */
  maxQuotedFiles: 8,
});

const L = M1_ADAPTER_LINEAGE_LIMITS;

/** Outcome of a lineage verification. Only `verified` carries claims. */
export type M1AdapterLineageStatus = 'verified' | 'inconsistent' | 'insufficient-evidence' | 'unsupported' | 'bounds';

export const M1_ADAPTER_LINEAGE_ISSUE_CODES = [
  'invalid-request',
  'output-invalid',
  'output-version',
  'run-unavailable',
  'run-mismatch',
  'run-kind',
  'run-versions',
  'run-roles',
  'object-unavailable',
  'object-mismatch',
  'config-invalid',
  'config-digest',
  'run-integrity',
  'snapshot-binding',
  'bundle-binding',
  'output-binding',
  'documents-named',
  'selection-not-named',
  'selection-count',
  'selection-unavailable',
  'selection-ambiguous',
  'documents-unavailable',
  'not-reproduced',
  'limit',
] as const;

export type M1AdapterLineageIssueCode = (typeof M1_ADAPTER_LINEAGE_ISSUE_CODES)[number];

export interface M1AdapterLineageIssue {
  readonly code: M1AdapterLineageIssueCode;
  readonly message: string;
}

export interface M1AdapterLineageRequest {
  readonly store: ArtifactStore;
  /** The trust anchor: SHA-256 of the canonical manifest of the ingest run, obtained by the caller from a channel it trusts. */
  readonly runId: string;
  /** The adapter output: its serialized bytes (`Uint8Array`), or an in-memory output, validated here in either case. */
  readonly output: unknown;
  /**
   * The document files that were supplied to the adapter when the output was
   * produced. A v0.1 output records only their number; without a selection
   * the lineage is verified only when that number determines the files.
   */
  readonly documentSelection?: readonly string[];
  /** Accept a run in which some named documents were never retained as bytes; the result then states partial coverage. Default false. */
  readonly allowUnavailableDocuments?: boolean;
}

/** What the lineage verifier established about one document named by the snapshot. */
export interface M1DocumentLineage {
  readonly file: string;
  /** The disposition the run recorded. */
  readonly state: DocumentDisposition['state'];
  /**
   * `reproduced`: the raw bytes are an input of the run, read and checked
   * against their reference, and the disposition was derived again from them;
   * `unavailable`: the run never retained the bytes, so only its record of
   * the disposition exists, and nothing about the document content is verified.
   */
  readonly verification: 'reproduced' | 'unavailable';
  /**
   * Whether the document belongs to the selection that reproduced the output
   * (`documents.selection.files`). For a `determined` selection the recorded
   * number allows no other selection; for a `declared` one this is the
   * caller's selection, shown to reproduce the output, not an attested fact
   * about the original execution.
   */
  readonly inSelection: boolean;
}

/** The document selection with which the output was reproduced, and what the output binds of it. */
export interface M1DocumentSelection {
  /** `determined`: the only selection the recorded number allows; `declared`: supplied by the caller. */
  readonly source: 'declared' | 'determined';
  /** What a v0.1 output binds about its selection: only the number of documents (`input.documents.verified`). */
  readonly binding: 'count-only';
  readonly files: readonly string[];
}

export interface M1AdapterLineage {
  readonly status: 'verified';
  readonly verifierVersion: typeof M1_ADAPTER_LINEAGE_VERSION;
  /** The run: id (trust anchor) and semantic digest of its manifest. */
  readonly run: { readonly runId: string; readonly semanticDigest: string };
  readonly snapshot: CanonicalRef;
  readonly bundle: RawRef;
  /** The raw configuration of the run and the semantic configuration digest derived from it here. */
  readonly configuration: { readonly raw: RawRef; readonly semanticConfigDigest: string };
  /** The verified output: its canonical bytes equal those of the output this build derives again from the run material. */
  readonly output: { readonly artifactDigest: string; readonly bytes: number };
  /**
   * `complete`: every document the snapshot names was reproduced from its
   * bytes. `partial` (only on request): some were never retained, and their
   * content is not verified; the result then verifies the output and the
   * retained documents only.
   */
  readonly coverage: 'complete' | 'partial';
  readonly documents: {
    readonly named: number;
    readonly reproduced: number;
    readonly unavailable: number;
    /** The number of documents the adapter checked, as the output records it (`input.documents.verified`); never changed. */
    readonly recordedCheckedCount: number;
    readonly selection: M1DocumentSelection;
    readonly entries: readonly M1DocumentLineage[];
  };
}

export type M1AdapterLineageResult =
  | { readonly ok: true; readonly value: M1AdapterLineage }
  | { readonly ok: false; readonly status: Exclude<M1AdapterLineageStatus, 'verified'>; readonly issues: readonly M1AdapterLineageIssue[] };

// ---------------------------------------------------------------------------
// Failures: the first failure stops the verification, so diagnostics are one
// issue, in a fixed order of checks.

class LineageFailure extends Error {
  readonly status: Exclude<M1AdapterLineageStatus, 'verified'>;
  readonly issue: M1AdapterLineageIssue;
  constructor(status: Exclude<M1AdapterLineageStatus, 'verified'>, issue: M1AdapterLineageIssue) {
    super(issue.message);
    this.status = status;
    this.issue = issue;
  }
}

const MAX_MESSAGE = 1024;

function fail(status: Exclude<M1AdapterLineageStatus, 'verified'>, code: M1AdapterLineageIssueCode, message: string): never {
  throw new LineageFailure(status, { code, message: message.length <= MAX_MESSAGE ? message : `${message.slice(0, MAX_MESSAGE - 1)}…` });
}

const quoted = (files: readonly string[]): string =>
  files.length <= L.maxQuotedFiles ? files.join(', ') : `${files.slice(0, L.maxQuotedFiles).join(', ')} and ${String(files.length - L.maxQuotedFiles)} more`;

function text(value: unknown): string {
  const t = canonicalize(value);
  if (!t.ok) return fail('inconsistent', 'run-mismatch', `not canonicalizable (RFC 8785): ${t.error}`);
  return t.value;
}

/** Byte-by-byte equality of two byte strings. */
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

/** Store errors: a missing or unreadable object is missing evidence; a wrong one is an inconsistency. */
function storeStatus(error: StoreError): Exclude<M1AdapterLineageStatus, 'verified'> {
  if (error.code === 'missing' || error.code === 'io') return 'insufficient-evidence';
  if (error.code === 'too-large') return 'bounds';
  return 'inconsistent';
}

// ---------------------------------------------------------------------------
// Reads checked by this module

const refused = <T>(): Promise<StoreResult<T>> => Promise.resolve({ ok: false, error: { code: 'io', message: 'the lineage verifier never writes to the store' } });

/**
 * A read-only view of a store whose every read is checked against its
 * reference here, so the integrity check of the run does not rely on the
 * store implementation, and counted against the read bound before it is
 * made. Writes are refused.
 */
class CheckedStore implements ArtifactStore {
  private readonly inner: ArtifactStore;
  private readBytes = 0;
  constructor(inner: ArtifactStore) {
    this.inner = inner;
  }
  putRaw(): Promise<StoreResult<RawRef>> {
    return refused();
  }
  putCanonical(): Promise<StoreResult<CanonicalRef>> {
    return refused();
  }
  publishRun(): Promise<StoreResult<PublishedRun>> {
    return refused();
  }
  /** Counts bytes against the read bound before they are read or processed; false when the bound would be exceeded. */
  reserve(size: number): boolean {
    if (this.readBytes + size > L.maxReadBytes) return false;
    this.readBytes += size;
    return true;
  }
  async read(ref: ArtifactRef): Promise<StoreResult<Uint8Array>> {
    if (!this.reserve(ref.size)) return { ok: false, error: { code: 'too-large', message: `the verification would read more than ${String(L.maxReadBytes)} bytes` } };
    const read = await this.inner.read(ref);
    if (read.ok && (read.value.byteLength !== ref.size || sha256Hex(read.value) !== ref.sha256)) {
      return { ok: false, error: { code: 'integrity-mismatch', message: 'the store returned bytes that are not the referenced object' } };
    }
    return read;
  }
  async verify(ref: ArtifactRef): Promise<StoreResult<true>> {
    const read = await this.read(ref);
    return read.ok ? { ok: true, value: true } : read;
  }
  readRun(runId: string): Promise<StoreResult<PublishedRun>> {
    return this.inner.readRun(runId);
  }
  listRuns(): Promise<StoreResult<readonly string[]>> {
    return this.inner.listRuns();
  }
  dispose(): Promise<void> {
    return Promise.resolve();
  }
}

async function readObject(store: CheckedStore, ref: ArtifactRef, what: string): Promise<Uint8Array> {
  const read = await store.read(ref);
  if (!read.ok) {
    const status = storeStatus(read.error);
    return fail(status, status === 'inconsistent' ? 'object-mismatch' : status === 'bounds' ? 'limit' : 'object-unavailable', `${what} ${refText(ref)}: ${read.error.message}`);
  }
  return read.value;
}

function decoded(bytes: Uint8Array, limits: JsonLimits, what: string): unknown {
  const d = decodeJson(bytes, limits);
  if (!d.ok) return fail(d.error.category === 'out-of-bound' ? 'bounds' : 'inconsistent', d.error.category === 'out-of-bound' ? 'limit' : 'run-mismatch', `${what} does not decode: ${d.error.message}`);
  return d.value;
}

// ---------------------------------------------------------------------------
// Steps

/** The adapter output, validated by the adapter module; the version is told apart from other defects. */
function adapterOutput(output: unknown): M1OverlayAdapterOutput {
  if (isValidatedM1AdapterOutput(output)) return output;
  let value: unknown = output;
  if (output instanceof Uint8Array) {
    if (output.byteLength > L.maxOutputBytes) fail('bounds', 'limit', `the adapter output exceeds ${String(L.maxOutputBytes)} bytes`);
    const d = decodeJson(output, M1_ADAPTER_READ_LIMITS);
    if (!d.ok) return fail(d.error.category === 'out-of-bound' ? 'bounds' : 'inconsistent', d.error.category === 'out-of-bound' ? 'limit' : 'output-invalid', `the adapter output does not decode: ${d.error.message}`);
    value = d.value;
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return fail('inconsistent', 'output-invalid', 'the adapter output is not an object');
  const { schema, contractVersion } = value as { schema?: unknown; contractVersion?: unknown };
  if (schema !== M1_OVERLAY_ADAPTER_SCHEMA || contractVersion !== M1_OVERLAY_ADAPTER_CONTRACT_VERSION) {
    if (typeof schema === 'string' && schema.startsWith('stratovigil.m1-overlay-adapter/')) {
      return fail('unsupported', 'output-version', `adapter output ${schema.slice(0, 80)} (contract ${String(contractVersion).slice(0, 32)}) is not supported; this verifier reads ${M1_OVERLAY_ADAPTER_SCHEMA} contract ${M1_OVERLAY_ADAPTER_CONTRACT_VERSION}`);
    }
    return fail('inconsistent', 'output-invalid', 'the value is not an M1 overlay adapter output');
  }
  const checked = validateM1AdapterOutput(value);
  if (!checked.ok) {
    const first = checked.issues[0];
    const bounds = checked.issues.some((i) => i.code === 'bounds');
    return fail(bounds ? 'bounds' : 'inconsistent', bounds ? 'limit' : 'output-invalid', `the adapter output fails its read checks: ${first === undefined ? '' : `${first.code} at ${first.pointer || '/'}: ${first.message}`}`);
  }
  return checked.value;
}

function declaredSelection(selection: unknown): readonly string[] | undefined {
  if (selection === undefined) return undefined;
  if (!Array.isArray(selection)) return fail('inconsistent', 'invalid-request', 'the document selection must be an array of file names');
  if (selection.length > L.maxSelectedDocuments) fail('bounds', 'limit', `the document selection names more than ${String(L.maxSelectedDocuments)} files`);
  const seen = new Set<string>();
  for (const f of selection as unknown[]) {
    if (typeof f !== 'string' || f.length === 0 || f.length > L.maxFileNameLength) fail('inconsistent', 'invalid-request', 'every selected document must be a file name of 1 to 1024 characters');
    if (seen.has(f)) fail('inconsistent', 'invalid-request', `the document selection names ${f} twice`);
    seen.add(f);
  }
  return [...seen].sort();
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * A bounded walk of the manifest value the store returned, before it is
 * parsed or canonicalized: at most `maxManifestValues` values, nested at most
 * `maxManifestDepth` deep, strings and keys of at most
 * `maxManifestStringLength` characters, JSON values only. The walk stops at
 * the first bound exceeded; cycles end at the value bound.
 */
function manifestShape(value: unknown): void {
  const stack: { v: unknown; depth: number }[] = [{ v: value, depth: 0 }];
  let values = 0;
  const tooLarge = (what: string): never => fail('bounds', 'limit', `the run manifest ${what}`);
  for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
    const { v, depth } = next;
    values += 1;
    if (values > L.maxManifestValues) tooLarge(`has more than ${String(L.maxManifestValues)} values`);
    if (depth > L.maxManifestDepth) tooLarge(`is nested more than ${String(L.maxManifestDepth)} levels deep`);
    if (typeof v === 'string') {
      if (v.length > L.maxManifestStringLength) tooLarge(`has a string longer than ${String(L.maxManifestStringLength)} characters`);
    } else if (Array.isArray(v)) {
      if (v.length > L.maxManifestValues - values) tooLarge(`has more than ${String(L.maxManifestValues)} values`);
      for (const e of v as unknown[]) stack.push({ v: e, depth: depth + 1 });
    } else if (isRecord(v)) {
      const entries = Object.entries(v);
      if (entries.length > L.maxManifestValues - values) tooLarge(`has more than ${String(L.maxManifestValues)} values`);
      for (const [k, e] of entries) {
        if (k.length > L.maxManifestStringLength) tooLarge(`has a key longer than ${String(L.maxManifestStringLength)} characters`);
        stack.push({ v: e, depth: depth + 1 });
      }
    } else if (!(v === null || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v)))) {
      fail('inconsistent', 'run-mismatch', 'the run manifest holds a value that is not JSON');
    }
  }
}

/**
 * The manifest of the run the id names, checked here against the id; only an
 * ingest run of this build is supported. Before the manifest is parsed or
 * canonicalized: its input and output counts, then the bounded walk of its
 * shape. Its canonical size is bounded and counted in the read budget before
 * it is hashed.
 */
async function anchoredRun(store: CheckedStore, runId: string): Promise<RunManifest> {
  const run = await store.readRun(runId);
  if (!run.ok) {
    const status = storeStatus(run.error);
    return fail(status, status === 'inconsistent' ? 'run-mismatch' : status === 'bounds' ? 'limit' : 'run-unavailable', `run ${runId}: ${run.error.message}`);
  }
  const value: unknown = run.value.manifest;
  const semanticValue = isRecord(value) ? value['semantic'] : undefined;
  const inputs = isRecord(semanticValue) ? semanticValue['inputs'] : undefined;
  const outputs = isRecord(semanticValue) ? semanticValue['outputs'] : undefined;
  if ((Array.isArray(inputs) && inputs.length > L.maxRunInputs) || (Array.isArray(outputs) && outputs.length > L.maxRunOutputs)) {
    fail('bounds', 'limit', 'the run names more inputs or outputs than the lineage bounds allow');
  }
  manifestShape(value);
  const parsed = AnyRunManifest.safeParse(value);
  if (!parsed.success) return fail('inconsistent', 'run-mismatch', 'the run manifest does not match its schema');
  const manifest = parsed.data;
  const bytes = canonicalBytes(manifest);
  if (!bytes.ok) return fail('inconsistent', 'run-mismatch', 'the run manifest is not canonicalizable');
  if (bytes.value.byteLength > L.maxManifestBytes || !store.reserve(bytes.value.byteLength)) {
    return fail('bounds', 'limit', `the canonical run manifest exceeds ${String(L.maxManifestBytes)} bytes or the read bound`);
  }
  if (sha256Hex(bytes.value) !== runId) return fail('inconsistent', 'run-mismatch', 'the run manifest is not the manifest the run id names');
  const semantic = canonicalDigest(manifest.semantic);
  if (!semantic.ok || semantic.value !== manifest.semanticDigest) return fail('inconsistent', 'run-mismatch', 'the semantic digest of the run manifest does not match its semantic section');
  if (manifest.schema !== RUN_MANIFEST_SCHEMA) return fail('unsupported', 'run-kind', `run ${runId} is not an ingest run (${manifest.schema})`);
  if (text(manifest.semantic.versions) !== text(semanticVersions())) return fail('unsupported', 'run-versions', 'the run was made with other component versions; this build cannot derive its configuration digest or reproduce its artefacts');
  return manifest;
}

function exactlyOne<T extends { role: string }>(list: readonly T[], role: string): T {
  const found = list.filter((e) => e.role === role);
  const first = found[0];
  if (found.length !== 1 || first === undefined) return fail('inconsistent', 'run-roles', `the run must have exactly one ${role} (found ${String(found.length)})`);
  return first;
}

/** Dispositions named by the snapshot, by file (their agreement is checked by the run integrity check). */
function dispositionsOf(snapshot: Snapshot): Map<string, DocumentDisposition> {
  const out = new Map<string, DocumentDisposition>();
  for (const o of snapshot.observations) for (const d of o.documents) out.set(d.file, d);
  for (const s of snapshot.policySlots) if (s.content.state === 'document') out.set(s.content.document.file, s.content.document);
  return out;
}

/** Transitive integrity of the run, with the typed status of its first issue. */
async function intactRun(store: CheckedStore, manifest: RunManifest): Promise<void> {
  const integrity = await checkRunIntegrity(store, manifest);
  if (!integrity.ok) {
    const issue: IntegrityIssue = integrity.issues[0] ?? { code: 'unknown', message: 'the run integrity check failed' };
    const status = issue.code === 'version-mismatch' || issue.code === 'not-an-ingest-run' ? 'unsupported'
      : issue.code.startsWith('limit-') || issue.code.endsWith('-too-large') ? 'bounds'
      : issue.code.endsWith('-missing') || issue.code.endsWith('-io') ? 'insufficient-evidence'
      : 'inconsistent';
    fail(status, 'run-integrity', `the run fails its integrity check (${issue.code}): ${issue.message}`);
  }
}

async function lineage(request: M1AdapterLineageRequest): Promise<M1AdapterLineage> {
  // 1. Request and output, before any read.
  const runId: unknown = request.runId;
  if (typeof runId !== 'string' || !isSha256Hex(runId)) fail('inconsistent', 'invalid-request', 'the run id must be a SHA-256 in lower-case hexadecimal');
  const selection = declaredSelection(request.documentSelection);
  const output = adapterOutput(request.output);
  const store = new CheckedStore(request.store);

  // 2. The run the trust anchor names, and its roles and bounds.
  const manifest = await anchoredRun(store, runId);
  const { semantic } = manifest;
  const configInput = exactlyOne(semantic.inputs, 'ingest-config');
  const bundleInput = exactlyOne(semantic.inputs, 'fixture-bundle');
  const snapshotRef = exactlyOne(semantic.outputs, 'snapshot').ref;
  const documentInputs = semantic.inputs.filter((i) => i.role === 'policy-document');
  const material = [configInput.ref, bundleInput.ref, snapshotRef, ...documentInputs.map((i) => i.ref)].reduce((n, r) => n + r.size, 0);
  if (material > L.maxMaterialBytes) fail('bounds', 'limit', `the run material exceeds ${String(L.maxMaterialBytes)} bytes`);

  // 3. Binding of the output to the run, from the references alone.
  const input = output.input;
  if (input.snapshotDigest !== snapshotRef.sha256) fail('inconsistent', 'snapshot-binding', 'the adapter output translates another snapshot than the snapshot of the run');
  if (!sameRef(input.bundleRaw, bundleInput.ref)) fail('inconsistent', 'bundle-binding', 'the adapter output names another bundle than the bundle input of the run');

  // 4. The semantic configuration digest, derived here from the raw configuration of the run.
  const parsedConfig = IngestConfig.safeParse(decoded(await readObject(store, configInput.ref, 'configuration'), CONFIG_LIMITS, 'the raw configuration'));
  if (!parsedConfig.success) return fail('inconsistent', 'config-invalid', 'the raw configuration of the run is not a valid ingest configuration');
  const config = parsedConfig.data;
  const derived = semanticConfigDigest(config);
  if (semantic.semanticConfigDigest !== derived) fail('inconsistent', 'config-digest', 'the run manifest records another semantic configuration digest than the one derived from its raw configuration');
  if (semantic.configuration.sha256 !== derived) fail('inconsistent', 'config-digest', 'the configuration object of the run is not the semantic configuration of its raw configuration');
  if (input.semanticConfigDigest !== derived) fail('inconsistent', 'config-digest', 'the adapter output records another semantic configuration digest than the one derived from the raw configuration of the run');

  // 5. Transitive integrity of the run: snapshot re-derived from the raw inputs, retained document dispositions reproduced.
  await intactRun(store, manifest);

  // 6. The snapshot of the run and the rest of the output binding.
  const snapshotParsed = SnapshotSchema.safeParse(decoded(await readObject(store, snapshotRef, 'snapshot'), ARTEFACT_JSON_LIMITS, 'the snapshot'));
  if (!snapshotParsed.success) return fail('inconsistent', 'run-mismatch', 'the snapshot of the run does not match its schema');
  const snapshot = snapshotParsed.data;
  if (snapshot.semanticConfigDigest !== derived) fail('inconsistent', 'config-digest', 'the snapshot records another semantic configuration digest than the one derived from the raw configuration of the run');
  if (input.bundleId !== snapshot.bundleId) fail('inconsistent', 'output-binding', 'the adapter output names another bundle id than the snapshot');
  if (input.analysisAsOf !== config.analysisAsOf) fail('inconsistent', 'output-binding', 'the adapter output records another analysis time than the configuration of the run');
  if (input.normalizerVersion !== NORMALIZER_VERSION) fail('inconsistent', 'output-binding', 'the adapter output records another normalizer version than the run');

  // 7. Documents: what the run holds as bytes, and which files the adapter checked.
  const dispositions = dispositionsOf(snapshot);
  const named = [...dispositions.keys()].sort();
  const available = named.filter((f) => dispositions.get(f)?.state !== 'not-retained');
  const unavailable = named.filter((f) => dispositions.get(f)?.state === 'not-retained');
  if (input.documents.named !== named.length) fail('inconsistent', 'documents-named', `the adapter output records ${String(input.documents.named)} named documents; the snapshot names ${String(named.length)}`);
  const recorded = input.documents.verified;
  let chosen: readonly string[];
  let source: 'declared' | 'determined';
  if (selection !== undefined) {
    const notNamed = selection.filter((f) => !dispositions.has(f));
    if (notNamed.length > 0) fail('inconsistent', 'selection-not-named', `the document selection names files the snapshot does not name: ${quoted(notNamed)}`);
    if (selection.length !== recorded) fail('inconsistent', 'selection-count', `the document selection names ${String(selection.length)} files; the adapter output records ${String(recorded)} checked documents`);
    const outside = selection.filter((f) => dispositions.get(f)?.state === 'not-retained');
    if (outside.length > 0) fail('insufficient-evidence', 'selection-unavailable', `the adapter checked documents whose bytes the run never retained: ${quoted(outside)}`);
    chosen = selection;
    source = 'declared';
  } else if (recorded === 0) {
    chosen = [];
    source = 'determined';
  } else if (recorded > available.length) {
    return fail('insufficient-evidence', 'selection-unavailable', `the adapter output records ${String(recorded)} checked documents; the run holds the bytes of ${String(available.length)}`);
  } else if (recorded === available.length && !unavailable.some((f) => { const d = dispositions.get(f); return d?.state === 'not-retained' && d.reason === 'over-retention-bound'; })) {
    chosen = available;
    source = 'determined';
  } else {
    return fail('insufficient-evidence', 'selection-ambiguous', `the adapter output records ${String(recorded)} checked documents of ${String(named.length)}, which does not determine the files; declare the document selection`);
  }

  // 8. Reproduction from the run material, compared byte for byte.
  const bundleBytes = await readObject(store, bundleInput.ref, 'bundle');
  const documents = new Map<string, Uint8Array>();
  for (const f of chosen) {
    const d = dispositions.get(f);
    if (d === undefined || d.state === 'not-retained') return fail('insufficient-evidence', 'selection-unavailable', `document ${f} has no bytes in the run`);
    documents.set(f, await readObject(store, d.raw, `document ${f}`));
  }
  const again = adaptM1Snapshot({ snapshot, bundleBytes, config, documents });
  if (!again.ok) {
    const first = again.issues[0];
    const bounds = again.issues.some((i) => i.code === 'bounds');
    return fail(bounds ? 'bounds' : 'inconsistent', bounds ? 'limit' : 'not-reproduced', `the adapter rejects the run material: ${first === undefined ? '' : `${first.code}: ${first.message}`}`);
  }
  const expected = serializeM1AdapterOutput(again.value);
  const actual = serializeM1AdapterOutput(output);
  if (!expected.ok || !actual.ok) return fail('inconsistent', 'not-reproduced', 'an adapter output does not serialize');
  if (!sameBytes(expected.value, actual.value)) {
    fail('inconsistent', 'not-reproduced', `the adapter output is not the output derived again from the run material (derived ${again.value.artifactDigest}, supplied ${output.artifactDigest})`);
  }

  // 9. Coverage: full verification needs the bytes of every named document.
  if (unavailable.length > 0 && request.allowUnavailableDocuments !== true) {
    fail('insufficient-evidence', 'documents-unavailable', `the run never retained the bytes of ${String(unavailable.length)} named documents (${quoted(unavailable)}); their content is not verified`);
  }

  const selected = new Set(chosen);
  return {
    status: 'verified',
    verifierVersion: M1_ADAPTER_LINEAGE_VERSION,
    run: { runId, semanticDigest: manifest.semanticDigest },
    snapshot: snapshotRef,
    bundle: bundleInput.ref,
    configuration: { raw: configInput.ref, semanticConfigDigest: derived },
    output: { artifactDigest: output.artifactDigest, bytes: actual.value.byteLength },
    coverage: unavailable.length === 0 ? 'complete' : 'partial',
    documents: {
      named: named.length,
      reproduced: available.length,
      unavailable: unavailable.length,
      recordedCheckedCount: recorded,
      selection: { source, binding: 'count-only', files: [...chosen] },
      entries: named.map((file) => {
        const state = dispositions.get(file)?.state ?? 'not-retained';
        return { file, state, verification: state === 'not-retained' ? 'unavailable' : 'reproduced', inSelection: selected.has(file) };
      }),
    },
  };
}

/**
 * Verifies the lineage of an M1 overlay adapter output against the ingest
 * run the caller names by id (the trust anchor), and reproduces the output
 * from the run material. Reads only; never changes the store, the run, the
 * output or any argument. The result is deterministic for the same store
 * content and request; a failure carries one issue, from the first check that
 * fails, in a fixed order.
 */
export async function verifyM1AdapterLineage(request: M1AdapterLineageRequest): Promise<M1AdapterLineageResult> {
  try {
    return { ok: true, value: deepFreeze(await lineage(request)) };
  } catch (caught) {
    if (caught instanceof LineageFailure) return deepFreeze({ ok: false, status: caught.status, issues: [caught.issue] });
    throw caught;
  }
}

/** An ingest run verified here against its id, with its raw configuration. */
export interface AnchoredIngestRun {
  readonly runId: string;
  readonly manifest: RunManifest;
  readonly config: IngestConfig;
}

export type AnchoredIngestRunResult =
  | { readonly ok: true; readonly value: AnchoredIngestRun }
  | { readonly ok: false; readonly status: Exclude<M1AdapterLineageStatus, 'verified'>; readonly issues: readonly M1AdapterLineageIssue[] };

/**
 * The ingest run an id names, verified as the lineage verifier verifies it
 * (manifest against the id, every object against its reference, transitive
 * integrity, one read bound), without relying on the store. For callers that
 * link other evidence to a run.
 */
export async function verifyIngestRunAnchor(inner: ArtifactStore, runId: string): Promise<AnchoredIngestRunResult> {
  try {
    if (typeof (runId as unknown) !== 'string' || !isSha256Hex(runId)) fail('inconsistent', 'invalid-request', 'the run id must be a SHA-256 in lower-case hexadecimal');
    const store = new CheckedStore(inner);
    const manifest = await anchoredRun(store, runId);
    const ref = exactlyOne(manifest.semantic.inputs, 'ingest-config').ref;
    if (ref.size > CONFIG_LIMITS.maxBytes) fail('bounds', 'limit', `the raw configuration exceeds ${String(CONFIG_LIMITS.maxBytes)} bytes`);
    await intactRun(store, manifest);
    const config = IngestConfig.safeParse(decoded(await readObject(store, ref, 'configuration'), CONFIG_LIMITS, 'the raw configuration'));
    if (!config.success) return fail('inconsistent', 'config-invalid', 'the raw configuration of the run is not a valid ingest configuration');
    return { ok: true, value: { runId, manifest, config: config.data } };
  } catch (caught) {
    if (caught instanceof LineageFailure) return deepFreeze({ ok: false, status: caught.status, issues: [caught.issue] });
    throw caught;
  }
}
