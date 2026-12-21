// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Ancestry of a state overlay (M4a): verifies that an overlay is what a named
 * history of write sets gives, starting from the seed overlay of a verified
 * adapter output.
 *
 * Trust anchor: the reference of the ancestry manifest
 * (`domain/overlay-ancestry.ts`) the caller supplies, obtained through a
 * channel it trusts. The store, the manifest's claims and the supplied final
 * overlay are not trusted. The verification, in this order:
 *
 * 1. reads the manifest and checks it against the anchor;
 * 2. reads the adapter output the manifest names and runs the accepted
 *    lineage verifier of its contract: v0.1 against the ingest run, v0.2
 *    against the group-evidence manifest. The evidence state and the seed
 *    overlay come from that verified output, never from the caller;
 * 3. validates the supplied final overlay against the verified evidence state;
 * 4. applies every write set again, from its stored bytes, to the overlay
 *    reconstructed so far, checking parent and child at each step
 *    (`evidence/overlay-ancestry.ts`);
 * 5. compares the canonical bytes of the final overlay with those of the
 *    reconstructed one.
 *
 * What a verified ancestry establishes is separate from what it does not:
 *
 * - it reproduces the history the manifest names. Another valid history has
 *   another manifest identity, also when it is a prefix of this one;
 * - the evidence below the seed is as verified as the seed lineage says:
 *   partial document coverage stays partial, whatever is applied on top;
 * - the write sets stay hypothetical content of a declared writer. Nothing
 *   here says who wrote them, whether a change is authorized, or whether it
 *   was ever executed.
 *
 * `publishOverlayAncestry` stores a history and its manifest, separately. The
 * verifier never writes.
 */
import {
  M1_ADAPTER_LIMITS,
  M1_OVERLAY_ADAPTER_SCHEMA,
  OVERLAY_ANCESTRY_LIMITS,
  OVERLAY_ANCESTRY_SCHEMA,
  STATE_OVERLAY_LIMITS,
  type AncestrySeed,
  type ArtifactRef,
  type CanonicalRef,
  type EvidenceState,
  type GROUP_OVERLAY_ADAPTER_SCHEMA,
  type OverlayAncestryManifest,
  type OverlayBase,
  type StateOverlay,
} from '../domain/index.js';
import {
  OVERLAY_REPLAY_LIMITS,
  applyWriteSetBytes,
  readFinalOverlay,
  readGroupAdapterOutput,
  readM1AdapterOutput,
  readOverlayAncestry,
  replayCost,
  replayStep,
  serializeGroupAdapterOutput,
  serializeM1AdapterOutput,
  serializeStateOverlay,
  validateGroupAdapterOutput,
  validateM1AdapterOutput,
  type ReplayIssueCode,
  type ReplayResult,
} from '../evidence/index.js';
import { canonicalBytes, isSha256Hex, sha256Hex } from '../foundation/index.js';
import type { ArtifactStore, StoreError } from '../ports/index.js';
import { verifyM1AdapterLineage, type M1AdapterLineage } from './adapter-lineage.js';
import { GROUP_ADAPTER_LINEAGE_LIMITS, verifyGroupAdapterLineage, type GroupAdapterLineage } from './group-lineage.js';

export const OVERLAY_ANCESTRY_VERIFIER_VERSION = '0.3.0';

/**
 * Bounds of one ancestry verification. The seed lineage verifiers keep their
 * own bounds and count their own reads: there is no limit shared by the three.
 */
export const OVERLAY_ANCESTRY_VERIFIER_LIMITS = Object.freeze({
  maxManifestBytes: OVERLAY_ANCESTRY_LIMITS.maxManifestBytes,
  maxSteps: OVERLAY_ANCESTRY_LIMITS.maxSteps,
  /** Artefacts read here, as follows from the step bound: the manifest, the adapter output and one write set per step. */
  maxArtifacts: OVERLAY_ANCESTRY_LIMITS.maxSteps + 2,
  maxWriteSetBytes: OVERLAY_REPLAY_LIMITS.maxWriteSetBytes,
  /**
   * Bytes of every artefact read here, counted from the references before
   * the first of them is read: manifest, the larger adapter output, and the
   * write sets. The write sets of a history the overlay contract allows fit
   * in one overlay, apart from the fields a layer does not keep (schema and
   * base, less than 256 bytes each).
   */
  maxReadBytes: OVERLAY_ANCESTRY_LIMITS.maxManifestBytes + GROUP_ADAPTER_LINEAGE_LIMITS.maxOutputBytes + STATE_OVERLAY_LIMITS.maxSerializedBytes + OVERLAY_ANCESTRY_LIMITS.maxSteps * 256,
  /** Sum of the canonical sizes of the overlays a replay builds, bounded from above before the first step (`replayCost`). Not a bound of time or memory. */
  maxReplayBytes: OVERLAY_REPLAY_LIMITS.maxReplayBytes,
});

const L = OVERLAY_ANCESTRY_VERIFIER_LIMITS;

export type OverlayAncestryStatus = 'verified' | 'inconsistent' | 'insufficient-evidence' | 'unsupported' | 'bounds';
type FailureStatus = Exclude<OverlayAncestryStatus, 'verified'>;

export type OverlayAncestryIssueCode =
  | ReplayIssueCode
  | 'invalid-request'
  | 'manifest-unavailable'
  | 'seed-unavailable'
  | 'seed-mismatch'
  | 'seed-lineage'
  | 'state-mismatch'
  | 'write-set-unavailable'
  | 'store';

export interface OverlayAncestryIssue {
  readonly code: OverlayAncestryIssueCode;
  /** Index of the failing step in the manifest; null for a failure outside the steps. */
  readonly step: number | null;
  readonly message: string;
  /** For `seed-lineage`: the issue code of the seed's own lineage verifier, whose status this result keeps. */
  readonly seedCode: string | null;
}

export interface OverlayAncestryRequest {
  readonly store: ArtifactStore;
  /** The trust anchor: reference of the ancestry manifest (SHA-256 of its canonical bytes, and size). */
  readonly ancestry: CanonicalRef;
  /** The overlay whose history is verified: serialized bytes or an in-memory value. */
  readonly finalOverlay: unknown;
  /** Accept a seed whose lineage has documents that were never retained; the result then states partial coverage. Default false. */
  readonly allowUnavailableDocuments?: boolean;
}

/** The lineage of the seed, as its own verifier reports it. */
export type SeedLineage = { readonly contract: typeof M1_OVERLAY_ADAPTER_SCHEMA; readonly lineage: M1AdapterLineage } | { readonly contract: typeof GROUP_OVERLAY_ADAPTER_SCHEMA; readonly lineage: GroupAdapterLineage };

export interface OverlayAncestry {
  readonly status: 'verified';
  readonly verifierVersion: typeof OVERLAY_ANCESTRY_VERIFIER_VERSION;
  /** The manifest this history was verified from. */
  readonly ancestry: CanonicalRef;
  readonly seed: { readonly output: CanonicalRef; readonly artifactDigest: string; readonly overlayDigest: string } & SeedLineage;
  readonly base: OverlayBase;
  /** What was applied again: every step of the manifest. */
  readonly replay: {
    readonly steps: number;
    readonly writes: number;
    /** Upper bound of the sum of the canonical overlay sizes (`replayCost`). Reads are counted apart, against `maxReadBytes`. */
    readonly cost: number;
  };
  /** The supplied overlay; its canonical bytes equal those of the reconstructed one. */
  readonly final: { readonly overlayDigest: string; readonly generation: number; readonly bytes: number };
  /** Document coverage of the seed lineage. Replay does not change it. */
  readonly seedCoverage: 'complete' | 'partial';
  /** Authority of every write set of the history. */
  readonly authority: 'hypothetical';
}

export type OverlayAncestryResult =
  | { readonly ok: true; readonly value: OverlayAncestry }
  | { readonly ok: false; readonly status: FailureStatus; readonly issues: readonly OverlayAncestryIssue[] };

// ---------------------------------------------------------------------------
// Failures: the first one stops the verification.

class AncestryFailure extends Error {
  readonly status: FailureStatus;
  readonly issue: OverlayAncestryIssue;
  constructor(status: FailureStatus, issue: OverlayAncestryIssue) {
    super(issue.message);
    this.status = status;
    this.issue = issue;
  }
}

function fail(status: FailureStatus, code: OverlayAncestryIssueCode, message: string, step: number | null = null, seedCode: string | null = null): never {
  const at = step === null ? message : `step ${String(step)}: ${message}`;
  throw new AncestryFailure(status, { code, step, message: at.length > 1024 ? `${at.slice(0, 1023)}…` : at, seedCode });
}

/** The value of a replay result, or its failure at `step`. */
function valueOf<T>(r: ReplayResult<T>, step: number | null = null): T {
  return r.ok ? r.value : fail(r.status, r.code, r.message, step);
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

const refText = (r: ArtifactRef): string => `${r.kind}:${r.sha256}:${String(r.size)}`;
const copyRef = (r: CanonicalRef): CanonicalRef => ({ kind: 'canonical', sha256: r.sha256, size: r.size });

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

/** Store errors, as in the seed lineage verifiers: missing or unreadable is missing evidence, a wrong object is an inconsistency. */
function storeStatus(error: StoreError): FailureStatus {
  if (error.code === 'missing' || error.code === 'io') return 'insufficient-evidence';
  if (error.code === 'too-large') return 'bounds';
  return 'inconsistent';
}

/** Reads one artefact and checks a private copy of its bytes against the reference, whatever the store checks. */
async function readArtifact(store: ArtifactStore, ref: CanonicalRef, what: string, unavailable: OverlayAncestryIssueCode, mismatch: OverlayAncestryIssueCode, step: number | null = null): Promise<Uint8Array> {
  const read = await store.read(copyRef(ref));
  if (!read.ok) {
    const status = storeStatus(read.error);
    return fail(status, status === 'insufficient-evidence' ? unavailable : status === 'bounds' ? 'limit' : mismatch, `${what} ${refText(ref)}: ${read.error.message}`, step);
  }
  const bytes = Uint8Array.from(read.value);
  if (bytes.byteLength !== ref.size || sha256Hex(bytes) !== ref.sha256) fail('inconsistent', mismatch, `${what} ${refText(ref)}: the store returned bytes that are not the referenced object`, step);
  return bytes;
}

// ---------------------------------------------------------------------------
// Seed

interface VerifiedSeed {
  readonly state: EvidenceState;
  readonly overlay: StateOverlay;
  readonly overlayBytes: number;
  readonly lineage: SeedLineage;
}

const maxOutputBytes = (contract: AncestrySeed['contract']): number => (contract === M1_OVERLAY_ADAPTER_SCHEMA ? M1_ADAPTER_LIMITS.maxSerializedBytes : GROUP_ADAPTER_LINEAGE_LIMITS.maxOutputBytes);

interface AdapterIssues {
  readonly ok: false;
  readonly issues: readonly { readonly code: string; readonly pointer: string; readonly message: string }[];
}

function outputFailure(r: AdapterIssues, contract: string): never {
  const first = r.issues[0];
  if (first?.code === 'unsupported' && first.pointer === '/contractVersion') return fail('unsupported', 'seed-version', `the seed is an output of ${contract} that this build does not read: ${first.message}`);
  const bounds = r.issues.some((i) => i.code === 'bounds');
  return fail(bounds ? 'bounds' : 'inconsistent', bounds ? 'limit' : 'seed-mismatch', `the seed is not a valid output of ${contract}: ${first === undefined ? '' : `${first.code} at ${first.pointer || '/'}: ${first.message}`}`);
}

function lineageFailure(r: { readonly status: FailureStatus; readonly issues: readonly { readonly code: string; readonly message: string }[] }): never {
  const first = r.issues[0];
  return fail(r.status, 'seed-lineage', `the seed lineage does not verify: ${first === undefined ? '' : `${first.code}: ${first.message}`}`, null, first?.code ?? null);
}

/**
 * The evidence state and seed overlay of a verified adapter output: the
 * output is canonical, is the one the manifest names by its own digest,
 * passes the lineage verifier of its contract, and holds the claimed seed
 * overlay over the claimed evidence state.
 */
async function verifiedSeed(store: ArtifactStore, seed: AncestrySeed, base: OverlayBase | null, bytes: Uint8Array, allowUnavailableDocuments: boolean): Promise<VerifiedSeed> {
  let state: EvidenceState;
  let overlay: StateOverlay;
  let lineage: SeedLineage;
  const identity = (artifactDigest: string, canonical: { readonly ok: boolean; readonly value?: Uint8Array }): void => {
    if (canonical.value === undefined || !sameBytes(canonical.value, bytes)) fail('inconsistent', 'seed-mismatch', 'the adapter output of the seed is not in canonical form');
    if (artifactDigest !== seed.artifactDigest) fail('inconsistent', 'seed-mismatch', `the manifest names adapter output ${seed.artifactDigest}; the stored output is ${artifactDigest}`);
  };
  if (seed.contract === M1_OVERLAY_ADAPTER_SCHEMA) {
    const output = readM1AdapterOutput(bytes);
    if (!output.ok) return outputFailure(output, seed.contract);
    identity(output.value.artifactDigest, serializeM1AdapterOutput(output.value));
    const { runId, documentSelection } = seed.lineage;
    const verified = await verifyM1AdapterLineage({ store, runId, output: output.value, allowUnavailableDocuments, ...(documentSelection === null ? {} : { documentSelection }) });
    if (!verified.ok) return lineageFailure(verified);
    ({ state, overlay } = output.value);
    lineage = { contract: seed.contract, lineage: verified.value };
  } else {
    const output = readGroupAdapterOutput(bytes);
    if (!output.ok) return outputFailure(output, seed.contract);
    identity(output.value.artifactDigest, serializeGroupAdapterOutput(output.value));
    const verified = await verifyGroupAdapterLineage({ store, groupManifest: copyRef(seed.lineage.manifest), output: output.value, allowUnavailableDocuments });
    if (!verified.ok) return lineageFailure(verified);
    ({ state, overlay } = output.value);
    lineage = { contract: seed.contract, lineage: verified.value };
  }
  // Both adapter contracts hold a seed overlay only; required here too, because the replay starts from it.
  if (overlay.generation !== 0 || overlay.parent !== null || overlay.layers.length !== 0) fail('inconsistent', 'seed-mismatch', 'the overlay of the adapter output is not a seed overlay');
  if (overlay.overlayDigest !== seed.overlayDigest) fail('inconsistent', 'seed-mismatch', `the manifest names seed overlay ${seed.overlayDigest}; the verified output holds ${overlay.overlayDigest}`);
  if (base !== null && (base.stateDigest !== state.stateDigest || base.observedDigest !== state.observedDigest)) fail('inconsistent', 'state-mismatch', `the manifest names evidence state ${base.stateDigest}; the verified output holds ${state.stateDigest}`);
  const serialized = serializeStateOverlay(overlay);
  if (!serialized.ok) return fail('inconsistent', 'seed-mismatch', 'the seed overlay does not serialize');
  return { state, overlay, overlayBytes: serialized.value.byteLength, lineage };
}

/** The replay cost of a history (`replayCost`), refused before its first step when it exceeds the bound. */
function boundedCost(seedOverlayBytes: number, sizes: readonly number[]): number {
  const cost = replayCost(seedOverlayBytes, sizes);
  if (cost > L.maxReplayBytes) fail('bounds', 'limit', `replaying ${String(sizes.length)} steps would build up to ${String(cost)} bytes of overlays, more than ${String(L.maxReplayBytes)}; no step was applied`);
  return cost;
}

// ---------------------------------------------------------------------------
// Verification

function anchorOf(value: unknown): CanonicalRef {
  const { kind, sha256, size } = (typeof value === 'object' && value !== null ? value : {}) as Partial<Record<'kind' | 'sha256' | 'size', unknown>>;
  if (kind !== 'canonical' || typeof sha256 !== 'string' || !isSha256Hex(sha256) || typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) return fail('inconsistent', 'invalid-request', 'the ancestry must be a canonical reference');
  if (size > L.maxManifestBytes) fail('bounds', 'limit', `the ancestry manifest exceeds ${String(L.maxManifestBytes)} bytes`);
  return { kind, sha256, size };
}

function partialAllowed(value: unknown): boolean {
  if (value !== undefined && typeof value !== 'boolean') return fail('inconsistent', 'invalid-request', 'allowUnavailableDocuments must be a boolean');
  return value === true;
}

async function ancestryOf(request: OverlayAncestryRequest): Promise<OverlayAncestry> {
  if (typeof request !== 'object' || (request as unknown) === null) return fail('inconsistent', 'invalid-request', 'the request must be an object');
  const { store, finalOverlay } = request;
  const anchor = anchorOf(request.ancestry);
  const allow = partialAllowed(request.allowUnavailableDocuments);

  // 1. The manifest the anchor names, and the size of everything it names.
  const manifest = valueOf(readOverlayAncestry(await readArtifact(store, anchor, 'ancestry manifest', 'manifest-unavailable', 'manifest-mismatch')));
  const { seed, base, steps, final } = manifest;
  if (seed.output.size > maxOutputBytes(seed.contract)) fail('bounds', 'limit', `the adapter output ${refText(seed.output)} exceeds ${String(maxOutputBytes(seed.contract))} bytes`);
  const sizes = steps.map((s) => s.writeSet.size);
  sizes.forEach((size, i) => {
    if (size > L.maxWriteSetBytes) fail('bounds', 'limit', `the write set exceeds ${String(L.maxWriteSetBytes)} bytes`, i);
  });
  const total = sizes.reduce((n, size) => n + size, anchor.size + seed.output.size);
  if (total > L.maxReadBytes) fail('bounds', 'limit', `the verification would read ${String(total)} bytes, more than ${String(L.maxReadBytes)}`);

  // 2. The verified seed.
  const verified = await verifiedSeed(store, seed, base, await readArtifact(store, seed.output, 'adapter output', 'seed-unavailable', 'seed-mismatch'), allow);
  const cost = boundedCost(verified.overlayBytes, sizes);

  // 3. The supplied overlay, over the verified evidence state.
  const candidate = valueOf(readFinalOverlay(finalOverlay, verified.state));
  if (candidate.overlayDigest !== final.overlayDigest) fail('inconsistent', 'final-mismatch', `the manifest names final overlay ${final.overlayDigest}; the supplied overlay is ${candidate.overlayDigest}`);

  // 4. Replay from the stored write sets.
  let overlay = verified.overlay;
  let writes = 0;
  for (const [i, step] of steps.entries()) {
    const bytes = await readArtifact(store, step.writeSet, 'write set', 'write-set-unavailable', 'write-set-mismatch', i);
    overlay = valueOf(replayStep(overlay, step, bytes), i);
    writes += overlay.layers[i]?.writes.length ?? 0;
  }

  // 5. The supplied overlay is the reconstructed one, byte for byte.
  const expected = serializeStateOverlay(overlay);
  const actual = serializeStateOverlay(candidate);
  if (!expected.ok || !actual.ok) return fail('inconsistent', 'final-mismatch', 'an overlay does not serialize');
  if (!sameBytes(expected.value, actual.value)) fail('inconsistent', 'final-mismatch', `the history gives overlay ${overlay.overlayDigest} of generation ${String(overlay.generation)}; the supplied overlay is ${candidate.overlayDigest} of generation ${String(candidate.generation)}`);

  return {
    status: 'verified',
    verifierVersion: OVERLAY_ANCESTRY_VERIFIER_VERSION,
    ancestry: anchor,
    seed: { output: copyRef(seed.output), artifactDigest: seed.artifactDigest, overlayDigest: seed.overlayDigest, ...verified.lineage },
    base: { ...base },
    replay: { steps: steps.length, writes, cost },
    final: { overlayDigest: overlay.overlayDigest, generation: overlay.generation, bytes: expected.value.byteLength },
    seedCoverage: verified.lineage.lineage.coverage,
    authority: 'hypothetical',
  };
}

async function typed<T>(operation: () => Promise<T>): Promise<{ readonly ok: true; readonly value: T } | { readonly ok: false; readonly status: FailureStatus; readonly issues: readonly OverlayAncestryIssue[] }> {
  try {
    return { ok: true, value: await operation() };
  } catch (caught) {
    if (caught instanceof AncestryFailure) return deepFreeze({ ok: false, status: caught.status, issues: [caught.issue] });
    throw caught;
  }
}

/**
 * Verifies the ancestry of an overlay from the manifest the caller names.
 * Reads only. Deterministic for the same store content and request; a
 * failure carries one issue, from the first check that fails.
 */
export function verifyOverlayAncestry(request: OverlayAncestryRequest): Promise<OverlayAncestryResult> {
  return typed(async () => deepFreeze(await ancestryOf(request)));
}

// ---------------------------------------------------------------------------
// Publication

export interface OverlayAncestryPublication {
  readonly store: ArtifactStore;
  /** The adapter output (serialized bytes or an in-memory value), with its contract and lineage anchor. */
  readonly seed:
    | { readonly contract: typeof M1_OVERLAY_ADAPTER_SCHEMA; readonly output: unknown; readonly runId: string; readonly documentSelection?: readonly string[] }
    | { readonly contract: typeof GROUP_OVERLAY_ADAPTER_SCHEMA; readonly output: unknown; readonly groupManifest: CanonicalRef };
  /** Write-set documents, in application order. */
  readonly writeSets: readonly unknown[];
  readonly allowUnavailableDocuments?: boolean;
}

export type OverlayAncestryPublicationResult =
  | { readonly ok: true; readonly value: { readonly ref: CanonicalRef; readonly manifest: OverlayAncestryManifest; readonly finalOverlay: StateOverlay } }
  | { readonly ok: false; readonly status: FailureStatus; readonly issues: readonly OverlayAncestryIssue[] };

const refOf = (bytes: Uint8Array): CanonicalRef => ({ kind: 'canonical', sha256: sha256Hex(bytes), size: bytes.byteLength });

/** Stores the canonical value `bytes` encodes; a store that answers with another reference is refused. */
async function put(store: ArtifactStore, bytes: Uint8Array, what: string, step: number | null = null): Promise<void> {
  const ref = refOf(bytes);
  const r = await store.putCanonical(JSON.parse(new TextDecoder().decode(bytes)) as unknown);
  if (!r.ok) return fail(storeStatus(r.error), 'store', `${what} could not be stored: ${r.error.message}`, step);
  if (r.value.sha256 !== ref.sha256 || r.value.size !== ref.size) fail('inconsistent', 'store', `the store answered with another reference for ${what}`, step);
}

async function publication(p: OverlayAncestryPublication): Promise<{ ref: CanonicalRef; manifest: OverlayAncestryManifest; finalOverlay: StateOverlay }> {
  const { store } = p;
  const allow = partialAllowed(p.allowUnavailableDocuments);
  // Everything the caller supplies, as canonical bytes, before the first wait.
  if (p.writeSets.length > L.maxSteps) fail('bounds', 'limit', `more than ${String(L.maxSteps)} write sets`);
  const writeSets = p.writeSets.map((w, i) => {
    const bytes = canonicalBytes(w);
    if (!bytes.ok) return fail('inconsistent', 'write-set-mismatch', `the write set is not canonicalizable: ${bytes.error}`, i);
    if (bytes.value.byteLength > L.maxWriteSetBytes) fail('bounds', 'limit', `the write set exceeds ${String(L.maxWriteSetBytes)} bytes`, i);
    return bytes.value;
  });
  let outputBytes: Uint8Array;
  let seed: AncestrySeed;
  if (p.seed.contract === M1_OVERLAY_ADAPTER_SCHEMA) {
    const output = p.seed.output instanceof Uint8Array ? readM1AdapterOutput(p.seed.output) : validateM1AdapterOutput(p.seed.output);
    if (!output.ok) return outputFailure(output, p.seed.contract);
    const bytes = serializeM1AdapterOutput(output.value);
    if (!bytes.ok) return outputFailure(bytes, p.seed.contract);
    outputBytes = bytes.value;
    const documentSelection = p.seed.documentSelection === undefined ? null : [...p.seed.documentSelection].sort();
    seed = { contract: p.seed.contract, output: refOf(outputBytes), artifactDigest: output.value.artifactDigest, overlayDigest: output.value.overlay.overlayDigest, lineage: { anchor: 'ingest-run', runId: p.seed.runId, documentSelection } };
  } else {
    const output = p.seed.output instanceof Uint8Array ? readGroupAdapterOutput(p.seed.output) : validateGroupAdapterOutput(p.seed.output);
    if (!output.ok) return outputFailure(output, p.seed.contract);
    const bytes = serializeGroupAdapterOutput(output.value);
    if (!bytes.ok) return outputFailure(bytes, p.seed.contract);
    outputBytes = bytes.value;
    seed = { contract: p.seed.contract, output: refOf(outputBytes), artifactDigest: output.value.artifactDigest, overlayDigest: output.value.overlay.overlayDigest, lineage: { anchor: 'group-evidence-manifest', manifest: copyRef(p.seed.groupManifest) } };
  }

  // The history is verified before anything is written.
  const verified = await verifiedSeed(store, seed, null, outputBytes, allow);
  boundedCost(verified.overlayBytes, writeSets.map((w) => w.byteLength));
  let overlay = verified.overlay;
  const steps = writeSets.map((bytes, i) => {
    const parent = overlay.overlayDigest;
    overlay = valueOf(applyWriteSetBytes(overlay, bytes), i);
    return { writeSet: refOf(bytes), parent, child: overlay.overlayDigest };
  });
  const manifest: OverlayAncestryManifest = {
    schema: OVERLAY_ANCESTRY_SCHEMA,
    seed,
    base: { stateDigest: verified.state.stateDigest, observedDigest: verified.state.observedDigest },
    steps,
    final: { overlayDigest: overlay.overlayDigest, generation: overlay.generation },
  };
  const manifestBytes = canonicalBytes(manifest);
  if (!manifestBytes.ok) return fail('inconsistent', 'manifest-mismatch', `the ancestry manifest is not canonicalizable: ${manifestBytes.error}`);
  const checked = valueOf(readOverlayAncestry(manifestBytes.value));

  await put(store, outputBytes, 'the adapter output');
  for (const [i, bytes] of writeSets.entries()) await put(store, bytes, 'the write set', i);
  await put(store, manifestBytes.value, 'the ancestry manifest');
  return { ref: refOf(manifestBytes.value), manifest: deepFreeze(checked), finalOverlay: overlay };
}

/**
 * Stores the history of an overlay: verifies the seed, applies the write
 * sets, then stores the adapter output, each write set and the ancestry
 * manifest as canonical artefacts. Returns the manifest reference, computed
 * here, which is the trust anchor of `verifyOverlayAncestry`. Nothing is
 * written when the seed or a write set does not verify.
 */
export function publishOverlayAncestry(p: OverlayAncestryPublication): Promise<OverlayAncestryPublicationResult> {
  return typed(() => publication(p));
}
