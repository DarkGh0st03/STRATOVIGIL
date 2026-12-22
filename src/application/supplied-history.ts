// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Stored supplied histories and the records of their verification (M4c).
 *
 * - `publishSuppliedHistory` stores one supplied history with a manifest that
 *   names the exact context it is about. The context is rebuilt from the
 *   store by the derivation verifier first; nothing is written otherwise.
 * - `openSuppliedHistory` reads such a manifest back, rebuilds the context
 *   and requires every component the manifest names to be the rebuilt one.
 * - `verifySuppliedHistory` runs the independent verifier on a record of the
 *   engine for that history and stores the outcome, whatever it is.
 * - `requireVerifiedHistory` is the only way a consumer obtains a verified
 *   history: the stored record must be VERIFIED, be of the history, context,
 *   profile, versions and build the consumer has, and be what the verifier
 *   gives again now. A stored status is never believed.
 *
 * The caller gives references, the history and the record of the engine; it
 * gives no context. The engine is not imported: its record is an input.
 * Nothing here builds, extends or changes a history, and a verified history
 * is a verified structure, never an authorization. See
 * docs/phase-08/m4c/STORED_HISTORY_MODEL.md.
 */
import {
  BuildIdentity,
  HISTORY_VERIFICATION_RECORD_SCHEMA,
  HistoryVerificationRecord,
  M1_OVERLAY_ADAPTER_SCHEMA,
  SUPPLIED_HISTORY_LIMITS,
  SUPPLIED_HISTORY_SCHEMA,
  SemanticProfileName,
  SuppliedHistoryManifest,
  TRANSITION_HISTORY_LIMITS,
  TRANSITION_HISTORY_RECORD_LIMITS,
  TransitionHistory,
  TransitionHistoryRecord,
  type CanonicalRef,
  type HistoryContextBinding,
} from '../domain/index.js';
import { readM1AdapterOutput, readOverlayAncestry } from '../evidence/index.js';
import { canonicalBytes, decodeJson, isSha256Hex, sha256Hex, type JsonLimits } from '../foundation/index.js';
import type { ArtifactStore } from '../ports/index.js';
import { HISTORY_VERIFIER_VERSION, verifyTransitionHistoryRecord, type HistoryVerificationContext } from '../verification/index.js';
import { ENVIRONMENT_DERIVATION_VERIFIER_VERSION, verifyEnvironmentWithSupport } from './environment-derivation.js';

const L = SUPPLIED_HISTORY_LIMITS;

export type SuppliedHistoryFailureStatus = 'inconsistent' | 'insufficient-evidence' | 'unsupported' | 'bounds';

export type SuppliedHistoryIssueCode =
  | 'invalid-request'
  | 'limit'
  | 'store'
  /** The environment, its overlays or its assessment do not verify. */
  | 'context'
  /** A component of the context, or the history, is not of the rebuilt context. */
  | 'context-mismatch'
  /** The seed of the overlay history is not an M1 adapter output. */
  | 'seed-contract'
  | 'manifest-unavailable'
  | 'manifest-mismatch'
  | 'manifest-version'
  | 'malformed-manifest'
  | 'history-unavailable'
  | 'history-mismatch'
  | 'malformed-history'
  | 'engine-record-unavailable'
  | 'engine-record-mismatch'
  | 'malformed-engine-record'
  | 'verification-unavailable'
  | 'verification-mismatch'
  | 'verification-version'
  | 'malformed-verification'
  /** The record is of another supplied history, profile, build or version. */
  | 'other-history'
  | 'other-profile'
  | 'stale-build'
  | 'stale-version'
  /** The record says that verification failed or was not completed. */
  | 'not-verified'
  /** The verifier does not give this record now. */
  | 'not-reproduced';

export interface SuppliedHistoryIssue {
  readonly code: SuppliedHistoryIssueCode;
  readonly message: string;
  /** The issue code of the component that failed, for `context`; null otherwise. */
  readonly componentCode: string | null;
}

export type SuppliedHistoryResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly status: SuppliedHistoryFailureStatus; readonly issue: SuppliedHistoryIssue };

class HistoryFailure extends Error {
  readonly status: SuppliedHistoryFailureStatus;
  readonly issue: SuppliedHistoryIssue;
  constructor(status: SuppliedHistoryFailureStatus, issue: SuppliedHistoryIssue) {
    super(issue.message);
    this.status = status;
    this.issue = issue;
  }
}

function fail(status: SuppliedHistoryFailureStatus, code: SuppliedHistoryIssueCode, message: string, componentCode: string | null = null): never {
  throw new HistoryFailure(status, { code, message: message.slice(0, 1024), componentCode });
}

async function typed<T>(work: () => Promise<T>): Promise<SuppliedHistoryResult<T>> {
  try {
    return Object.freeze({ ok: true as const, value: await work() });
  } catch (caught) {
    if (caught instanceof HistoryFailure) return Object.freeze({ ok: false as const, status: caught.status, issue: Object.freeze(caught.issue) });
    throw caught;
  }
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

// ---------------------------------------------------------------------------
// Reading and writing canonical objects

const refOf = (bytes: Uint8Array): CanonicalRef => ({ kind: 'canonical', sha256: sha256Hex(bytes), size: bytes.byteLength });
const sameRef = (a: CanonicalRef, b: CanonicalRef): boolean => a.sha256 === b.sha256 && a.size === b.size;

function text(value: unknown): string {
  const b = canonicalBytes(value);
  if (!b.ok) return fail('inconsistent', 'invalid-request', `not canonicalizable: ${b.error}`);
  return new TextDecoder().decode(b.value);
}

function anchorOf(value: unknown, what: string): CanonicalRef {
  const { kind, sha256, size } = (typeof value === 'object' && value !== null ? value : {}) as Partial<Record<'kind' | 'sha256' | 'size', unknown>>;
  if (kind !== 'canonical' || typeof sha256 !== 'string' || !isSha256Hex(sha256) || typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) return fail('inconsistent', 'invalid-request', `${what} must be a canonical reference`);
  return { kind, sha256, size };
}

interface Kind {
  readonly what: string;
  readonly maxBytes: number;
  readonly unavailable: SuppliedHistoryIssueCode;
  readonly mismatch: SuppliedHistoryIssueCode;
  readonly malformed: SuppliedHistoryIssueCode;
}

const MANIFEST: Kind = { what: 'supplied-history manifest', maxBytes: L.maxManifestBytes, unavailable: 'manifest-unavailable', mismatch: 'manifest-mismatch', malformed: 'malformed-manifest' };
const HISTORY: Kind = { what: 'history', maxBytes: TRANSITION_HISTORY_LIMITS.maxSerializedBytes, unavailable: 'history-unavailable', mismatch: 'history-mismatch', malformed: 'malformed-history' };
const ENGINE_RECORD: Kind = { what: 'engine record', maxBytes: TRANSITION_HISTORY_RECORD_LIMITS.maxSerializedBytes, unavailable: 'engine-record-unavailable', mismatch: 'engine-record-mismatch', malformed: 'malformed-engine-record' };
const VERIFICATION: Kind = { what: 'verification record', maxBytes: L.maxVerificationBytes, unavailable: 'verification-unavailable', mismatch: 'verification-mismatch', malformed: 'malformed-verification' };
const CONTEXT: Kind = { what: 'context artifact', maxBytes: Number.MAX_SAFE_INTEGER, unavailable: 'context', mismatch: 'context', malformed: 'context' };

const JSON_SHAPE: Omit<JsonLimits, 'maxBytes'> = { maxDepth: 24, maxStringLength: 4096, maxMembers: 64, maxElements: 4096, maxNodes: 2_000_000, maxNumberLength: 64 };

/** Reads one object and checks a private copy of its bytes against the reference, whatever the store checks. */
async function readBytes(store: ArtifactStore, ref: CanonicalRef, k: Kind): Promise<Uint8Array> {
  if (ref.size > k.maxBytes) fail('bounds', 'limit', `the ${k.what} exceeds ${String(k.maxBytes)} bytes`);
  const read = await store.read({ kind: 'canonical', sha256: ref.sha256, size: ref.size });
  if (!read.ok) {
    if (read.error.code === 'missing' || read.error.code === 'io') return fail('insufficient-evidence', k.unavailable, `${k.what}: ${read.error.message}`);
    return read.error.code === 'too-large' ? fail('bounds', 'limit', `${k.what}: ${read.error.message}`) : fail('inconsistent', k.mismatch, `${k.what}: ${read.error.message}`);
  }
  const bytes = Uint8Array.from(read.value);
  if (!sameRef(refOf(bytes), ref)) fail('inconsistent', k.mismatch, `${k.what}: the store returned bytes that are not the referenced object`);
  return bytes;
}

/** Decodes bytes under the bounds of the kind and requires the canonical form. */
function decoded(bytes: Uint8Array, k: Kind): unknown {
  const d = decodeJson(bytes, { ...JSON_SHAPE, maxBytes: k.maxBytes });
  if (!d.ok) return d.error.category === 'out-of-bound' ? fail('bounds', 'limit', `the ${k.what} is out of bounds: ${d.error.message}`) : fail('inconsistent', k.malformed, `the ${k.what} does not decode: ${d.error.message}`);
  const canonical = canonicalBytes(d.value);
  if (!canonical.ok || !sameRef(refOf(canonical.value), refOf(bytes))) fail('inconsistent', k.malformed, `the ${k.what} is not in canonical form`);
  return d.value;
}

interface Parser<T> {
  safeParse(value: unknown): { readonly success: true; readonly data: T } | { readonly success: false; readonly error: { readonly issues: readonly { readonly path: readonly PropertyKey[]; readonly message: string }[] } };
}

function parsed<T>(schema: Parser<T>, value: unknown, code: SuppliedHistoryIssueCode, what: string): T {
  const r = schema.safeParse(value);
  if (r.success) return r.data;
  const first = r.error.issues[0];
  return fail('inconsistent', code, `the ${what} does not follow its contract: ${first === undefined ? '' : `${first.path.map(String).join('/')}: ${first.message}`}`);
}

/** Refuses another version of the same family before the contract is read. */
function versionOf(value: unknown, schema: string, code: SuppliedHistoryIssueCode): void {
  const named = typeof value === 'object' && value !== null ? (value as Record<string, unknown>)['schema'] : undefined;
  if (typeof named === 'string' && named !== schema && named.startsWith(schema.slice(0, schema.lastIndexOf('/') + 1))) fail('unsupported', code, `${named.slice(0, 80)} is not supported (supported: ${schema})`);
}

/** The canonical bytes of a value the caller supplies, under the bound of its kind. */
function bytesOf(value: unknown, k: Kind): Uint8Array {
  const b = canonicalBytes(value);
  if (!b.ok) return fail('inconsistent', k.malformed, `the ${k.what} is not canonicalizable: ${b.error}`);
  if (b.value.byteLength > k.maxBytes) fail('bounds', 'limit', `the ${k.what} exceeds ${String(k.maxBytes)} bytes`);
  return b.value;
}

async function put(store: ArtifactStore, bytes: Uint8Array, k: Kind): Promise<CanonicalRef> {
  const ref = refOf(bytes);
  const r = await store.putCanonical(JSON.parse(new TextDecoder().decode(bytes)) as unknown);
  if (!r.ok) return fail(r.error.code === 'io' ? 'insufficient-evidence' : 'inconsistent', 'store', `the ${k.what} could not be stored: ${r.error.message}`);
  if (!sameRef(r.value, ref)) fail('inconsistent', 'store', `the store answered with another reference for the ${k.what}`);
  return ref;
}

// ---------------------------------------------------------------------------
// The context, rebuilt from the store

interface Rebuilt {
  readonly context: HistoryVerificationContext;
  readonly binding: HistoryContextBinding;
}

/** The context of a history below a derivation manifest. Everything but the two references of the history comes from the store. */
async function rebuild(store: ArtifactStore, derivation: CanonicalRef, history: TransitionHistory, allowPartial: boolean): Promise<Rebuilt> {
  const verified = await verifyEnvironmentWithSupport({ store, derivation, allowUnavailableDocuments: allowPartial });
  if (!verified.ok) {
    const first = verified.issues[0];
    return fail(verified.status, 'context', `the environment does not verify: ${first === undefined ? '' : `${first.code}: ${first.message}`}`, first?.code ?? null);
  }
  const { environment, support, derivation: d } = verified.value;
  const ancestry = readOverlayAncestry(await readBytes(store, d.overlays.ancestry, CONTEXT));
  if (!ancestry.ok) return fail('inconsistent', 'context', `the verified ancestry manifest no longer reads: ${ancestry.message}`);
  const { seed } = ancestry.value;
  if (seed.contract !== M1_OVERLAY_ADAPTER_SCHEMA) return fail('unsupported', 'seed-contract', `a history is checked over an M1 adapter output; the seed is ${seed.contract}`);
  const m1 = readM1AdapterOutput(await readBytes(store, seed.output, CONTEXT));
  if (!m1.ok) return fail('inconsistent', 'context', 'the verified adapter output no longer reads');
  if (m1.value.state.stateDigest !== support.state.stateDigest) return fail('inconsistent', 'context', 'the adapter output holds another evidence state than the verified one');

  if (history.pre.environmentDigest !== environment.environmentDigest) fail('inconsistent', 'context-mismatch', 'the history is of another environment');
  const start = support.overlays.find((o) => o.overlayDigest === history.pre.overlayDigest);
  if (start === undefined) return fail('inconsistent', 'context-mismatch', 'the history starts from an overlay outside the verified overlay history');
  return {
    context: { environment, support, m1: m1.value },
    binding: {
      derivation,
      environmentDigest: environment.environmentDigest,
      stateDigest: support.state.stateDigest,
      adapterOutput: { kind: 'canonical', sha256: seed.output.sha256, size: seed.output.size },
      startOverlay: { overlayDigest: start.overlayDigest, generation: start.generation },
      finalOverlayDigest: d.overlays.finalOverlayDigest,
      assessmentDigest: d.assessment?.assessmentDigest ?? null,
      seedCoverage: d.overlays.seedCoverage,
      initialIdentity: history.initial.identityId,
    },
  };
}

/** The first component of a context that is not the rebuilt one. */
function requireContext(named: HistoryContextBinding, rebuilt: HistoryContextBinding, what: string): void {
  for (const k of Object.keys(rebuilt) as (keyof HistoryContextBinding)[]) if (text(named[k]) !== text(rebuilt[k])) fail('inconsistent', 'context-mismatch', `the ${what} names another ${k} than the one rebuilt from the store`);
}

// ---------------------------------------------------------------------------
// Publication and reading of a supplied history

export interface SuppliedHistoryPublication {
  readonly store: ArtifactStore;
  /** A transition history document, written by its supplier. */
  readonly history: unknown;
  /** The derivation manifest of the environment the history is about. */
  readonly derivation: CanonicalRef;
  readonly profile: SemanticProfileName;
  /** Passed to the overlay ancestry verifier; the manifest records the coverage. Default false. */
  readonly allowUnavailableDocuments?: boolean;
}

export interface PublishedSuppliedHistory {
  readonly ref: CanonicalRef;
  readonly manifest: SuppliedHistoryManifest;
}

/** Stores a supplied history with the manifest of its context, once that context verifies. */
export function publishSuppliedHistory(p: SuppliedHistoryPublication): Promise<SuppliedHistoryResult<PublishedSuppliedHistory>> {
  return typed(async () => {
    // Everything the caller supplies, as values of this call, before the first wait.
    const derivation = anchorOf(p.derivation, 'the derivation');
    const profile = parsed(SemanticProfileName, p.profile, 'invalid-request', 'semantic profile name');
    const bytes = bytesOf(p.history, HISTORY);
    const history = parsed(TransitionHistory, decoded(bytes, HISTORY), 'malformed-history', 'history');
    const { binding } = await rebuild(p.store, derivation, history, p.allowUnavailableDocuments === true);
    const manifest: SuppliedHistoryManifest = { schema: SUPPLIED_HISTORY_SCHEMA, history: refOf(bytes), context: binding, profile };
    await put(p.store, bytes, HISTORY);
    return deepFreeze({ ref: await put(p.store, bytesOf(manifest, MANIFEST), MANIFEST), manifest });
  });
}

export interface OpenedSuppliedHistory {
  readonly ref: CanonicalRef;
  readonly manifest: SuppliedHistoryManifest;
  readonly history: TransitionHistory;
  /** Environment, support and adapter output rebuilt from the store. */
  readonly context: HistoryVerificationContext;
}

async function opened(store: ArtifactStore, value: unknown): Promise<OpenedSuppliedHistory> {
  const ref = anchorOf(value, 'the supplied history');
  const raw = decoded(await readBytes(store, ref, MANIFEST), MANIFEST);
  versionOf(raw, SUPPLIED_HISTORY_SCHEMA, 'manifest-version');
  const manifest = deepFreeze(parsed(SuppliedHistoryManifest, raw, 'malformed-manifest', 'supplied-history manifest'));
  const history = deepFreeze(parsed(TransitionHistory, decoded(await readBytes(store, manifest.history, HISTORY), HISTORY), 'malformed-history', 'history'));
  const { context, binding } = await rebuild(store, manifest.context.derivation, history, manifest.context.seedCoverage === 'partial');
  requireContext(manifest.context, binding, 'manifest');
  return Object.freeze({ ref, manifest, history, context: Object.freeze(context) });
}

/** Reads a supplied history and rebuilds the context its manifest names. Reads only. */
export function openSuppliedHistory(p: { readonly store: ArtifactStore; readonly suppliedHistory: CanonicalRef }): Promise<SuppliedHistoryResult<OpenedSuppliedHistory>> {
  return typed(() => opened(p.store, p.suppliedHistory));
}

// ---------------------------------------------------------------------------
// Verification records

/** The verification record of an engine record for an opened supplied history. */
function verificationOf(o: OpenedSuppliedHistory, engine: TransitionHistoryRecord, engineRef: CanonicalRef, build: BuildIdentity): HistoryVerificationRecord {
  const v = verifyTransitionHistoryRecord({ record: engine, history: o.history, context: o.context });
  return {
    schema: HISTORY_VERIFICATION_RECORD_SCHEMA,
    suppliedHistory: o.ref,
    engineRecord: engineRef,
    history: o.manifest.history,
    context: o.manifest.context,
    profile: o.manifest.profile,
    versions: { engine: engine.versions, historyVerifier: v.verifierVersion, environmentDerivationVerifier: ENVIRONMENT_DERIVATION_VERIFIER_VERSION },
    build,
    outcome: engine.conclusion.outcome,
    status: v.status,
    checks: v.checks.map((c) => ({ ...c })),
    authorization: 'not-established',
  };
}

export interface SuppliedHistoryVerification {
  readonly store: ArtifactStore;
  readonly suppliedHistory: CanonicalRef;
  /** The record of the engine about that history. */
  readonly record: unknown;
  /** The build that verifies (`historyBuildIdentity`). */
  readonly build: BuildIdentity;
}

/** Verifies an engine record of a stored supplied history and stores the outcome, also when it fails. */
export function verifySuppliedHistory(p: SuppliedHistoryVerification): Promise<SuppliedHistoryResult<{ readonly ref: CanonicalRef; readonly record: HistoryVerificationRecord }>> {
  return typed(async () => {
    const build = parsed(BuildIdentity, p.build, 'invalid-request', 'build identity');
    const engineBytes = bytesOf(p.record, ENGINE_RECORD);
    const engine = parsed(TransitionHistoryRecord, decoded(engineBytes, ENGINE_RECORD), 'malformed-engine-record', 'engine record');
    const o = await opened(p.store, p.suppliedHistory);
    const record = verificationOf(o, engine, refOf(engineBytes), build);
    const bytes = bytesOf(record, VERIFICATION);
    await put(p.store, engineBytes, ENGINE_RECORD);
    return deepFreeze({ ref: await put(p.store, bytes, VERIFICATION), record: parsed(HistoryVerificationRecord, decoded(bytes, VERIFICATION), 'malformed-verification', 'verification record') });
  });
}

export interface VerifiedHistoryRequest {
  readonly store: ArtifactStore;
  /** The verification record to rely on. */
  readonly verification: CanonicalRef;
  /** What the consumer is about: the record must be of exactly this. */
  readonly suppliedHistory: CanonicalRef;
  readonly profile: SemanticProfileName;
  readonly build: BuildIdentity;
}

export interface VerifiedSuppliedHistory extends OpenedSuppliedHistory {
  /** The verification record, and its reference. */
  readonly reference: CanonicalRef;
  readonly record: HistoryVerificationRecord;
  /** The verified record of the engine; its conclusion need not be `consistent`. */
  readonly engineRecord: TransitionHistoryRecord;
}

/** A verified history for a consumer, or the reason why the record cannot be used. Reads only. */
export function requireVerifiedHistory(p: VerifiedHistoryRequest): Promise<SuppliedHistoryResult<VerifiedSuppliedHistory>> {
  return typed(async () => {
    const reference = anchorOf(p.verification, 'the verification record');
    const wanted = anchorOf(p.suppliedHistory, 'the supplied history');
    const profile = text(parsed(SemanticProfileName, p.profile, 'invalid-request', 'semantic profile name'));
    const build = parsed(BuildIdentity, p.build, 'invalid-request', 'build identity');

    const raw = decoded(await readBytes(p.store, reference, VERIFICATION), VERIFICATION);
    versionOf(raw, HISTORY_VERIFICATION_RECORD_SCHEMA, 'verification-version');
    const record = deepFreeze(parsed(HistoryVerificationRecord, raw, 'malformed-verification', 'verification record'));

    // Of what the consumer asks for, made by this build and these versions.
    if (!sameRef(record.suppliedHistory, wanted)) fail('inconsistent', 'other-history', 'the record is of another supplied history');
    if (text(record.profile) !== profile) fail('inconsistent', 'other-profile', 'the record is of another semantic profile');
    if (text(record.build) !== text(build)) fail('inconsistent', 'stale-build', 'the record was made by another build');
    if (record.versions.historyVerifier !== HISTORY_VERIFIER_VERSION || record.versions.environmentDerivationVerifier !== ENVIRONMENT_DERIVATION_VERIFIER_VERSION) fail('inconsistent', 'stale-version', 'the record was made by other verifier versions');

    // In the context rebuilt now.
    const o = await opened(p.store, wanted);
    requireContext(record.context, o.manifest.context, 'verification record');
    if (record.status !== 'VERIFIED') fail('inconsistent', 'not-verified', `the verification is ${record.status}`);

    // And what the verifier gives again.
    const engine = parsed(TransitionHistoryRecord, decoded(await readBytes(p.store, record.engineRecord, ENGINE_RECORD), ENGINE_RECORD), 'malformed-engine-record', 'engine record');
    if (text(verificationOf(o, engine, record.engineRecord, build)) !== text(record)) fail('inconsistent', 'not-reproduced', 'the verifier does not give this record');
    return Object.freeze({ ...o, reference, record, engineRecord: deepFreeze(engine) });
  });
}
