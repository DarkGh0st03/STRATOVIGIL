// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Derivation of a variable environment (M4a): verifies, from a derivation
 * manifest the caller names, that a stored environment is the one its log
 * gives over a verified overlay history, with an assessment recomputed from a
 * named freshness policy, and that it extends the parent the manifest names.
 *
 * The verifier
 * 1. reads the manifest by its anchor and checks its form and version;
 * 2. verifies the overlay history with the overlay ancestry verifier, then
 *    reconstructs every overlay of it from the stored seed and write sets:
 *    the caller supplies no overlay, state or assessment;
 * 3. computes the assessment from the named policy and the verified state;
 * 4. replays the environment with that support, requires its canonical form,
 *    the digest the manifest names, and every overlay point it records to be
 *    the overlay of that generation of the verified history;
 * 5. reads the parent the same way and requires it to be a prefix of the
 *    environment: same root, the same first steps;
 * 6. counts what the environment leaves unresolved.
 *
 * What a verified derivation establishes is reported as four separate
 * statements: structure, reproduced derivation, verified lineage, and
 * semantics, which is never established here. See
 * docs/phase-08/m4a/ENVIRONMENT_DERIVATION_MODEL.md.
 */
import {
  ENVIRONMENT_DERIVATION_LIMITS,
  ENVIRONMENT_DERIVATION_SCHEMA,
  EnvironmentDerivationManifest,
  GROUP_OVERLAY_ADAPTER_SCHEMA,
  STATE_FRESHNESS_LIMITS,
  STATE_OVERLAY_LIMITS,
  VARIABLE_ENVIRONMENT_LIMITS,
  type CanonicalRef,
  type EvidenceState,
  type OverlayPoint,
  type StateFreshnessAssessment,
  type StateOverlay,
  type VariableEnvironment,
} from '../domain/index.js';
import {
  assessStateFreshness,
  listRequests,
  readGroupAdapterOutput,
  readM1AdapterOutput,
  readOverlayAncestry,
  readStateFreshnessPolicy,
  readVariableEnvironment,
  replayStep,
  serializeVariableEnvironment,
  summarizeVariableEnvironment,
  type EnvironmentSupport,
  type UnresolvedSummary,
  type VariableEnvironmentResult,
} from '../evidence/index.js';
import { canonicalBytes, decodeJson, isSha256Hex, sha256Hex, type JsonLimits } from '../foundation/index.js';
import type { ArtifactStore, StoreError } from '../ports/index.js';
import { verifyOverlayAncestry, type OverlayAncestry } from './overlay-ancestry.js';

export const ENVIRONMENT_DERIVATION_VERIFIER_VERSION = '0.1.0';

const L = ENVIRONMENT_DERIVATION_LIMITS;

export type EnvironmentDerivationStatus = 'verified' | 'inconsistent' | 'insufficient-evidence' | 'unsupported' | 'bounds';
type FailureStatus = Exclude<EnvironmentDerivationStatus, 'verified'>;

export type EnvironmentDerivationIssueCode =
  | 'invalid-request'
  | 'limit'
  | 'manifest-unavailable'
  | 'manifest-mismatch'
  | 'manifest-version'
  | 'malformed-manifest'
  | 'overlay-ancestry'
  | 'overlay-unavailable'
  | 'overlay-mismatch'
  | 'policy-unavailable'
  | 'policy-mismatch'
  | 'assessment'
  | 'environment-unavailable'
  | 'environment-mismatch'
  | 'environment-invalid'
  | 'environment-digest'
  | 'overlay-point'
  | 'parent-unavailable'
  | 'parent-mismatch'
  | 'parent-invalid'
  | 'parent-digest'
  | 'parent-not-prefix';

export interface EnvironmentDerivationIssue {
  readonly code: EnvironmentDerivationIssueCode;
  readonly message: string;
  /** The issue code of the component that failed (overlay ancestry, freshness, environment), whose status this result keeps; null otherwise. */
  readonly componentCode: string | null;
}

export interface EnvironmentDerivationRequest {
  readonly store: ArtifactStore;
  /** The trust anchor: reference of the derivation manifest (SHA-256 of its canonical bytes, and size). */
  readonly derivation: CanonicalRef;
  /** Passed to the overlay ancestry verifier; the result states the coverage of the seed. Default false. */
  readonly allowUnavailableDocuments?: boolean;
}

export interface EnvironmentDerivation {
  readonly status: 'verified';
  readonly verifierVersion: typeof ENVIRONMENT_DERIVATION_VERIFIER_VERSION;
  readonly derivation: CanonicalRef;
  readonly environment: { readonly ref: CanonicalRef; readonly environmentDigest: string; readonly steps: number; readonly requests: number; readonly variables: number };
  readonly parent: { readonly ref: CanonicalRef; readonly environmentDigest: string; readonly steps: number } | null;
  readonly overlays: { readonly ancestry: CanonicalRef; readonly finalOverlayDigest: string; readonly generations: number; readonly seedCoverage: 'complete' | 'partial' };
  readonly assessment: { readonly policy: CanonicalRef; readonly policyDigest: string; readonly assessmentDigest: string } | null;
  /** Four statements, kept apart. */
  readonly statements: {
    /** Every artifact follows its contract. */
    readonly structure: 'valid';
    /** Replaying the log with the verified support gives the stored environment. */
    readonly derivation: 'reproduced';
    /** Overlays from a verified ancestry, state of its seed, assessment from the named policy, parent as a prefix. */
    readonly lineage: 'verified';
    /** Whether the declarations, rules, correspondences and assumptions are justified outside: never established here. */
    readonly semantics: 'not-established';
  };
  /** What the environment leaves unresolved. Reported, never resolved. */
  readonly unresolved: UnresolvedSummary;
  readonly authority: 'hypothetical';
}

export type EnvironmentDerivationResult =
  | { readonly ok: true; readonly value: EnvironmentDerivation }
  | { readonly ok: false; readonly status: FailureStatus; readonly issues: readonly EnvironmentDerivationIssue[] };

// ---------------------------------------------------------------------------
// Failures: the first one stops the verification.

class DerivationFailure extends Error {
  readonly status: FailureStatus;
  readonly issue: EnvironmentDerivationIssue;
  constructor(status: FailureStatus, issue: EnvironmentDerivationIssue) {
    super(issue.message);
    this.status = status;
    this.issue = issue;
  }
}

function fail(status: FailureStatus, code: EnvironmentDerivationIssueCode, message: string, componentCode: string | null = null): never {
  throw new DerivationFailure(status, { code, message, componentCode });
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

const refText = (r: CanonicalRef): string => `${r.kind}:${r.sha256}:${String(r.size)}`;
const copyRef = (r: CanonicalRef): CanonicalRef => ({ kind: 'canonical', sha256: r.sha256, size: r.size });

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) if (a[i] !== b[i]) return false;
  return true;
}

function storeStatus(error: StoreError): FailureStatus {
  if (error.code === 'missing' || error.code === 'io') return 'insufficient-evidence';
  if (error.code === 'too-large') return 'bounds';
  return 'inconsistent';
}

/** Reads one artifact and checks a private copy of its bytes against the reference, whatever the store checks. */
async function readArtifact(store: ArtifactStore, ref: CanonicalRef, what: string, unavailable: EnvironmentDerivationIssueCode, mismatch: EnvironmentDerivationIssueCode): Promise<Uint8Array> {
  const read = await store.read(copyRef(ref));
  if (!read.ok) {
    const status = storeStatus(read.error);
    return fail(status, status === 'insufficient-evidence' ? unavailable : status === 'bounds' ? 'limit' : mismatch, `${what} ${refText(ref)}: ${read.error.message}`);
  }
  const bytes = Uint8Array.from(read.value);
  if (bytes.byteLength !== ref.size || sha256Hex(bytes) !== ref.sha256) fail('inconsistent', mismatch, `${what} ${refText(ref)}: the store returned bytes that are not the referenced object`);
  return bytes;
}

// ---------------------------------------------------------------------------
// Manifest

const MANIFEST_JSON: JsonLimits = { maxBytes: L.maxManifestBytes, maxDepth: 8, maxStringLength: 256, maxMembers: 16, maxElements: 0, maxNodes: 256, maxNumberLength: 32 };

function anchorOf(value: unknown): CanonicalRef {
  const { kind, sha256, size } = (typeof value === 'object' && value !== null ? value : {}) as Partial<Record<'kind' | 'sha256' | 'size', unknown>>;
  if (kind !== 'canonical' || typeof sha256 !== 'string' || !isSha256Hex(sha256) || typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) return fail('inconsistent', 'invalid-request', 'the derivation must be a canonical reference');
  if (size > L.maxManifestBytes) fail('bounds', 'limit', `the derivation manifest exceeds ${String(L.maxManifestBytes)} bytes`);
  return { kind, sha256, size };
}

function partialAllowed(value: unknown): boolean {
  if (value !== undefined && typeof value !== 'boolean') return fail('inconsistent', 'invalid-request', 'allowUnavailableDocuments must be a boolean');
  return value === true;
}

function readManifest(bytes: Uint8Array): EnvironmentDerivationManifest {
  const d = decodeJson(bytes, MANIFEST_JSON);
  if (!d.ok) return fail(d.error.category === 'out-of-bound' ? 'bounds' : 'inconsistent', d.error.category === 'out-of-bound' ? 'limit' : 'malformed-manifest', `the derivation manifest does not decode: ${d.error.message}`);
  const schema = typeof d.value === 'object' && d.value !== null ? (d.value as Record<string, unknown>)['schema'] : undefined;
  const family = ENVIRONMENT_DERIVATION_SCHEMA.slice(0, ENVIRONMENT_DERIVATION_SCHEMA.lastIndexOf('/') + 1);
  if (typeof schema === 'string' && schema !== ENVIRONMENT_DERIVATION_SCHEMA && schema.startsWith(family)) fail('unsupported', 'manifest-version', `${schema.slice(0, 80)} is not supported (supported: ${ENVIRONMENT_DERIVATION_SCHEMA})`);
  const parsed = EnvironmentDerivationManifest.safeParse(d.value);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    return fail('inconsistent', 'malformed-manifest', `the derivation manifest does not follow its contract: ${first === undefined ? '' : `${first.path.join('/')}: ${first.message}`}`);
  }
  const canonical = canonicalBytes(parsed.data);
  if (!canonical.ok || !sameBytes(canonical.value, bytes)) fail('inconsistent', 'malformed-manifest', 'the derivation manifest is not in canonical form');
  return parsed.data;
}

// ---------------------------------------------------------------------------
// Overlay history

interface History {
  readonly ancestry: OverlayAncestry;
  readonly state: EvidenceState;
  /** Every overlay from the seed to the final one, by generation. */
  readonly overlays: readonly StateOverlay[];
}

/**
 * The verified ancestry, and the overlays of every generation of it rebuilt
 * from the same stored artifacts with the same replay function. The bytes are
 * checked against their references again, so they are those the ancestry
 * verifier read.
 */
async function verifiedHistory(store: ArtifactStore, overlays: EnvironmentDerivationManifest['overlays'], allow: boolean): Promise<History> {
  if (overlays.finalOverlay.size > STATE_OVERLAY_LIMITS.maxSerializedBytes) fail('bounds', 'limit', `the final overlay exceeds ${String(STATE_OVERLAY_LIMITS.maxSerializedBytes)} bytes`);
  const finalBytes = await readArtifact(store, overlays.finalOverlay, 'final overlay', 'overlay-unavailable', 'overlay-mismatch');
  const verified = await verifyOverlayAncestry({ store, ancestry: copyRef(overlays.ancestry), finalOverlay: finalBytes, allowUnavailableDocuments: allow });
  if (!verified.ok) {
    const first = verified.issues[0];
    return fail(verified.status, 'overlay-ancestry', `the overlay history does not verify: ${first === undefined ? '' : `${first.code}: ${first.message}`}`, first?.code ?? null);
  }
  const ancestry = verified.value;
  const manifest = readOverlayAncestry(await readArtifact(store, ancestry.ancestry, 'ancestry manifest', 'overlay-unavailable', 'overlay-mismatch'));
  if (!manifest.ok) return fail('inconsistent', 'overlay-mismatch', `the verified ancestry manifest no longer reads: ${manifest.message}`);
  const seedBytes = await readArtifact(store, ancestry.seed.output, 'adapter output', 'overlay-unavailable', 'overlay-mismatch');
  const output = ancestry.seed.contract === GROUP_OVERLAY_ADAPTER_SCHEMA ? readGroupAdapterOutput(seedBytes) : readM1AdapterOutput(seedBytes);
  if (!output.ok) return fail('inconsistent', 'overlay-mismatch', 'the verified adapter output no longer reads');
  const { state } = output.value;
  let overlay = output.value.overlay;
  if (overlay.overlayDigest !== ancestry.seed.overlayDigest) fail('inconsistent', 'overlay-mismatch', 'the adapter output holds another seed overlay than the verified one');
  const all: StateOverlay[] = [overlay];
  for (const step of manifest.value.steps) {
    const r = replayStep(overlay, step, await readArtifact(store, step.writeSet, 'write set', 'overlay-unavailable', 'overlay-mismatch'));
    if (!r.ok) return fail('inconsistent', 'overlay-mismatch', `a verified write set no longer applies: ${r.message}`);
    overlay = r.value;
    all.push(overlay);
  }
  if (overlay.overlayDigest !== ancestry.final.overlayDigest) fail('inconsistent', 'overlay-mismatch', 'the rebuilt history does not end at the verified final overlay');
  return { ancestry, state, overlays: all };
}

// ---------------------------------------------------------------------------
// Environments

function environmentStatus(code: string): FailureStatus {
  if (code === 'bounds') return 'bounds';
  if (code === 'unsupported-version') return 'unsupported';
  if (code === 'support-missing') return 'insufficient-evidence';
  return 'inconsistent';
}

function valueOf<T>(r: VariableEnvironmentResult<T>, code: 'environment-invalid' | 'parent-invalid', what: string): T {
  if (r.ok) return r.value;
  const first = r.issues[0];
  return fail(environmentStatus(first?.code ?? ''), code, `the ${what} does not replay with the verified support: ${first === undefined ? '' : `${first.code} at ${first.pointer || '/'}: ${first.message}`}`, first?.code ?? null);
}

/** Reads, replays and checks the canonical form of one environment. */
async function environmentAt(store: ArtifactStore, ref: CanonicalRef, support: EnvironmentSupport, role: 'environment' | 'parent'): Promise<VariableEnvironment> {
  const what = role === 'environment' ? 'environment' : 'parent environment';
  const bytes = await readArtifact(store, ref, what, role === 'environment' ? 'environment-unavailable' : 'parent-unavailable', role === 'environment' ? 'environment-mismatch' : 'parent-mismatch');
  const code = role === 'environment' ? 'environment-invalid' : 'parent-invalid';
  const env = valueOf(readVariableEnvironment(bytes, support), code, what);
  const canonical = valueOf(serializeVariableEnvironment(env), code, what);
  if (!sameBytes(canonical, bytes)) fail('inconsistent', code, `the ${what} is not in canonical form`);
  return env;
}

/** Every overlay point the environment records is the overlay of that generation of the verified history. */
function checkOverlayPoints(env: VariableEnvironment, overlays: readonly StateOverlay[]): void {
  const requests = valueOf(listRequests(env), 'environment-invalid', 'environment');
  const points: { readonly where: string; readonly point: OverlayPoint }[] = [{ where: 'root', point: env.root.overlay }, ...requests.map((r) => ({ where: `request ${String(r.ordinal)}`, point: r.overlay }))];
  for (const { where, point } of points) {
    const o = overlays[point.generation];
    if (o?.overlayDigest !== point.overlayDigest || o.parent !== point.parent) fail('inconsistent', 'overlay-point', `the overlay of the ${where} is not the overlay of generation ${String(point.generation)} of the verified history`);
  }
}

function sameCanonical(a: unknown, b: unknown): boolean {
  const x = canonicalBytes(a);
  const y = canonicalBytes(b);
  return x.ok && y.ok && sameBytes(x.value, y.value);
}

// ---------------------------------------------------------------------------
// Verification

async function derivationOf(request: EnvironmentDerivationRequest): Promise<VerifiedEnvironment> {
  if (typeof request !== 'object' || (request as unknown) === null) return fail('inconsistent', 'invalid-request', 'the request must be an object');
  const { store } = request;
  const anchor = anchorOf(request.derivation);
  const allow = partialAllowed(request.allowUnavailableDocuments);

  // 1. The manifest, and the size of everything it names besides the overlay history.
  const manifest = readManifest(await readArtifact(store, anchor, 'derivation manifest', 'manifest-unavailable', 'manifest-mismatch'));
  const { environment, parent, overlays, policy } = manifest;
  for (const [ref, what] of [[environment.ref, 'environment'], [parent?.ref ?? null, 'parent environment']] as const)
    if (ref !== null && ref.size > VARIABLE_ENVIRONMENT_LIMITS.maxSerializedBytes) fail('bounds', 'limit', `the ${what} exceeds ${String(VARIABLE_ENVIRONMENT_LIMITS.maxSerializedBytes)} bytes`);
  if (policy !== null && policy.size > STATE_FRESHNESS_LIMITS.maxPolicyBytes) fail('bounds', 'limit', `the freshness policy exceeds ${String(STATE_FRESHNESS_LIMITS.maxPolicyBytes)} bytes`);

  // 2. The overlay history.
  const history = await verifiedHistory(store, overlays, allow);

  // 3. The assessment, computed here.
  let assessment: { readonly value: StateFreshnessAssessment; readonly policyDigest: string } | null = null;
  if (policy !== null) {
    const read = readStateFreshnessPolicy(await readArtifact(store, policy, 'freshness policy', 'policy-unavailable', 'policy-mismatch'));
    if (!read.ok) {
      const first = read.issues[0];
      return fail(first?.code === 'unsupported-version' ? 'unsupported' : first?.code === 'bounds' ? 'bounds' : 'inconsistent', 'assessment', `the freshness policy does not read: ${first === undefined ? '' : `${first.code}: ${first.message}`}`, first?.code ?? null);
    }
    const a = assessStateFreshness(history.state, read.value.policy);
    if (!a.ok) {
      const first = a.issues[0];
      return fail('inconsistent', 'assessment', `the policy gives no assessment of the verified state: ${first === undefined ? '' : `${first.code}: ${first.message}`}`, first?.code ?? null);
    }
    assessment = { value: a.value, policyDigest: read.value.policyDigest };
  }
  const support: EnvironmentSupport = { state: history.state, overlays: history.overlays, assessment: assessment?.value ?? null };

  // 4. The environment.
  const env = await environmentAt(store, environment.ref, support, 'environment');
  if (env.environmentDigest !== environment.environmentDigest) fail('inconsistent', 'environment-digest', `the manifest names environment ${environment.environmentDigest}; the stored one is ${env.environmentDigest}`);
  checkOverlayPoints(env, history.overlays);

  // 5. The parent, a prefix of the environment.
  if (parent !== null) {
    const p = await environmentAt(store, parent.ref, support, 'parent');
    if (p.environmentDigest !== parent.environmentDigest) fail('inconsistent', 'parent-digest', `the manifest names parent ${parent.environmentDigest}; the stored one is ${p.environmentDigest}`);
    if (p.steps.length !== parent.steps) fail('inconsistent', 'parent-not-prefix', `the manifest says the parent has ${String(parent.steps)} steps; it has ${String(p.steps.length)}`);
    if (p.steps.length > env.steps.length) fail('inconsistent', 'parent-not-prefix', 'the parent has more steps than the environment');
    if (!sameCanonical(p.root, env.root)) fail('inconsistent', 'parent-not-prefix', 'the parent has another root');
    for (const [i, step] of p.steps.entries()) if (!sameCanonical(step, env.steps[i])) fail('inconsistent', 'parent-not-prefix', `step ${String(i)} of the parent is not step ${String(i)} of the environment`);
  }

  // 6. What remains unresolved.
  const unresolved = valueOf(summarizeVariableEnvironment(env, support), 'environment-invalid', 'environment');

  const derivation: EnvironmentDerivation = {
    status: 'verified',
    verifierVersion: ENVIRONMENT_DERIVATION_VERIFIER_VERSION,
    derivation: anchor,
    environment: { ref: copyRef(environment.ref), environmentDigest: env.environmentDigest, steps: env.steps.length, requests: unresolved.requests, variables: unresolved.variables },
    parent: parent === null ? null : { ref: copyRef(parent.ref), environmentDigest: parent.environmentDigest, steps: parent.steps },
    overlays: { ancestry: copyRef(overlays.ancestry), finalOverlayDigest: history.ancestry.final.overlayDigest, generations: history.overlays.length, seedCoverage: history.ancestry.seedCoverage },
    assessment: assessment === null || policy === null ? null : { policy: copyRef(policy), policyDigest: assessment.policyDigest, assessmentDigest: assessment.value.assessmentDigest },
    statements: { structure: 'valid', derivation: 'reproduced', lineage: 'verified', semantics: 'not-established' },
    unresolved,
    authority: 'hypothetical',
  };
  return { derivation, environment: env, support };
}

/**
 * Verifies the derivation of a variable environment from the manifest the
 * caller names. Reads only. Deterministic for the same store content and
 * request; a failure carries one issue, from the first check that fails.
 */
export async function verifyEnvironmentDerivation(request: EnvironmentDerivationRequest): Promise<EnvironmentDerivationResult> {
  const r = await verifyEnvironmentWithSupport(request);
  return r.ok ? deepFreeze({ ok: true as const, value: r.value.derivation }) : r;
}

/** A verified derivation with the environment and the support rebuilt from the store, for read-only use in this layer. */
export interface VerifiedEnvironment {
  readonly derivation: EnvironmentDerivation;
  readonly environment: VariableEnvironment;
  readonly support: EnvironmentSupport;
}

/**
 * As `verifyEnvironmentDerivation`, and also returns the validated
 * environment and the support it was replayed with: the evidence state of the
 * verified seed, the overlays rebuilt from the stored write sets, and the
 * assessment computed from the named policy. Nothing of it comes from the
 * caller.
 */
export async function verifyEnvironmentWithSupport(request: EnvironmentDerivationRequest): Promise<{ readonly ok: true; readonly value: VerifiedEnvironment } | { readonly ok: false; readonly status: FailureStatus; readonly issues: readonly EnvironmentDerivationIssue[] }> {
  try {
    const v = await derivationOf(request);
    return { ok: true, value: { derivation: deepFreeze(v.derivation), environment: v.environment, support: Object.freeze({ ...v.support, overlays: Object.freeze([...v.support.overlays]) }) } };
  } catch (caught) {
    if (caught instanceof DerivationFailure) return deepFreeze({ ok: false as const, status: caught.status, issues: [caught.issue] });
    throw caught;
  }
}
