// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Stored classifications (M4c; MC4, MC8a, FR38).
 *
 * - `publishRequestClassification` and `publishHistoryClassification`
 *   classify what is supplied, verify the claim, and store every input, the
 *   claim, the record, the uncertainty report and, last, the manifest that
 *   names them. An UNKNOWN outcome is stored like every other one.
 * - `requireClassification` is the only way to use a stored one. The consumer
 *   names its own inputs, profile and build; the claim is verified again over
 *   the stored inputs, and the record, the report and the outcome have to be
 *   those obtained now. A stored outcome is never believed.
 *
 * A digest shows integrity and context, not who wrote an object. See
 * docs/phase-08/m4c/STORED_CLASSIFICATION_MODEL.md.
 */
import {
  ARTEFACT_JSON_LIMITS,
  BuildIdentity,
  CLASSIFICATION_RUN_LIMITS,
  CLASSIFICATION_RUN_SCHEMA,
  ClassificationInputs,
  ClassificationRunManifest,
  RequestClassification,
  SemanticProfileName,
  Snapshot,
  type CanonicalRef,
  type ExposedOutcome,
  type UncertaintyReport,
} from '../domain/index.js';
import { canonicalBytes, decodeJson, sha256Hex } from '../foundation/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import { fragmentProfile, fragmentProfileDigest } from '../validation/index.js';
import { classifySuppliedHistory, exposeHistoryClassification, type ExposedHistoryClassification, type SuppliedHistoryRequests } from './history-classification.js';
import { classifySuppliedRequest, exposeClassification, type ExposedClassification, type SuppliedRequestInput } from './request-classification.js';
import { historyUncertainty, requestUncertainty } from './uncertainty.js';

const L = CLASSIFICATION_RUN_LIMITS;

export type ClassificationRunIssueCode =
  | 'invalid-request'
  | 'limit'
  | 'store'
  /** An object is missing, is not the referenced one, or is not in canonical form. */
  | 'object'
  | 'malformed-manifest'
  | 'manifest-version'
  /** The manifest is about other inputs, another profile or another build than the consumer's. */
  | 'other-inputs'
  | 'other-profile'
  | 'other-build'
  /** The inputs or the claim cannot be classified or verified at all. */
  | 'not-classified'
  /** The verification, the report or the outcome is not the one obtained now. */
  | 'not-reproduced';
export interface ClassificationRunIssue {
  readonly code: ClassificationRunIssueCode;
  readonly message: string;
}
export type ClassificationRunResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issue: ClassificationRunIssue };

class RunFailure extends Error {
  readonly issue: ClassificationRunIssue;
  constructor(code: ClassificationRunIssueCode, message: string) {
    super(message);
    this.issue = Object.freeze({ code, message: message.slice(0, 1024) });
  }
}
const fail = (code: ClassificationRunIssueCode, message: string): never => {
  throw new RunFailure(code, message);
};
async function typed<T>(work: () => Promise<T>): Promise<ClassificationRunResult<T>> {
  try {
    return { ok: true, value: await work() };
  } catch (caught) {
    if (caught instanceof RunFailure) return { ok: false, issue: caught.issue };
    throw caught;
  }
}

// ---------------------------------------------------------------------------
// Canonical objects

interface Held {
  readonly ref: CanonicalRef;
  /** A private copy, decoded from the bytes the reference names. */
  readonly value: unknown;
}
const sameRef = (a: CanonicalRef, b: CanonicalRef): boolean => a.sha256 === b.sha256 && a.size === b.size;

function decoded(bytes: Uint8Array, maxBytes: number, what: string): unknown {
  const d = decodeJson(bytes, { ...ARTEFACT_JSON_LIMITS, maxBytes });
  return d.ok ? d.value : fail(d.error.category === 'out-of-bound' ? 'limit' : 'object', `the ${what} does not decode: ${d.error.message}`);
}
function held(value: unknown, what: string): Held {
  const b = canonicalBytes(value);
  if (!b.ok) return fail('invalid-request', `the ${what} has no canonical form: ${b.error}`);
  return { ref: { kind: 'canonical', sha256: sha256Hex(b.value), size: b.value.byteLength }, value: decoded(b.value, L.maxObjectBytes, what) };
}
async function read(store: ArtifactStore, ref: CanonicalRef, what: string, maxBytes: number = L.maxObjectBytes): Promise<unknown> {
  if (ref.size > maxBytes) return fail('limit', `the ${what} exceeds ${String(maxBytes)} bytes`);
  const r = await store.read(ref);
  if (!r.ok) return fail('object', `the ${what}: ${r.error.message}`);
  const bytes = Uint8Array.from(r.value);
  if (bytes.byteLength !== ref.size || sha256Hex(bytes) !== ref.sha256) return fail('object', `the ${what} is not the referenced object`);
  const value = decoded(bytes, maxBytes, what);
  const canonical = canonicalBytes(value);
  return canonical.ok && sha256Hex(canonical.value) === ref.sha256 ? value : fail('object', `the ${what} is not in canonical form`);
}
async function put(store: ArtifactStore, h: Held, what: string): Promise<CanonicalRef> {
  const r = await store.putCanonical(h.value);
  if (!r.ok) return fail('store', `the ${what} could not be stored: ${r.error.message}`);
  return sameRef(r.value, h.ref) ? h.ref : fail('store', `the store answered with another reference for the ${what}`);
}

interface Parser<T> {
  safeParse(value: unknown): { readonly success: true; readonly data: T } | { readonly success: false; readonly error: { readonly issues: readonly { readonly path: readonly PropertyKey[]; readonly message: string }[] } };
}
function parsed<T>(schema: Parser<T>, value: unknown, code: ClassificationRunIssueCode, what: string): T {
  const r = schema.safeParse(value);
  if (r.success) return r.data;
  const first = r.error.issues[0];
  return fail(code, `the ${what} does not follow its contract: ${first === undefined ? '' : `${first.path.map(String).join('/')}: ${first.message}`}`);
}
const list = (value: unknown, what: string): readonly unknown[] => (Array.isArray(value) ? (value as readonly unknown[]) : fail('invalid-request', `the ${what} is not a list`));
const profileOfThisBuild = (): SemanticProfileName => ({ schema: fragmentProfile().schema, digest: fragmentProfileDigest(fragmentProfile()) });

// ---------------------------------------------------------------------------
// Group evidence

interface HeldGroups {
  readonly supply: { readonly evidence: unknown; readonly output: unknown } | undefined;
  readonly refs: ClassificationInputs['groups'];
  readonly consumed: readonly (readonly [string, Held])[];
}
/** Copies of the group evidence a caller supplies, and their references; none when there is none. */
function heldGroups(supply: SuppliedRequestInput['groupEvidence']): HeldGroups {
  if (supply === undefined) return { supply, refs: null, consumed: [] };
  const [evidence, output] = [held(supply.evidence, 'group evidence'), held(supply.output, 'group adapter output')];
  return { supply: { evidence: evidence.value, output: output.value }, refs: { evidence: evidence.ref, output: output.ref }, consumed: [['group evidence', evidence], ['group adapter output', output]] };
}

// ---------------------------------------------------------------------------
// Publication

type Exposed = { readonly scope: 'request'; readonly exposed: ExposedClassification } | { readonly scope: 'history'; readonly exposed: ExposedHistoryClassification };
const reportOf = (e: Exposed, snapshot: Snapshot): UncertaintyReport => (e.scope === 'request' ? requestUncertainty(e.exposed, snapshot) : historyUncertainty(e.exposed, snapshot));

export interface PublishedClassification {
  readonly ref: CanonicalRef;
  readonly manifest: ClassificationRunManifest;
}

async function publish(store: ArtifactStore, e: Exposed, inputs: ClassificationInputs, snapshot: Snapshot, consumed: readonly (readonly [string, Held])[], build: BuildIdentity): Promise<PublishedClassification> {
  for (const [what, h] of consumed) await put(store, h, what);
  const out = async (value: unknown, what: string): Promise<CanonicalRef> => put(store, held(value, what), what);
  const manifest: ClassificationRunManifest = {
    schema: CLASSIFICATION_RUN_SCHEMA,
    inputs,
    profile: profileOfThisBuild(),
    build,
    classification: await out(e.exposed.classification, 'classification'),
    verification: await out(e.exposed.verification, 'verification'),
    uncertainty: await out(reportOf(e, snapshot), 'uncertainty report'),
    outcome: e.exposed.outcome,
    authorization: 'not-established',
  };
  return Object.freeze({ ref: await out(manifest, 'manifest'), manifest });
}

export interface RequestClassificationPublication extends SuppliedRequestInput {
  /** The build that classifies and verifies (`classificationBuildIdentity`). */
  readonly build: BuildIdentity;
}
/** Classifies one supplied request and stores the claim, its verification and everything they rest on. */
export function publishRequestClassification(p: RequestClassificationPublication): Promise<ClassificationRunResult<PublishedClassification>> {
  return typed(async () => {
    // Copies of everything supplied, before the first wait: what is stored is what was classified.
    const build = parsed(BuildIdentity, p.build, 'invalid-request', 'build identity');
    const [snapshot, spec, domains] = [held(p.snapshot, 'snapshot'), held(p.spec, 'request'), held(p.domains, 'domains')];
    const groups = heldGroups(p.groupEvidence);
    const evidence = parsed(Snapshot, snapshot.value, 'invalid-request', 'snapshot');
    const r = await classifySuppliedRequest({ ...p, groupEvidence: groups.supply, snapshot: evidence, spec: spec.value, domains: list(domains.value, 'domains') });
    if (!r.ok) return fail('not-classified', r.issues.join('; '));
    return publish(p.store, { scope: 'request', exposed: r.value }, { scope: 'request', snapshot: snapshot.ref, spec: spec.ref, domains: domains.ref, groups: groups.refs }, evidence, [['snapshot', snapshot], ['request', spec], ['domains', domains], ...groups.consumed], build);
  });
}

export interface HistoryClassificationPublication extends SuppliedHistoryRequests {
  /** The build that classifies and verifies; `build` is the one of the record of the history. */
  readonly classificationBuild: BuildIdentity;
}
/** Classifies the supplied requests of a stored, verified history and stores the result with everything it rests on. */
export function publishHistoryClassification(p: HistoryClassificationPublication): Promise<ClassificationRunResult<PublishedClassification>> {
  return typed(async () => {
    const build = parsed(BuildIdentity, p.classificationBuild, 'invalid-request', 'build identity');
    const [snapshot, requests, documents] = [held(p.snapshot, 'snapshot'), held(p.requests, 'requests'), held(p.documents, 'documents')];
    const groups = heldGroups(p.groupEvidence);
    const inputs = parsed(ClassificationInputs, { scope: 'history', snapshot: snapshot.ref, suppliedHistory: p.suppliedHistory, historyVerification: p.verification, historyBuild: p.build, requests: requests.ref, documents: documents.ref, groups: groups.refs }, 'invalid-request', 'history references');
    const evidence = parsed(Snapshot, snapshot.value, 'invalid-request', 'snapshot');
    const r = await classifySuppliedHistory({ ...p, groupEvidence: groups.supply, snapshot: evidence, requests: list(requests.value, 'requests'), documents: list(documents.value, 'documents') });
    if (!r.ok) return fail('not-classified', r.issues.join('; '));
    return publish(p.store, { scope: 'history', exposed: r.value }, inputs, evidence, [['snapshot', snapshot], ['requests', requests], ['documents', documents], ...groups.consumed], build);
  });
}

// ---------------------------------------------------------------------------
// Use

export interface ClassificationRequirement {
  readonly store: ArtifactStore;
  readonly manifest: CanonicalRef;
  /** What the consumer is about: the manifest has to be of exactly these inputs. */
  readonly inputs: ClassificationInputs;
  readonly profile: SemanticProfileName;
  readonly build: BuildIdentity;
  readonly evaluator: Evaluator;
}
export type RequiredClassification = Exposed & { readonly outcome: ExposedOutcome; readonly manifest: ClassificationRunManifest; readonly uncertainty: UncertaintyReport };

async function verifiedAgain(p: ClassificationRequirement, m: ClassificationRunManifest, snapshot: Snapshot): Promise<Exposed> {
  const { store, evaluator } = p;
  const claim = await read(store, m.classification, 'classification');
  const { groups } = m.inputs;
  const groupEvidence = groups === null ? undefined : { evidence: await read(store, groups.evidence, 'group evidence'), output: await read(store, groups.output, 'group adapter output') };
  if (m.inputs.scope === 'request') {
    const input = { store, evaluator, snapshot, groupEvidence, spec: await read(store, m.inputs.spec, 'request'), domains: list(await read(store, m.inputs.domains, 'domains'), 'domains') };
    const r = await exposeClassification(parsed(RequestClassification, claim, 'object', 'classification'), input);
    return r.ok ? { scope: 'request', exposed: r.value } : fail('not-classified', r.issues.join('; '));
  }
  const { suppliedHistory, historyVerification, historyBuild } = m.inputs;
  const r = await exposeHistoryClassification(claim, {
    store,
    evaluator,
    snapshot,
    suppliedHistory,
    verification: historyVerification,
    build: historyBuild,
    profile: m.profile,
    requests: list(await read(store, m.inputs.requests, 'requests'), 'requests'),
    documents: list(await read(store, m.inputs.documents, 'documents'), 'documents'),
    groupEvidence,
  });
  return r.ok ? { scope: 'history', exposed: r.value } : fail('not-classified', r.issues.join('; '));
}

/** A stored classification for a consumer, verified again now, or the reason why it cannot be used. Reads only. */
export function requireClassification(p: ClassificationRequirement): Promise<ClassificationRunResult<RequiredClassification>> {
  return typed(async () => {
    const same = (a: unknown, b: unknown): boolean => sameRef(held(a, 'manifest').ref, held(b, 'request').ref);
    const wanted = {
      inputs: parsed(ClassificationInputs, p.inputs, 'invalid-request', 'inputs'),
      profile: parsed(SemanticProfileName, p.profile, 'invalid-request', 'semantic profile name'),
      build: parsed(BuildIdentity, p.build, 'invalid-request', 'build identity'),
    };
    const raw = await read(p.store, p.manifest, 'manifest', L.maxManifestBytes);
    const schema = (raw as { readonly schema?: unknown } | null)?.schema;
    if (typeof schema === 'string' && schema !== CLASSIFICATION_RUN_SCHEMA && schema.startsWith('stratovigil.classification-run/')) fail('manifest-version', `${schema.slice(0, 80)} is not supported`);
    const manifest = parsed(ClassificationRunManifest, raw, 'malformed-manifest', 'manifest');
    if (!same(manifest.inputs, wanted.inputs)) fail('other-inputs', 'the classification is about other inputs');
    if (!same(manifest.profile, wanted.profile) || !same(manifest.profile, profileOfThisBuild())) fail('other-profile', 'the classification is of another semantic profile');
    if (!same(manifest.build, wanted.build)) fail('other-build', 'the classification was made by another build');

    const snapshot = parsed(Snapshot, await read(p.store, manifest.inputs.snapshot, 'snapshot'), 'object', 'snapshot');
    const now = await verifiedAgain(p, manifest, snapshot);
    const uncertainty = reportOf(now, snapshot);
    for (const [what, value, ref] of [
      ['verification', now.exposed.verification, manifest.verification],
      ['uncertainty report', uncertainty, manifest.uncertainty],
    ] as const) {
      await read(p.store, ref, what);
      if (!sameRef(held(value, what).ref, ref)) fail('not-reproduced', `the ${what} is not the one obtained now`);
    }
    if (now.exposed.outcome !== manifest.outcome) fail('not-reproduced', 'the outcome is not the one obtained now');
    return Object.freeze({ ...now, outcome: now.exposed.outcome, manifest, uncertainty });
  });
}
