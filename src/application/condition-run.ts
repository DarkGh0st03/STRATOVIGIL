// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Condition runs (M4b; ST11, partial): residuals and partitions of stored
 * policies at one request of a verified environment, published as a run whose
 * manifest names the semantic profile.
 *
 * Everything comes from the store. The environment and its support are those
 * the derivation verifier rebuilds from the named manifest; the policies are
 * read by canonical reference. The caller supplies references, a request, a
 * key map and limits.
 *
 * `checkConditionRun` reads a stored run back. Manifest, configuration,
 * stored profile and binding must name one profile, and every digest is
 * recomputed. Under the profile and versions of this build the result is
 * computed again from the inputs and must be the same bytes. Under an older
 * readable profile the run is `intact-not-current`: nothing is computed. A
 * profile other than the one the caller expects is `profile-mismatch`, a
 * statement about identity and never about a policy.
 *
 * The check runs the same code as the run: it shows reproducibility and
 * integrity, not independent correctness. No command line uses this module,
 * and nothing here says that a request is authorized. See
 * docs/phase-08/m4b/CONDITION_RESIDUAL_MODEL.md.
 */
import {
  ARTEFACT_JSON_LIMITS,
  CONDITION_RESULT_SCHEMA,
  CONDITION_RUN_CONFIG_SCHEMA,
  CONDITION_RUN_LIMITS,
  CONDITION_RUN_MANIFEST_SCHEMA,
  CanonicalRef,
  ConditionResultDocument,
  ConditionRunConfiguration,
  ConditionRunManifest,
  type ConditionRunSemantic,
  type NameValue,
} from '../domain/index.js';
import { PRODUCT_NAME, PRODUCT_VERSION, canonicalBytes, decodeJson, sha256Hex } from '../foundation/index.js';
import type { ArtifactStore, StoreError } from '../ports/index.js';
import { DEFAULT_ATOM_LIMITS, DEFAULT_PARTITION_LIMITS, bindConditionResult, checkConditionBinding, checkFragmentProfile, fragmentProfile, fragmentProfileDigest, isCurrentProfile, normalizeKey, partitionEnvironment, type AtomLimits, type EnvironmentPartition, type FragmentProfile, type KeyMapping, type PartitionLimits } from '../validation/index.js';
import { ENVIRONMENT_DERIVATION_VERIFIER_VERSION, verifyEnvironmentWithSupport } from './environment-derivation.js';
import { execution } from './path-common.js';

export type ConditionRunFailureStatus = 'inconsistent' | 'insufficient-evidence' | 'unsupported' | 'bounds' | 'profile-mismatch';
export type ConditionRunIssueCode = 'invalid-request' | 'limit' | 'store' | 'derivation' | 'partition' | 'policy' | 'run-kind' | 'manifest' | 'configuration' | 'profile' | 'expected-profile' | 'result' | 'binding' | 'not-reproduced';

export interface ConditionRunIssue {
  readonly code: ConditionRunIssueCode;
  readonly message: string;
}
export interface ConditionRunFailure {
  readonly ok: false;
  readonly status: ConditionRunFailureStatus;
  readonly issues: readonly ConditionRunIssue[];
}

export interface ConditionRunRequest {
  readonly store: ArtifactStore;
  /** The derivation manifest of the environment. */
  readonly derivation: CanonicalRef;
  /** Stored policy documents, in order. */
  readonly policies: readonly CanonicalRef[];
  readonly request: string;
  readonly keys: readonly KeyMapping[];
  readonly allowUnavailableDocuments?: boolean;
  readonly limits?: { readonly atoms: AtomLimits; readonly partitions: PartitionLimits };
}

export interface PublishedConditionRun {
  readonly runId: string;
  readonly semanticDigest: string;
  readonly profileDigest: string;
  readonly outcome: ConditionRunSemantic['outcome'];
  readonly partition: EnvironmentPartition;
}

export interface CheckedConditionRun {
  /** `verified`: computed again, same bytes. `intact-not-current`: consistent, under a profile or versions this build does not compute with. */
  readonly status: 'verified' | 'intact-not-current';
  readonly runId: string;
  readonly semanticDigest: string;
  readonly profileDigest: string;
  readonly outcome: ConditionRunSemantic['outcome'];
}

class RunFailure extends Error {
  readonly status: ConditionRunFailureStatus;
  readonly code: ConditionRunIssueCode;
  constructor(status: ConditionRunFailureStatus, code: ConditionRunIssueCode, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
const fail = (status: ConditionRunFailureStatus, code: ConditionRunIssueCode, message: string): never => {
  throw new RunFailure(status, code, message);
};

async function guarded<T>(work: () => Promise<T>): Promise<{ readonly ok: true; readonly value: T } | ConditionRunFailure> {
  try {
    return { ok: true, value: Object.freeze(await work()) };
  } catch (caught) {
    if (caught instanceof RunFailure) return { ok: false, status: caught.status, issues: [{ code: caught.code, message: caught.message }] };
    throw caught;
  }
}

/** The versions a condition run depends on besides those its profile names. */
export function conditionRunVersions(): NameValue[] {
  return [
    { name: 'product', value: `${PRODUCT_NAME}@${PRODUCT_VERSION}` },
    { name: 'environment-derivation-verifier', value: ENVIRONMENT_DERIVATION_VERIFIER_VERSION },
    { name: 'canonicalization', value: 'RFC8785' },
    { name: 'digest', value: 'SHA-256' },
    { name: 'schema.condition-run-manifest', value: CONDITION_RUN_MANIFEST_SCHEMA },
    { name: 'schema.condition-run-config', value: CONDITION_RUN_CONFIG_SCHEMA },
    { name: 'schema.condition-result', value: CONDITION_RESULT_SCHEMA },
  ];
}

const storeStatus = (e: StoreError): ConditionRunFailureStatus => (e.code === 'missing' || e.code === 'io' ? 'insufficient-evidence' : e.code === 'too-large' ? 'bounds' : 'inconsistent');

/** One canonical document, its bytes checked against the reference whatever the store checks. */
async function readDocument(store: ArtifactStore, ref: CanonicalRef, code: ConditionRunIssueCode): Promise<unknown> {
  if (ref.size > ARTEFACT_JSON_LIMITS.maxBytes) return fail('bounds', 'limit', `${code} ${ref.sha256}: too large`);
  const read = await store.read({ kind: 'canonical', sha256: ref.sha256, size: ref.size });
  if (!read.ok) return fail(storeStatus(read.error), code, `${code} ${ref.sha256}: ${read.error.message}`);
  const bytes = Uint8Array.from(read.value);
  if (bytes.byteLength !== ref.size || sha256Hex(bytes) !== ref.sha256) return fail('inconsistent', code, `${code} ${ref.sha256}: the store returned other bytes`);
  const decoded = decodeJson(bytes, ARTEFACT_JSON_LIMITS);
  return decoded.ok ? decoded.value : fail('inconsistent', code, `${code} ${ref.sha256}: ${decoded.error.code}`);
}

/** The reference a value has once stored. */
function refOf(value: unknown): CanonicalRef {
  const b = canonicalBytes(value);
  if (!b.ok) throw new Error(b.error);
  return { kind: 'canonical', sha256: sha256Hex(b.value), size: b.value.byteLength };
}
const same = (a: unknown, b: unknown): boolean => refOf(a).sha256 === refOf(b).sha256;

/** A partition as a JSON value: interval points, which are big integers, as decimal strings. */
function plain(value: unknown): unknown {
  if (typeof value === 'bigint') return value.toString();
  if (Array.isArray(value)) return value.map(plain);
  if (typeof value === 'object' && value !== null) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, plain(v)]));
  return value;
}

interface Computed {
  readonly partition: EnvironmentPartition;
  readonly result: { readonly schema: typeof CONDITION_RESULT_SCHEMA; readonly partition: unknown };
  readonly record: unknown;
  readonly outcome: ConditionRunSemantic['outcome'];
}

/** The result of a configuration over its inputs, read from the store. */
async function compute(store: ArtifactStore, derivation: CanonicalRef, policyRefs: readonly CanonicalRef[], c: Pick<ConditionRunConfiguration, 'request' | 'keys' | 'allowUnavailableDocuments'>, profile: FragmentProfile): Promise<Computed> {
  const env = await verifyEnvironmentWithSupport({ store, derivation, allowUnavailableDocuments: c.allowUnavailableDocuments });
  if (!env.ok) return fail(env.status, 'derivation', env.issues.map((i) => `${i.code}: ${i.message}`).join('; '));
  const policies: unknown[] = [];
  for (const ref of policyRefs) policies.push(await readDocument(store, ref, 'policy'));
  const { environment, support } = env.value;
  const p = partitionEnvironment({ context: { environment, support, m1: null }, request: c.request, keys: c.keys, policies, after: null, limits: profile.limits });
  if (!p.ok) return fail('inconsistent', 'partition', p.issues.map((i) => `${i.code}: ${i.detail}`).join('; '));
  const partition = p.value;
  const result = { schema: CONDITION_RESULT_SCHEMA, partition: plain(partition) } as const;
  const bound = bindConditionResult(partition.bindingDigest, 'environment-partition', { profile, result, environment: partition.binding });
  if (!bound.ok) throw new Error(`condition result not bindable: ${bound.of}`);
  const complete = partition.partition.completeness === 'complete' && partition.residuals.every((r) => r.every((s) => s.completeness === 'complete'));
  return { partition, result, record: bound.record, outcome: complete ? 'complete' : 'incomplete' };
}

/** Computes the conditions of stored policies at one request of a verified environment and publishes the run. */
export function runConditions(request: ConditionRunRequest): Promise<{ readonly ok: true; readonly value: PublishedConditionRun } | ConditionRunFailure> {
  const started = new Date();
  return guarded(async () => {
    const { store } = request;
    if (request.policies.length > CONDITION_RUN_LIMITS.maxPolicies || request.keys.length > CONDITION_RUN_LIMITS.maxKeys) return fail('bounds', 'limit', 'too many policies or keys');
    const refs = [request.derivation, ...request.policies].map((r) => CanonicalRef.safeParse(r));
    if (refs.some((r) => !r.success)) return fail('inconsistent', 'invalid-request', 'the derivation and the policies must be canonical references');
    const profile = fragmentProfile(request.limits?.atoms ?? DEFAULT_ATOM_LIMITS, request.limits?.partitions ?? DEFAULT_PARTITION_LIMITS);
    const profileDigest = fragmentProfileDigest(profile);
    const versions = conditionRunVersions();
    const parsed = ConditionRunConfiguration.safeParse({
      schema: CONDITION_RUN_CONFIG_SCHEMA,
      request: request.request,
      keys: request.keys.map((k) => ({ ...k, key: normalizeKey(k.key) })).sort((a, b) => (a.key < b.key ? -1 : 1)),
      allowUnavailableDocuments: request.allowUnavailableDocuments ?? false,
      versions,
      profile,
      profileDigest,
    });
    if (!parsed.success) return fail('inconsistent', 'invalid-request', parsed.error.issues.slice(0, 5).map((i) => `${i.path.join('/')}: ${i.message}`).join('; '));
    const configuration = parsed.data;
    const computed = await compute(store, request.derivation, request.policies, configuration, profile);
    const put = async (value: unknown): Promise<CanonicalRef> => {
      const r = await store.putCanonical(value);
      return r.ok ? r.value : fail(storeStatus(r.error), 'store', r.error.message);
    };
    const configRef = await put(configuration);
    const semantic: ConditionRunSemantic = {
      command: 'conditions',
      inputs: [{ role: 'environment-derivation', ref: request.derivation }, ...request.policies.map((ref) => ({ role: 'policy' as const, ref }))],
      configuration: configRef,
      semanticConfigDigest: configRef.sha256,
      versions,
      profile: { schema: profile.schema, digest: profileDigest },
      outputs: [{ role: 'semantic-profile', ref: await put(profile) }, { role: 'condition-result', ref: await put(computed.result) }, { role: 'result-binding', ref: await put(computed.record) }],
      outcome: computed.outcome,
    };
    const semanticDigest = refOf(semantic).sha256;
    const published = await store.publishRun({ schema: CONDITION_RUN_MANIFEST_SCHEMA, semantic, semanticDigest, execution: execution(started) });
    if (!published.ok) return fail(storeStatus(published.error), 'store', published.error.message);
    return { runId: published.value.runId, semanticDigest, profileDigest, outcome: computed.outcome, partition: computed.partition };
  });
}

/** Reads a stored condition run back and checks it; with `expectedProfile`, only a run under that profile is accepted. */
export function checkConditionRun(store: ArtifactStore, runId: string, expectedProfile: string | null = null): Promise<{ readonly ok: true; readonly value: CheckedConditionRun } | ConditionRunFailure> {
  return guarded(async () => {
    const run = await store.readRun(runId);
    if (!run.ok) return fail(storeStatus(run.error), 'store', run.error.message);
    if (run.value.manifest.schema !== CONDITION_RUN_MANIFEST_SCHEMA) return fail('unsupported', 'run-kind', `run ${runId} is not a condition run (${run.value.manifest.schema})`);
    const manifest = ConditionRunManifest.safeParse(run.value.manifest);
    if (!manifest.success || refOf(manifest.data).sha256 !== runId || refOf(manifest.data.semantic).sha256 !== manifest.data.semanticDigest) return fail('inconsistent', 'manifest', 'the manifest is not the one its ids name');
    const { semantic, semanticDigest } = manifest.data;
    const [profileOut, resultOut, bindingOut] = semantic.outputs;

    // One profile, named four times: stored document, manifest, configuration, binding.
    const stored = checkFragmentProfile(await readDocument(store, profileOut.ref, 'profile'), semantic.profile.digest);
    if (stored.status === 'unsupported-version') return fail('unsupported', 'profile', `${stored.schema} is not supported`);
    if (stored.status === 'invalid') return fail('inconsistent', 'profile', `the stored profile is not the one the manifest names: ${stored.reason}`);
    if (stored.profile.schema !== semantic.profile.schema) return fail('inconsistent', 'profile', 'the manifest names another profile schema');
    const configuration = ConditionRunConfiguration.safeParse(await readDocument(store, semantic.configuration, 'configuration'));
    if (!configuration.success) return fail('inconsistent', 'configuration', 'the configuration does not follow its contract');
    const config = configuration.data;
    if (semantic.configuration.sha256 !== semantic.semanticConfigDigest || !same(config.versions, semantic.versions)) return fail('inconsistent', 'configuration', 'the configuration is not the one of the manifest');
    if (config.profileDigest !== stored.digest || !same(config.profile, stored.profile)) return fail('inconsistent', 'configuration', 'the configuration holds another profile');
    const result = ConditionResultDocument.safeParse(await readDocument(store, resultOut.ref, 'result'));
    if (!result.success || result.data.partition.binding.profileDigest !== stored.digest) return fail('inconsistent', 'result', 'the result is not one of this profile');
    const binding = checkConditionBinding(await readDocument(store, bindingOut.ref, 'binding'), { profile: stored.profile, result: result.data, environment: result.data.partition.binding });
    if (binding.status === 'unsupported-version') return fail('unsupported', 'binding', 'the binding record has an unsupported version');
    if (binding.status !== 'bound') return fail('inconsistent', 'binding', binding.status === 'mismatch' ? `the binding differs in: ${binding.components.join(', ')}` : `malformed ${binding.of}`);

    if (expectedProfile !== null && expectedProfile !== stored.digest) return fail('profile-mismatch', 'expected-profile', `the run is under profile ${stored.digest}, not ${expectedProfile}`);
    const checked = { runId, semanticDigest, profileDigest: stored.digest, outcome: semantic.outcome };
    if (!isCurrentProfile(stored.profile) || !same(semantic.versions, conditionRunVersions())) return { status: 'intact-not-current' as const, ...checked };
    const [derivation, ...policies] = semantic.inputs;
    const again = await compute(store, derivation.ref, policies.map((p) => p.ref), config, stored.profile as FragmentProfile);
    // The record holds the digest of the result, and the stored result was checked against the stored record above.
    if (!same(refOf(again.record), bindingOut.ref) || again.outcome !== semantic.outcome) return fail('inconsistent', 'not-reproduced', 'computing the run again gives another result');
    return { status: 'verified' as const, ...checked };
  });
}
