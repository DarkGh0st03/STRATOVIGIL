// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The use of a stored classification (M4c; MC4, FR38).
 *
 * `requireClassification` is the only way to use one. The consumer names its
 * own inputs, profile and build; the claim is verified again over the stored
 * inputs, and the record, the report and the outcome have to be those
 * obtained now. A stored outcome is never believed. The engine is not
 * reachable from this module.
 *
 * A digest shows integrity and context, not who wrote an object. See
 * docs/phase-08/m4c/STORED_CLASSIFICATION_MODEL.md.
 */
import { BuildIdentity, CLASSIFICATION_RUN_LIMITS, CLASSIFICATION_RUN_SCHEMA, ClassificationInputs, ClassificationRunManifest, RequestClassification, SemanticProfileName, Snapshot, type CanonicalRef, type ExposedOutcome, type UncertaintyReport } from '../domain/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import { fail, held, list, parsed, profileOfThisBuild, read, reportOf, sameRef, typed, type ClassificationRunResult, type Exposed } from './classification-objects.js';
import { exposeHistoryClassification, type SuppliedHistoryRequests } from './history-exposure.js';
import { exposeClassification } from './request-exposure.js';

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
  if (m.inputs.scope === 'request') {
    const input = { store, evaluator, snapshot, groupEvidence: await groupsOf(store, m), spec: await read(store, m.inputs.spec, 'request'), domains: list(await read(store, m.inputs.domains, 'domains'), 'domains') };
    const r = await exposeClassification(parsed(RequestClassification, claim, 'object', 'classification'), input);
    return r.ok ? { scope: 'request', exposed: r.value } : fail('not-classified', r.issues.join('; '));
  }
  const r = await exposeHistoryClassification(claim, await suppliedHistoryOf(store, m, snapshot, evaluator));
  return r.ok ? { scope: 'history', exposed: r.value } : fail('not-classified', r.issues.join('; '));
}

/** The group evidence a stored classification names. */
async function groupsOf(store: ArtifactStore, m: ClassificationRunManifest): Promise<SuppliedHistoryRequests['groupEvidence']> {
  const { groups } = m.inputs;
  return groups === null ? undefined : { evidence: await read(store, groups.evidence, 'group evidence'), output: (await read(store, groups.output, 'group adapter output')) };
}

/** The history and the requests a stored classification names, as they were supplied. */
export async function suppliedHistoryOf(store: ArtifactStore, m: ClassificationRunManifest, snapshot: Snapshot, evaluator: Evaluator): Promise<SuppliedHistoryRequests> {
  if (m.inputs.scope !== 'history') return fail('invalid-request', 'the classification is not one of a history');
  const { suppliedHistory, historyVerification, historyBuild } = m.inputs;
  return {
    store,
    evaluator,
    snapshot,
    suppliedHistory,
    verification: historyVerification,
    build: historyBuild,
    profile: m.profile,
    requests: list(await read(store, m.inputs.requests, 'requests'), 'requests'),
    documents: list(await read(store, m.inputs.documents, 'documents'), 'documents'),
    groupEvidence: await groupsOf(store, m),
  };
}

/** What a stored classification is when it is verified again now, and in what the stored one is not that. */
export interface RepeatedClassification {
  readonly manifest: ClassificationRunManifest;
  readonly now: Exposed;
  readonly uncertainty: UncertaintyReport;
  readonly notReproduced: readonly ('verification' | 'uncertainty report' | 'outcome')[];
}

async function repeated(p: ClassificationRequirement): Promise<RepeatedClassification> {
  const same = (a: unknown, b: unknown): boolean => sameRef(held(a, 'manifest').ref, held(b, 'request').ref);
  const wanted = {
    inputs: parsed(ClassificationInputs, p.inputs, 'invalid-request', 'inputs'),
    profile: parsed(SemanticProfileName, p.profile, 'invalid-request', 'semantic profile name'),
    build: parsed(BuildIdentity, p.build, 'invalid-request', 'build identity'),
  };
  const raw = await read(p.store, p.manifest, 'manifest', CLASSIFICATION_RUN_LIMITS.maxManifestBytes);
  const schema = (raw as { readonly schema?: unknown } | null)?.schema;
  if (typeof schema === 'string' && schema !== CLASSIFICATION_RUN_SCHEMA && schema.startsWith('stratovigil.classification-run/')) fail('manifest-version', `${schema.slice(0, 80)} is not supported`);
  const manifest = parsed(ClassificationRunManifest, raw, 'malformed-manifest', 'manifest');
  if (!same(manifest.inputs, wanted.inputs)) fail('other-inputs', 'the classification is about other inputs');
  if (!same(manifest.profile, wanted.profile) || !same(manifest.profile, profileOfThisBuild())) fail('other-profile', 'the classification is of another semantic profile');
  if (!same(manifest.build, wanted.build)) fail('other-build', 'the classification was made by another build');

  const snapshot = parsed(Snapshot, await read(p.store, manifest.inputs.snapshot, 'snapshot'), 'object', 'snapshot');
  const now = await verifiedAgain(p, manifest, snapshot);
  const uncertainty = reportOf(now, snapshot);
  const notReproduced: RepeatedClassification['notReproduced'][number][] = [];
  for (const [what, value, ref] of [
    ['verification', now.exposed.verification, manifest.verification],
    ['uncertainty report', uncertainty, manifest.uncertainty],
  ] as const) {
    await read(p.store, ref, what);
    if (!sameRef(held(value, what).ref, ref)) notReproduced.push(what);
  }
  if (now.exposed.outcome !== manifest.outcome) notReproduced.push('outcome');
  return { manifest, now, uncertainty, notReproduced };
}

/** Verifies a stored classification again and says what was not reproduced. It is no classification to use: see `requireClassification`. Reads only. */
export function repeatClassification(p: ClassificationRequirement): Promise<ClassificationRunResult<RepeatedClassification>> {
  return typed(() => repeated(p));
}

/** A stored classification for a consumer, verified again now, or the reason why it cannot be used. Reads only. */
export function requireClassification(p: ClassificationRequirement): Promise<ClassificationRunResult<RequiredClassification>> {
  return typed(async () => {
    const { manifest, now, uncertainty, notReproduced } = await repeated(p);
    if (notReproduced[0] !== undefined) fail('not-reproduced', `the ${notReproduced[0]} is not the one obtained now`);
    return Object.freeze({ ...now, outcome: now.exposed.outcome, manifest, uncertainty });
  });
}
