// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Publication of classifications (M4c; MC4, MC8a, FR38).
 *
 * `publishRequestClassification` and `publishHistoryClassification` classify
 * what is supplied, verify the claim, and store every input, the claim, the
 * record, the uncertainty report and, last, the manifest that names them. An
 * UNKNOWN outcome is stored like every other one. A stored classification is
 * used through `requireClassification` (`classification-use.ts`) only. See
 * docs/phase-08/m4c/STORED_CLASSIFICATION_MODEL.md.
 */
import { BuildIdentity, CLASSIFICATION_RUN_SCHEMA, ClassificationInputs, Snapshot, type CanonicalRef, type ClassificationRunManifest } from '../domain/index.js';
import type { ArtifactStore } from '../ports/index.js';
import { fail, held, list, parsed, profileOfThisBuild, put, reportOf, typed, type ClassificationRunResult, type Exposed, type Held } from './classification-objects.js';
import { classifySuppliedHistory } from './history-classification.js';
import type { SuppliedHistoryRequests } from './history-exposure.js';
import { classifySuppliedRequest } from './request-classification.js';
import type { SuppliedRequestInput } from './request-exposure.js';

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
