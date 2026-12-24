// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Request evaluation orchestration (M2b.3): specification → resolver →
 * document loading through the artefact store → context builder → resolved
 * request → evaluator call → evaluator (port) → conclusion.
 *
 * Documents are read from the content-addressed store and verified by
 * digest. A declared session policy must come with its raw bytes, which are
 * decoded with duplicate-key detection (P6) and must match the declared
 * canonical digest. The function never throws for input, evaluator or
 * operational failures: they are recorded as ERROR conclusions. A
 * specification that violates its contract cannot be bound to a digest and is
 * rejected before resolution.
 */
import { LAUNCHED_SESSION_NAME, RequestSpec, type EvaluatorCall, type RequestConclusion, type ResolvedRequest, type Snapshot } from '../domain/index.js';
import { classifyDocument } from '../evidence/index.js';
import { sha256Hex } from '../foundation/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import { buildEvaluatorCall } from './call.js';
import { concludeRequest } from './conclusion.js';
import { buildRequestContext } from './context.js';
import type { GroupSources } from './group-sources.js';
import { assembleResolvedRequest } from './resolved.js';
import { aboutEveryone, resolvePolicies, type PolicyResolution } from './resolver.js';

export type EvaluationOutcome =
  | { readonly kind: 'rejected'; readonly issues: readonly string[] }
  | {
      readonly kind: 'concluded';
      readonly resolved: ResolvedRequest;
      readonly conclusion: RequestConclusion;
      /** The evaluator call, when one was built (M3: recorded in the evaluation record). */
      readonly call: EvaluatorCall | null;
    };

export interface EvaluateRequestInput {
  /** A snapshot read from a verified run (integrity is the caller's responsibility). */
  readonly snapshot: Snapshot;
  readonly spec: unknown;
  readonly store: ArtifactStore;
  readonly evaluator: Evaluator;
  /** The group policies of users, when group evidence was supplied (`prepareGroupSources`). */
  readonly groups?: GroupSources | undefined;
}

type Loaded = { readonly ok: true; readonly documents: Map<string, unknown> } | { readonly ok: false; readonly code: string; readonly message: string };

/** The documents of the resolved policies, each checked against its reference. */
export async function loadDocuments(store: ArtifactStore, resolution: PolicyResolution): Promise<Loaded> {
  const documents = new Map<string, unknown>();
  for (const policy of resolution.policies) {
    const given = resolution.given.get(policy.entryId);
    if (given !== undefined) {
      documents.set(policy.entryId, given);
      continue;
    }
    const ref = policy.document;
    if (policy.source.kind === 'declared' || policy.source.kind === 'group-inline' || policy.source.kind === 'group-managed') {
      // A declared document is checked from its raw bytes (P6), and so is one of a group: only its raw bytes are retained.
      const from = policy.source.kind === 'declared' ? ref.raw : (ref.raw ?? policy.documentSources[0]?.raw ?? null);
      if (from === null) return { ok: false, code: 'raw-document-required', message: `${policy.entryId}: a declared policy needs its raw bytes` };
      const raw = await store.read(from);
      if (!raw.ok) return { ok: false, code: 'document-unavailable', message: `${policy.entryId}: ${raw.error.code}` };
      const classified = classifyDocument(raw.value);
      if (classified.state === 'rejected') {
        const category = classified.error.category === 'duplicate-key' || classified.error.category === 'invalid' ? classified.error.category : 'unsupported';
        return { ok: false, code: `policy-document-${category}`, message: `${policy.entryId}: ${classified.error.code}: ${classified.error.message}` };
      }
      if (sha256Hex(classified.canonical) !== ref.canonical.sha256) return { ok: false, code: 'document-mismatch', message: `${policy.entryId}: raw bytes do not canonicalise to the declared digest` };
      documents.set(policy.entryId, classified.value);
      continue;
    }
    const bytes = await store.read(ref.canonical);
    if (!bytes.ok) return { ok: false, code: 'document-unavailable', message: `${policy.entryId}: ${bytes.error.code}` };
    const classified = classifyDocument(bytes.value);
    if (classified.state === 'rejected') return { ok: false, code: 'document-unavailable', message: `${policy.entryId}: stored canonical document does not decode` };
    documents.set(policy.entryId, classified.value);
  }
  return { ok: true, documents };
}

/**
 * The policies that name an AWS principal in a form the evaluator takes for
 * somebody else and that is, or may be, the caller.
 *
 * `ids`: a unique id. AWS stores principals so and shows the ARN while the
 * principal exists; the evaluator compares ARNs only. An id is about another
 * principal only when the evidence records the id of the caller (of its role,
 * for a session) and it differs.
 *
 * `paths`: an ARN of the account of the caller with the name of the caller and
 * not its path, or not its capitals. A name is unique in an account whatever
 * its path and its capitals are, so there is no other principal it could mean.
 * A session of the role is one of these too while the name of the session of
 * the caller is not known.
 */
export function uncertainPrincipals(resolution: PolicyResolution, snapshot: Snapshot, documents: ReadonlyMap<string, unknown>): { readonly ids: string[]; readonly paths: string[] } {
  const caller = snapshot.identities.find((i) => i.identityId === resolution.principalIdentity);
  const own = caller?.uniqueId ?? 'unknown';
  const [, account, kind, name] = /^arn:[^:]*:iam::(\d{12}):(role|user)\/(?:.*\/)?([^/]+)$/u.exec(caller?.arn ?? '') ?? [];
  const same = (a: string | undefined): boolean => a !== undefined && a.toLowerCase() === name?.toLowerCase();
  // The session of an instance that a step launches has no name yet.
  const unnamed = resolution.facts?.principal.arn.endsWith(`/${LAUNCHED_SESSION_NAME}`) === true;
  const misnamed = (arn: string): boolean => {
    const [, where, what, rest = ''] = /^arn:[^:]*:(?:iam|sts)::(\d{12}):(role|user|assumed-role)\/(.*)$/u.exec(arn) ?? [];
    if (where === undefined || where !== account) return false;
    const parts = rest.split('/');
    // A session is named by its role, without the path, and by its own name. The grammar refuses one with a path.
    if (what === 'assumed-role') return kind === 'role' && same(parts[0]) && (parts[0] !== name || unnamed);
    return what === kind && same(parts.at(-1)) && arn !== caller?.arn;
  };
  const objects = (v: unknown): Record<string, unknown>[] => (Array.isArray(v) ? v : [v]).filter((x): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x));
  const named = (document: unknown): string[] =>
    objects(document).flatMap((d) => objects(d['Statement'])).flatMap((s) => [...objects(s['Principal']), ...objects(s['NotPrincipal'])]).flatMap((p) => p['AWS'] ?? []).filter((v) => typeof v === 'string');
  const where = (test: (entry: string) => boolean): string[] => resolution.policies.filter((p) => named(documents.get(p.entryId)).some(test)).map((p) => p.entryId);
  return { ids: where((v) => /^A[A-Z0-9]{15,127}$/u.test(v) && (own === 'unknown' || v === own)), paths: where(misnamed) };
}

/** A request resolved with its documents and context, ready for the evaluator, or concluded before it. */
export type PreparedRequest =
  | { readonly kind: 'rejected'; readonly issues: readonly string[] }
  | { readonly kind: 'concluded'; readonly resolved: ResolvedRequest; readonly conclusion: RequestConclusion }
  | { readonly kind: 'ready'; readonly spec: RequestSpec; readonly resolution: PolicyResolution; readonly resolved: ResolvedRequest; readonly documents: ReadonlyMap<string, unknown> };

/** Everything before the evaluator call: specification, policies, documents and context. */
export async function prepareRequest(input: Omit<EvaluateRequestInput, 'evaluator'>): Promise<PreparedRequest> {
  const parsed = RequestSpec.safeParse(input.spec);
  if (!parsed.success) return { kind: 'rejected', issues: parsed.error.issues.slice(0, 16).map((i) => `${i.path.join('/')}: ${i.message}`) };
  const spec = parsed.data;
  const resolution = resolvePolicies(input.snapshot, spec, input.groups);
  const loaded = resolution.inputErrors.length > 0 ? ({ ok: true, documents: new Map() } as const) : await loadDocuments(input.store, resolution);
  const documents = loaded.ok ? loaded.documents : new Map<string, unknown>();
  const built = buildRequestContext({ spec, resolution, documents });
  const assembled = assembleResolvedRequest(input.snapshot, spec, resolution, built);
  const open = uncertainPrincipals(resolution, input.snapshot, documents);
  // Whom another principal is about depends on the kind of endpoint. The policy that a request gives is read before.
  const endpoint = resolution.policies.filter((p) => p.policyClass === 'vpc-endpoint' && !resolution.given.has(p.entryId) && documents.has(p.entryId) && ![(documents.get(p.entryId) as { readonly Statement?: unknown } | null)?.Statement].flat().every(aboutEveryone));
  const blockers = [
    { code: 'endpoint-principal-not-read', message: 'a statement of the policy of the endpoint does not have the Principal "*"', evidence: endpoint.map((p) => p.entryId) },
    { code: 'principal-id-not-established', message: 'a policy names a principal by a unique id that is, or may be, the one of the caller; the evaluator compares ARNs only', evidence: open.ids.slice(0, 64) },
    { code: 'principal-arn-not-established', message: 'a policy names a principal with the name of the caller and not its ARN; no other principal of the account can have that name', evidence: open.paths.slice(0, 64) },
  ].filter((b) => b.evidence.length > 0);
  const resolved: ResolvedRequest = blockers.length === 0 ? assembled : { ...assembled, blockers: [...assembled.blockers, ...blockers] };
  if (!loaded.ok) {
    if (loaded.code.startsWith('policy-document-')) {
      // P6 for declared documents: same treatment as a rejected snapshot document.
      const withError: ResolvedRequest = { ...resolved, inputErrors: [{ code: loaded.code, message: loaded.message.slice(0, 1024), evidence: [] }] };
      return { kind: 'concluded', resolved: withError, conclusion: concludeRequest({ resolved: withError, run: null, documents }) };
    }
    return { kind: 'concluded', resolved, conclusion: concludeRequest({ resolved, run: null, documents, preEvaluationError: { code: loaded.code, message: loaded.message } }) };
  }
  // The evaluator does not take every endpoint policy that is valid: one whose principals are not read is not given to it.
  if (resolved.inputErrors.length > 0 || resolved.facts === null || resolved.registry.entryId === null || endpoint.length > 0) {
    return { kind: 'concluded', resolved, conclusion: concludeRequest({ resolved, run: null, documents }) };
  }
  return { kind: 'ready', spec, resolution, resolved, documents };
}

export async function evaluateRequest(input: EvaluateRequestInput): Promise<EvaluationOutcome> {
  const prepared = await prepareRequest(input);
  if (prepared.kind === 'rejected') return prepared;
  if (prepared.kind === 'concluded') return { ...prepared, call: null };
  const { resolved, documents } = prepared;
  const call = buildEvaluatorCall(resolved, documents);
  if (!call.ok) return { kind: 'concluded', resolved, conclusion: concludeRequest({ resolved, run: null, documents, preEvaluationError: { code: call.code, message: call.message } }), call: null };
  const run = await input.evaluator.evaluate(call.call);
  return { kind: 'concluded', resolved, conclusion: concludeRequest({ resolved, run, documents }), call: call.call };
}
