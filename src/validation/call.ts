// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Evaluator call from a resolved request (M2b.3). Strict only: the context
 * contains D and A keys with a concrete value; known-absent keys are
 * omitted (absent), and V and U keys are omitted too, which the conclusion
 * treats as uncertainty, never as absence (P1). Policies are named by their
 * entry id, so that every attribution maps back to exactly one resolved
 * policy. SCP levels include levels without policies (a level that allows
 * nothing denies implicitly); RCP levels carry customer RCPs only, the
 * evaluator adding RCPFullAWSAccess itself (P4).
 */
import { EVALUATOR_CALL_SCHEMA, type EvaluatorCall, type PolicyClass, type ResolvedRequest } from '../domain/index.js';
import { launchedResource } from '../transitions/index.js';

/** The class under which the evaluator is given a policy: it knows no group policies, which grant and deny as the user's own do. */
export const askedAs = (c: PolicyClass): PolicyClass => (c === 'identity-group' ? 'identity' : c);

/**
 * The evaluator takes `*` in the ARN of a request for a set of resources. An
 * ARN that ends in it, of a resource still to be made, is asked with one
 * character in its place that no policy names: `*` and `?` match either.
 */
const STAND_IN = '~';
function names(document: unknown, text: string): boolean {
  const raw = (document as { readonly Statement?: unknown } | null)?.Statement;
  return [raw].flat().some((s) => ['Resource', 'NotResource'].some((k) => JSON.stringify((s as Record<string, unknown> | null | undefined)?.[k] ?? null).includes(text)));
}

export type CallResult = { readonly ok: true; readonly call: EvaluatorCall } | { readonly ok: false; readonly code: string; readonly message: string };

export function buildEvaluatorCall(resolved: ResolvedRequest, documents: ReadonlyMap<string, unknown>): CallResult {
  const facts = resolved.facts;
  if (facts === null) return { ok: false, code: 'no-facts', message: 'request facts were not established' };
  const doc = (entryId: string): { name: string; document: unknown } | null => {
    const document = documents.get(entryId);
    return document === undefined ? null : { name: entryId, document };
  };
  const missing: string[] = [];
  const named = (entryId: string): { name: string; document: unknown } => {
    const d = doc(entryId);
    if (d === null) {
      missing.push(entryId);
      return { name: entryId, document: null };
    }
    return d;
  };
  const byClass = (policyClass: string): { name: string; document: unknown }[] => resolved.policies.filter((p) => askedAs(p.policyClass) === policyClass).map((p) => named(p.entryId));
  const levels = (kind: 'scp' | 'rcp'): EvaluatorCall['policies']['scp'] => {
    const entries = resolved.policies.filter((p) => p.policyClass === kind);
    const out = resolved.orgLevels[kind].map((level) => ({
      level: level.target,
      policies: entries.filter((p) => p.level?.index === level.index).map((p) => named(p.entryId)),
    }));
    return kind === 'rcp' ? out.filter((l) => l.policies.length > 0) : out;
  };
  const resourceEntry = resolved.policies.find((p) => p.policyClass === 'resource' || p.policyClass === 'trust');
  const session = resolved.policies.find((p) => p.policyClass === 'session');
  const context = resolved.context.entries
    .filter((e) => (e.classification === 'D' || e.classification === 'A') && e.value.state === 'present')
    .map((e) => ({ key: e.key, value: e.value.state === 'present' ? e.value.value : '' }));
  const made = launchedResource(facts.resource.arn)?.created === true;
  if (made && [...documents.values()].some((d) => names(d, STAND_IN))) return { ok: false, code: 'stand-in-named', message: `a policy names a resource with the character ${STAND_IN}` };
  const call: EvaluatorCall = {
    schema: EVALUATOR_CALL_SCHEMA,
    mode: 'Strict',
    request: { principal: facts.principal.arn, action: facts.action, resource: made ? `${facts.resource.arn.slice(0, -1)}${STAND_IN}` : facts.resource.arn, resourceAccount: facts.resource.accountId, context },
    policies: {
      identity: byClass('identity'),
      resource: resourceEntry === undefined ? null : { policyClass: resourceEntry.policyClass === 'trust' ? 'trust' : 'resource', policy: named(resourceEntry.entryId) },
      permissionsBoundary: byClass('permissions-boundary'),
      session: session === undefined ? null : named(session.entryId),
      scp: levels('scp'),
      rcp: levels('rcp'),
      vpcEndpoint: byClass('vpc-endpoint'),
    },
  };
  if (missing.length > 0) return { ok: false, code: 'document-unavailable', message: `documents not loaded: ${missing.join(', ')}`.slice(0, 1024) };
  return { ok: true, call };
}
