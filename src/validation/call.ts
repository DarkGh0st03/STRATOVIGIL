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

/** The class under which the evaluator is given a policy: it knows no group policies, which grant and deny as the user's own do. */
export const askedAs = (c: PolicyClass): PolicyClass => (c === 'identity-group' ? 'identity' : c);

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
  const call: EvaluatorCall = {
    schema: EVALUATOR_CALL_SCHEMA,
    mode: 'Strict',
    request: { principal: facts.principal.arn, action: facts.action, resource: facts.resource.arn, resourceAccount: facts.resource.accountId, context },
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
