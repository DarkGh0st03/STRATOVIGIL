// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Evidence-aware request conclusion (M2b.3; FR12, FR16, MC1, P1–P7).
 *
 * Combines a resolved request with the raw evaluator observation. The
 * evaluator's Allow or Deny is never the conclusion by itself:
 *
 * - ERROR: invalid input (resolver input errors, P5 invalid policies, P6
 *   documents), an evaluator error, or an operational failure (timeout,
 *   crash, limits, malformed reply). Never a decision;
 * - UNKNOWN: a construct that is valid but not modelled (P5), a resolver or
 *   context blocker, or a decision whose evidence conditions are not met;
 * - DENY, basis `robust-explicit-deny`: an explicit Deny statement of a
 *   resolved policy, verified by attribution, whose condition keys are all
 *   concrete (D, or A with a recorded attacker choice) and not ignored by the
 *   evaluator. Coverage of other classes does not matter: an applicable
 *   explicit Deny cannot be overridden;
 * - DENY, basis `implicit-deny-complete-grant-sources`: no Allow, with every
 *   allow-capable class complete or not applicable, no unmodelled grant
 *   source, every class that reported an implicit denial complete, no
 *   material unknown key (P1), no material ignored key (P7) and no P2 case;
 * - DENY, basis `implicit-deny-complete-filter` (M2b-R1): no Allow, and an
 *   applicable, complete SCP or RCP class reported the implicit denial: no
 *   identity, group or resource policy can override a missing SCP or RCP
 *   Allow, so the missing group evidence does not matter; same key, P7 and P2
 *   conditions;
 * - DENY, basis `implicit-deny-required-resource-grant` (M2b-R1): no Allow,
 *   the registry requires a resource-side grant for this request (a trust or
 *   key policy always, a resource policy across accounts), the applicable,
 *   complete resource or trust class reported the implicit denial and no
 *   unmodelled grant source exists: identity and group policies cannot
 *   replace that grant; same key, P7 and P2 conditions;
 * - ALLOW: an Allow with verified grant attributions, every deny-capable or
 *   filtering class complete or not applicable, no unmodelled deny source,
 *   no material unknown key (P1), no material ignored key (P7), no P2 case,
 *   and nothing in the request that needs a permission of its own
 *   (`added-permissions.ts`; version 0.4.0), and no NotPrincipal of a
 *   resource policy that may deny the caller (version 0.4.0).
 *
 * The evaluator is given the policies of the user's groups as identity
 * policies (version 0.5.0): what it says of the class `identity` is about
 * both classes, and the coverage of each is required separately.
 *
 * A condition on a multivalued key without a set operator has no documented
 * meaning (version 0.4.0): a Deny with one is not robust, and no other
 * decision is a conclusion while a resolved policy holds one.
 *
 * Implicit-denial attribution (L-F2, pre-M4 R-1): an unqualified entry is
 * the class's own implicit denial. A qualified entry `<class>:no-policy`
 * (the evaluator saw no policy of the class) counts as that class's denial
 * only when the snapshot evidences the class as applicable, complete and
 * empty. When the snapshot resolved policies of that class, or the entry has
 * another qualifier, the attribution contradicts the evidence: the blocker
 * `evaluator-attribution-inconsistent` makes the conclusion UNKNOWN. A
 * `no-policy` entry for an applicable class that is not complete keeps the
 * `denying-class-incomplete` blocker; for a class that is not applicable it
 * is consistent and supports nothing.
 *
 * Material keys: every condition key referenced by a resolved policy. A key
 * is concrete when it is D or A with a present or known-absent value. A key
 * ignored by the evaluator is irrelevant only when the key-applicability rule
 * that the context builder used documents its absence (M2b-R2).
 *
 * Every conclusion records what it is conditional on (declared assumptions,
 * catalogued attacker choices; M2b-R3) and its scope: IAM authorization of one
 * request with the registry entry's limitations, not operational
 * feasibility (M2b-R4).
 */
import {
  REQUEST_CONCLUSION_SCHEMA,
  RequestConclusion,
  EVALUATION_CONTRACT_VERSION,
  EVALUATOR_MANAGED_RCP,
  EVALUATION_LIMITS,
  type Attribution,
  type ContextEntry,
  type EvaluationBlocker,
  type EvaluatorRun,
  type ObligationId,
  type ObligationRecord,
  type ResolvedRequest,
} from '../domain/index.js';
import { CATALOG_VERSION, KEY_APPLICABILITY_VERSION, KEY_GRANTS_SUBJECT, OBJECT_OWNER_SUBJECT, REGISTRY, REGISTRY_VERSION, keyApplicability, type RegistryEntry, type UnmodelledSource } from '../transitions/index.js';
import { addedPermissions, isAddedPermission } from './added-permissions.js';
import { lacksSetOperator } from './atoms.js';
import { askedAs } from './call.js';
import { referencedConditionKeys } from './context.js';
import { classSubject } from './network.js';
import { digestOf } from './resolver.js';

export const CONCLUSION_RULES_VERSION = '0.11.0';

type Rec = Record<string, unknown>;
const isRecord = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v);
const listOf = (v: unknown): unknown[] => (Array.isArray(v) ? v : [v]);
const clip = (s: string): string => (s.length <= 1024 ? s : `${s.slice(0, 1021)}...`);

function statementsOf(document: unknown): Rec[] {
  if (!isRecord(document)) return [];
  return listOf(document['Statement']).filter(isRecord);
}

function keysOfStatement(statement: Rec): string[] {
  const condition = statement['Condition'];
  if (!isRecord(condition)) return [];
  return Object.values(condition).flatMap((block) => (isRecord(block) ? Object.keys(block).map((k) => k.toLowerCase()) : []));
}

/** The multivalued keys a statement tests without a set operator. */
function loosely(statement: Rec): string[] {
  const condition = statement['Condition'];
  if (!isRecord(condition)) return [];
  return Object.entries(condition).flatMap(([operator, block]) => (isRecord(block) ? Object.keys(block).filter((k) => lacksSetOperator(operator, k)) : []));
}

const concrete = (e: ContextEntry | undefined): boolean => e !== undefined && (e.classification === 'D' || e.classification === 'A') && (e.value.state === 'present' || e.value.state === 'known-absent');

/**
 * P2 (conservative): a role session with an applicable or unknown session
 * policy, and a resource-side Allow whose principal could match the session
 * itself rather than the role.
 */
export function p2Affected(resolved: ResolvedRequest, documents: ReadonlyMap<string, unknown>): { affected: boolean; detail: string } {
  if (resolved.facts?.principal.kind !== 'role-session') return { affected: false, detail: 'principal is not a role session' };
  const session = resolved.coverage.find((c) => c.policyClass === 'session');
  if (session === undefined || session.applicability === 'not-applicable') return { affected: false, detail: 'no session policy applies' };
  const resource = resolved.policies.find((p) => p.policyClass === 'resource' || p.policyClass === 'trust');
  if (resource === undefined) return { affected: false, detail: 'no resource-based policy' };
  const principalKeys = new Set(['aws:principalarn', 'aws:userid', 'aws:username']);
  for (const s of statementsOf(documents.get(resource.entryId))) {
    if (s['Effect'] !== 'Allow') continue;
    if (Object.prototype.hasOwnProperty.call(s, 'NotPrincipal')) return { affected: true, detail: 'resource Allow with NotPrincipal could match the session' };
    const principal = s['Principal'];
    const values = principal === '*' ? ['*'] : isRecord(principal) ? listOf(principal['AWS']).filter((v): v is string => typeof v === 'string') : [];
    if (values.some((v) => v === '*' || v.includes(':sts::') || /[*?]/.test(v))) return { affected: true, detail: 'resource Allow names the session ARN or a pattern that can cover it' };
    if (keysOfStatement(s).some((k) => principalKeys.has(k))) return { affected: true, detail: 'resource Allow conditions on a principal key that can distinguish the session' };
  }
  return { affected: false, detail: 'no resource Allow can match the session directly (role ARN only)' };
}

/**
 * Resource policies whose `NotPrincipal` may deny the caller although it does
 * not name the caller's account: the documentation says to name the account
 * with the principal, and that a principal with a boundary is always denied.
 */
export function notPrincipalOpen(resolved: ResolvedRequest, documents: ReadonlyMap<string, unknown>): string[] {
  const account = resolved.facts?.principal.accountId ?? '';
  const bounded = resolved.coverage.some((c) => c.policyClass === 'permissions-boundary' && c.applicability !== 'not-applicable');
  return resolved.policies
    .filter((p) => (p.policyClass === 'resource' || p.policyClass === 'vpc-endpoint') && statementsOf(documents.get(p.entryId)).some((s) => {
      if (!Object.hasOwn(s, 'NotPrincipal')) return false;
      const named = isRecord(s['NotPrincipal']) ? listOf(s['NotPrincipal']['AWS']) : [];
      return bounded || !named.some((v) => typeof v === 'string' && (v === account || v.endsWith(`:iam::${account}:root`)));
    }))
    .map((p) => p.entryId);
}

/**
 * Whether an Allow rests on a policy of the caller and on the trust policy.
 * A trust policy that names the session, or the user, grants past a boundary that does not allow. AWS does not say
 * that this holds for the permission of the caller too, so a boundary, when there is one, has to allow as well.
 */
function inBoth(grants: readonly Attribution[], resolved: ResolvedRequest): boolean {
  const from = new Set(grants.map((g) => g.policyClass));
  return from.has('trust') && from.has('identity') && (from.has('permissions-boundary') || !resolved.policies.some((p) => p.policyClass === 'permissions-boundary'));
}

interface Input {
  /** Permissions the call needs beside its action that are asked in requests of their own. */
  readonly apart?: readonly string[];
  readonly resolved: ResolvedRequest;
  readonly run: EvaluatorRun | null;
  /** Parsed documents of the resolved policies, by entry id. */
  readonly documents: ReadonlyMap<string, unknown>;
  /** Error before evaluation (document loading, call construction), if any. */
  readonly preEvaluationError?: { readonly code: string; readonly message: string };
}

/** The sources of an entry that are not modelled and can take part in this request. */
function openSources(entry: RegistryEntry | null, resolved: ResolvedRequest): readonly UnmodelledSource[] {
  const { facts } = resolved;
  return (entry?.unmodelled ?? []).filter((u) => !((u.without === 'one-account' && facts?.sameAccount === true) || (u.without === 'acls-disabled' && facts?.resource.objectOwner?.state === 'bucket-owner-enforced') || (u.without === 'no-grants' && facts?.resource.keyGrants !== undefined)));
}

/** Assumptions and attacker choices the conclusion relies on (M2b-R3). */
function conditionsOf(resolved: ResolvedRequest, referenced: ReadonlySet<string>): RequestConclusion['conditions'] {
  const assumptions = new Map<string, { assumptionId: string; subject: string }>();
  for (const c of resolved.coverage) {
    for (const e of c.evidence) {
      if (!e.startsWith('assumption:')) continue;
      const assumptionId = e.slice('assumption:'.length);
      assumptions.set(`${assumptionId}\u0000${c.policyClass}`, { assumptionId, subject: classSubject(c) });
    }
  }
  const owner = resolved.facts?.resource.objectOwner;
  if (owner !== undefined) assumptions.set(`${owner.assumptionId}\u0000object-owner`, { assumptionId: owner.assumptionId, subject: OBJECT_OWNER_SUBJECT[owner.state] });
  const grants = resolved.facts?.resource.keyGrants;
  if (grants !== undefined) assumptions.set(`${grants.assumptionId}\u0000key-grants`, { assumptionId: grants.assumptionId, subject: KEY_GRANTS_SUBJECT });
  const attackerChoices: RequestConclusion['conditions']['attackerChoices'] = [];
  for (const e of resolved.context.entries) {
    if (!referenced.has(e.key.toLowerCase())) continue;
    if (e.justification.kind === 'declared-assumption') assumptions.set(`${e.justification.assumptionId}\u0000${e.key}`, { assumptionId: e.justification.assumptionId, subject: `context key ${e.key}` });
    if (e.justification.kind === 'attacker-choice') attackerChoices.push({ key: e.key, variable: e.justification.variable, rule: e.justification.rule });
  }
  const list = [...assumptions.values()].sort((a, b) => (a.assumptionId + a.subject < b.assumptionId + b.subject ? -1 : 1));
  return { conditional: list.length + attackerChoices.length > 0, assumptions: list, attackerChoices };
}

/** Scope of the conclusion (M2b-R4): IAM authorization, with the entry's limitations. */
function scopeOf(entry: RegistryEntry | null): RequestConclusion['scope'] {
  return {
    kind: 'iam-authorization',
    statement: 'IAM authorization of this single request under the recorded evidence and conditions; not a statement that the operation succeeds',
    limitations: entry === null ? [] : [...entry.limitations.map((l) => clip(l.text)), ...entry.unmodelled.map((u) => clip(`${u.name}: ${u.reason}`))].slice(0, 32),
  };
}

export function concludeRequest(input: Input): RequestConclusion {
  const { resolved, run, documents } = input;
  const entry: RegistryEntry | null = REGISTRY.find((e) => e.entryId === resolved.registry.entryId) ?? null;
  const referencedAll = new Set(referencedConditionKeys(documents.values()).keys());
  const obligations = new Map<ObligationId, ObligationRecord>();
  const record = (obligation: ObligationId, disposition: ObligationRecord['disposition'], detail: string): void => {
    obligations.set(obligation, { obligation, disposition, detail: clip(detail) });
  };
  const provenance = {
    requestId: resolved.requestId,
    specDigest: resolved.specDigest,
    resolvedDigest: digestOf(resolved),
    semanticConfigDigest: resolved.snapshot.semanticConfigDigest,
    catalogVersion: CATALOG_VERSION,
    registryVersion: REGISTRY_VERSION,
    registryEntry: resolved.registry.entryId,
    contractVersion: EVALUATION_CONTRACT_VERSION,
    run,
    policies: resolved.policies.map((p) => ({ entryId: p.entryId, policyClass: p.policyClass, document: p.document })),
  };
  const finish = (result: RequestConclusion['result'], blockers: readonly EvaluationBlocker[]): RequestConclusion => {
    for (const id of ['P1', 'P2', 'P3', 'P4', 'P5', 'P6', 'P7'] as const) if (!obligations.has(id)) record(id, 'not-applicable', 'not reached for this request');
    record('P8', 'not-applicable', 'normative conformance is assessed by the normative suite, not per request');
    const out = {
      schema: REQUEST_CONCLUSION_SCHEMA,
      result,
      // A policy may name any number of keys: a list of them is cut, never refused.
      blockers: blockers.slice(0, 256).map((b) => ({ ...b, message: clip(b.message) })),
      obligations: [...obligations.values()].sort((a, b) => (a.obligation < b.obligation ? -1 : 1)),
      conditions: conditionsOf(resolved, referencedAll),
      scope: scopeOf(entry),
      provenance,
    };
    const parsed = RequestConclusion.safeParse(out);
    if (!parsed.success) throw new Error(`internal: conclusion violates its contract: ${JSON.stringify(parsed.error.issues.slice(0, 3))}`);
    return parsed.data;
  };
  const error = (stage: 'input' | 'policy-validation' | 'evaluator' | 'operational', code: string, message: string): RequestConclusion =>
    finish({ kind: 'error', stage, code: clip(code).slice(0, 128), message: clip(message) }, []);
  const unknown = (blockers: readonly EvaluationBlocker[]): RequestConclusion => finish({ kind: 'conclusion', conclusion: 'UNKNOWN', denyBasis: null, decisive: [] }, blockers);

  // P3 and P4 from the coverage (recorded whatever the outcome).
  const scp = resolved.coverage.find((c) => c.policyClass === 'scp');
  if (scp !== undefined) record('P3', scp.applicability === 'unknown' ? 'blocks-conclusion' : 'satisfied', `SCP ${scp.applicability}: ${scp.applicabilityReason}`);
  const rcp = resolved.coverage.find((c) => c.policyClass === 'rcp');
  if (rcp !== undefined) {
    const provenanceProblem = rcp.reasons.some((r) => r.includes('(P4)'));
    record('P4', rcp.applicability === 'unknown' || provenanceProblem ? 'blocks-conclusion' : 'satisfied', `RCP ${rcp.applicability}, ${rcp.completeness}: ${rcp.applicabilityReason}${provenanceProblem ? '; provenance not established' : ''}`);
  }

  // Errors first: they are never decisions.
  if (resolved.inputErrors.length > 0) {
    const first = resolved.inputErrors[0];
    if (resolved.inputErrors.some((e) => e.code.startsWith('policy-document-'))) record('P6', 'error', 'a policy document was rejected at the M1 parsing boundary (invalid JSON or duplicate keys); raw digest retained');
    return error('input', first?.code ?? 'input-error', first?.message ?? 'input error');
  }
  record('P6', 'satisfied', 'every resolved document was accepted at the M1 parsing boundary; raw and canonical digests are in the provenance');
  if (input.preEvaluationError !== undefined) return error('input', input.preEvaluationError.code, input.preEvaluationError.message);
  const resolverBlockers = [...resolved.blockers];
  if (run === null) {
    return unknown(resolverBlockers.length > 0 ? resolverBlockers : [{ code: 'not-evaluated', message: 'the request was not evaluated', evidence: [] }]);
  }
  const obs = run.observation;
  switch (obs.kind) {
    case 'invalid-input':
      record('P5', 'error', `invalid: ${obs.issues.map((i) => `${i.policyName ?? 'request'} ${i.code}`).join('; ')}`);
      return error('policy-validation', obs.issues[0]?.code ?? 'invalid-input', obs.issues[0]?.message ?? 'invalid input');
    case 'unsupported':
      record('P5', 'blocks-conclusion', `valid but unsupported: ${obs.issues.map((i) => `${i.policyName ?? 'request'} ${i.code}`).join('; ')}`);
      return unknown([...resolverBlockers, ...obs.issues.slice(0, 16).map((i) => ({ code: `unsupported:${i.code}`.slice(0, 128), message: i.message, evidence: [i.policyName ?? 'request'] }))]);
    case 'evaluator-error':
      return error('evaluator', 'evaluator-error', obs.message);
    case 'operational-error':
      return error('operational', obs.code, obs.message);
    case 'evaluated':
      break;
  }
  record('P5', 'satisfied', 'every policy passed the class-specific grammar check');

  // Context: material keys and their classification.
  const byKey = new Map(resolved.context.entries.map((e) => [e.key.toLowerCase(), e]));
  const referenced = referencedConditionKeys(documents.values());

  const ignored = new Set(obs.ignoredContextKeys.map((k) => k.toLowerCase()));
  // P7 proof of irrelevance (M2b-R2): only a documented key-applicability rule establishing that the key is
  // absent from this request context; the same rule the context builder used. Never the prefix of the key.
  const documentedAbsent = (k: string): boolean => keyApplicability(k, resolved.registry.entryId, resolved.facts?.action ?? '').kind === 'absent';
  const proven = [...ignored].filter((k) => referenced.has(k) && documentedAbsent(k));
  const materialIgnored = [...ignored].filter((k) => referenced.has(k) && !documentedAbsent(k));
  const absentByProof = new Set(proven);
  if (ignored.size === 0) record('P7', 'satisfied', 'the evaluator ignored no context key');
  else if (materialIgnored.length === 0) {
    record('P7', 'satisfied', `ignored keys ${[...ignored].join(', ')}: referenced by no resolved policy, or documented absent from this request context (key applicability ${KEY_APPLICABILITY_VERSION})`);
  } else record('P7', 'blocks-conclusion', `ignored keys referenced by resolved policies without a documented applicability rule: ${materialIgnored.join(', ')}`);
  const nonConcrete = [...referenced.keys()].filter((k) => !concrete(byKey.get(k)) && !absentByProof.has(k));
  const p2 = p2Affected(resolved, documents);
  record('P2', p2.affected ? 'blocks-conclusion' : obs.decision === 'Allowed' || obs.decision === 'ImplicitlyDenied' ? 'satisfied' : 'not-applicable', p2.detail);

  const blockers: EvaluationBlocker[] = [...resolverBlockers];
  if (obs.residualConditions || obs.ignoredConditions || obs.ignoredRoleSessionName) {
    blockers.push({ code: 'strict-residual', message: 'the Strict evaluation reported residual or ignored conditions', evidence: [] });
  }

  // Attribution verification against the resolved policies (C7).
  const verify = (a: Attribution): Rec | null => {
    const policy = resolved.policies.find((p) => p.entryId === a.policyName && askedAs(p.policyClass) === a.policyClass);
    if (policy === undefined) return null;
    const statement = statementsOf(documents.get(policy.entryId))[a.statementIndex];
    if (statement === undefined) return null;
    const sid = typeof statement['Sid'] === 'string' ? statement['Sid'] : null;
    if (sid !== a.statementId) return null;
    const expected = obs.decision === 'Allowed' ? 'Allow' : 'Deny';
    return statement['Effect'] === expected ? statement : null;
  };

  if (obs.decision === 'ExplicitlyDenied') {
    const robust: Attribution[] = [];
    for (const a of obs.explicitDenials) {
      const statement = verify(a);
      if (statement === null) continue;
      if (loosely(statement).length > 0) continue;
      const keys = keysOfStatement(statement);
      if (keys.every((k) => (concrete(byKey.get(k)) && !ignored.has(k)) || absentByProof.has(k))) robust.push(a);
    }
    if (robust.length === 0) {
      blockers.push({ code: 'deny-not-robust', message: 'no verified explicit Deny statement has only concrete, non-ignored condition keys', evidence: obs.explicitDenials.map((a) => `${a.policyClass}:${a.policyName ?? ''}#${String(a.statementIndex)}`).slice(0, 64) });
      record('P1', 'blocks-conclusion', 'the explicit Deny depends on keys that are not concrete');
      return unknown(blockers);
    }
    record('P1', 'satisfied', 'Strict evaluation; the decisive Deny statements reference only concrete keys');
    if (blockers.length > 0) return unknown(blockers);
    return finish({ kind: 'conclusion', conclusion: 'DENY', denyBasis: 'robust-explicit-deny', decisive: robust }, []);
  }

  if (nonConcrete.length > 0) {
    blockers.push({ code: 'material-unknown-key', message: `referenced keys without a concrete value: ${nonConcrete.join(', ')}`, evidence: nonConcrete.slice(0, 64) });
    record('P1', 'blocks-conclusion', `material keys without a concrete value: ${nonConcrete.join(', ')}; partitioning is M4`);
  } else {
    record('P1', 'satisfied', 'Strict evaluation on concrete keys only; no Discovery result used');
  }
  const loose = [...new Set([...documents.values()].flatMap((d) => statementsOf(d).flatMap(loosely)))];
  if (loose.length > 0) blockers.push({ code: 'set-operator-missing', message: `multivalued keys tested without a set operator: ${loose.join(', ')}`.slice(0, EVALUATION_LIMITS.maxMessageLength), evidence: loose.slice(0, 64) });
  if (materialIgnored.length > 0) blockers.push({ code: 'ignored-context-key', message: `the evaluator ignored referenced keys: ${materialIgnored.join(', ')}`, evidence: materialIgnored.slice(0, 64) });
  if (p2.affected) blockers.push({ code: 'session-arn-grant', message: `P2: ${p2.detail}`, evidence: [] });

  const incomplete = (pred: (c: ResolvedRequest['coverage'][number]) => boolean): string[] =>
    resolved.coverage.filter(pred).filter((c) => !(c.applicability === 'not-applicable' || (c.applicability === 'applicable' && c.completeness === 'complete'))).map((c) => `${c.policyClass} (${c.applicability}, ${c.completeness})`);

  if (obs.decision === 'Allowed') {
    const dc = incomplete((c) => c.capability.deny || c.capability.filter);
    if (dc.length > 0) blockers.push({ code: 'deny-sources-incomplete', message: `deny-capable or filtering classes not complete: ${dc.join(', ')}`, evidence: [] });
    if (dc.some((c) => c.startsWith('identity-group '))) blockers.push({ code: 'inherited-deny-possible', message: 'a policy inherited from an IAM group of the user may deny; its groups and their policies are not completely known', evidence: [] });
    const unmodelledDeny = openSources(entry, resolved).filter((u) => u.capability.deny);
    if (unmodelledDeny.length > 0) blockers.push({ code: 'unmodelled-deny-source', message: `deny sources not modelled: ${unmodelledDeny.map((u) => u.name).join(', ')}`, evidence: [] });
    if (entry?.ownerDeclared === true && resolved.facts?.resource.objectOwner === undefined) blockers.push({ code: 'object-owner-not-declared', message: 'the account of the bucket can grant access to an object only when it owns the object, and the request does not declare it', evidence: [resolved.facts?.resource.arn ?? ''] });
    // The AWS managed RCP added by the evaluator is a filter pass, accepted only when the resolver verified it (P4: complete RCP coverage at its level).
    const rcpCoverage = resolved.coverage.find((c) => c.policyClass === 'rcp');
    const managedRcpPass = (g: Attribution): boolean =>
      g.policyClass === 'rcp' && g.policyName === EVALUATOR_MANAGED_RCP && g.statementIndex === 0 && rcpCoverage?.applicability === 'applicable' && rcpCoverage.completeness === 'complete' && resolved.orgLevels.rcp.some((l) => l.target === g.level);
    const filterPasses = obs.grants.filter(managedRcpPass);
    const grants = obs.grants.filter((g) => !managedRcpPass(g) && verify(g) !== null);
    if (grants.length === 0 || grants.length + filterPasses.length !== obs.grants.length) blockers.push({ code: 'grant-attribution-unverified', message: 'the Allow is not attributed to verified statements of resolved policies', evidence: [] });
    const action = resolved.facts?.action ?? '';
    if (isAddedPermission(action) && !inBoth(grants, resolved)) blockers.push({ code: 'permission-in-one-policy', message: `AWS asks for ${action} in a policy of the caller, within its boundary, and in the trust policy`, evidence: [] });
    const open = notPrincipalOpen(resolved, documents);
    if (open.length > 0) blockers.push({ code: 'notprincipal-not-established', message: 'a Deny with NotPrincipal does not name the account of the caller, or the caller may have a boundary: whether it denies the caller is not documented as certain', evidence: open.slice(0, 64) });
    for (const a of addedPermissions(action, resolved.context.entries)) {
      if (input.apart?.includes(a.permission) === true) continue;
      blockers.push({ code: 'additional-permission-not-modelled', message: `the request ${a.open ? 'may carry' : 'carries'} ${a.key} and needs ${a.permission} as well, which is not evaluated`.slice(0, EVALUATION_LIMITS.maxMessageLength), evidence: [a.key] });
    }
    if (blockers.length > 0) return unknown(blockers);
    return finish({ kind: 'conclusion', conclusion: 'ALLOW', denyBasis: null, decisive: grants }, []);
  }

  // ImplicitlyDenied.
  // L-F2 (pre-M4 R-1): a qualified attribution supports a deny basis only when the snapshot shows the class empty.
  const reporting: string[] = [];
  const uncertain: string[] = [];
  const inconsistent: string[] = [];
  for (const d of obs.implicitDenials) {
    const separator = d.indexOf(':');
    if (separator < 0) {
      reporting.push(d);
      continue;
    }
    const cls = d.slice(0, separator);
    const qualifier = d.slice(separator + 1);
    const coverage = resolved.coverage.find((c) => c.policyClass === cls);
    const resolvedCount = resolved.policies.filter((p) => askedAs(p.policyClass) === cls).length;
    if (qualifier !== 'no-policy') inconsistent.push(`${d} (qualifier not recognised)`);
    else if (coverage === undefined) inconsistent.push(`${d} (class not in the resolved coverage of this request)`);
    else if (resolvedCount > 0) inconsistent.push(`${d} (the snapshot resolved ${String(resolvedCount)} polic${resolvedCount === 1 ? 'y' : 'ies'} of the class)`);
    else if (coverage.applicability === 'applicable' && coverage.completeness === 'complete') reporting.push(cls);
    else if (coverage.applicability !== 'not-applicable') uncertain.push(cls);
  }
  if (inconsistent.length > 0) {
    blockers.push({
      code: 'evaluator-attribution-inconsistent',
      message: `L-F2: the evaluator's implicit-denial attribution does not match the resolved evidence: ${inconsistent.join('; ')}`.slice(0, EVALUATION_LIMITS.maxMessageLength),
      evidence: inconsistent.map((x) => x.split(' ')[0] ?? x).slice(0, 64),
    });
  }
  // A complete, applicable SCP or RCP class, or the policy of the endpoint, without an Allow denies whatever identity, group or resource policies grant.
  const completeFilters = resolved.coverage.filter((c) => (c.policyClass === 'scp' || c.policyClass === 'rcp' || c.policyClass === 'vpc-endpoint') && reporting.includes(c.policyClass) && c.applicability === 'applicable' && c.completeness === 'complete');
  if (completeFilters.length > 0 && blockers.length === 0) {
    return finish({ kind: 'conclusion', conclusion: 'DENY', denyBasis: 'implicit-deny-complete-filter', decisive: [] }, []);
  }
  const resourceGrantRequired = entry !== null && resolved.facts !== null && (entry.resourceGrantRequired === 'always' || !resolved.facts.sameAccount) && !openSources(entry, resolved).some((u) => u.capability.grant);
  const missingRequiredGrant = resolved.coverage.filter((c) => (c.policyClass === 'resource' || c.policyClass === 'trust') && reporting.includes(c.policyClass) && c.applicability === 'applicable' && c.completeness === 'complete');
  if (resourceGrantRequired && missingRequiredGrant.length > 0 && blockers.length === 0) {
    return finish({ kind: 'conclusion', conclusion: 'DENY', denyBasis: 'implicit-deny-required-resource-grant', decisive: [] }, []);
  }
  const ac = incomplete((c) => c.capability.grant);
  if (ac.length > 0) blockers.push({ code: 'grant-sources-incomplete', message: `allow-capable classes not complete: ${ac.join(', ')}`, evidence: [] });
  if (ac.some((c) => c.startsWith('identity-group '))) blockers.push({ code: 'inherited-grant-possible', message: 'a policy inherited from an IAM group of the user may grant; its groups and their policies are not completely known', evidence: [] });
  const unmodelledGrant = openSources(entry, resolved).filter((u) => u.capability.grant);
  if (unmodelledGrant.length > 0) blockers.push({ code: 'unmodelled-grant-source', message: `grant sources not modelled: ${unmodelledGrant.map((u) => u.name).join(', ')}`, evidence: [] });
  const reportingIncomplete = incomplete((c) => reporting.includes(c.policyClass) || uncertain.includes(c.policyClass));
  if (reportingIncomplete.length > 0) blockers.push({ code: 'denying-class-incomplete', message: `classes reporting the implicit denial are not complete: ${reportingIncomplete.join(', ')}`, evidence: [] });
  if (blockers.length > 0) return unknown(blockers);
  return finish({ kind: 'conclusion', conclusion: 'DENY', denyBasis: 'implicit-deny-complete-grant-sources', decisive: [] }, []);
}
