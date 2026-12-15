// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Mapping between the evaluator call contract and the pinned evaluator
 * (`@actsecurity/iam-simulate` 0.1.214), in both directions. Runs inside the
 * worker. Strict mode only (P1): Discovery is never used, so an unknown key
 * is never explored by the evaluator; keys absent from the call are absent.
 *
 * Unlike the M2a test harness, RCPs are never dropped by name: the call
 * contains only customer RCPs (the resolver recognised the AWS managed RCP by
 * provenance and content), and every one of them is passed (P4).
 */
import { getDenialReasons, getGrantReasons, runSimulation, type RequestAnalysis, type RunSimulationResults, type Simulation } from '@actsecurity/iam-simulate';
import type { Attribution, EvaluatorCall, EvaluatorObservation, PolicyClass, ValidationIssue } from '../../domain/index.js';
import { EVALUATION_LIMITS, EVALUATOR_MANAGED_RCP } from '../../domain/index.js';

export function toSimulation(call: EvaluatorCall): Simulation {
  const contextVariables: Record<string, string | string[]> = {};
  for (const entry of call.request.context) contextVariables[entry.key] = typeof entry.value === 'string' ? entry.value : [...entry.value];
  const named = (p: { name: string; document: unknown }): { name: string; policy: unknown } => ({ name: p.name, policy: p.document });
  const simulation: Simulation = {
    request: {
      principal: call.request.principal,
      action: call.request.action,
      resource: { resource: call.request.resource, accountId: call.request.resourceAccount },
      contextVariables,
    },
    identityPolicies: call.policies.identity.map(named),
    serviceControlPolicies: call.policies.scp.map((l) => ({ orgIdentifier: l.level, policies: l.policies.map(named) })),
    resourceControlPolicies: call.policies.rcp.map((l) => ({ orgIdentifier: l.level, policies: l.policies.map(named) })),
  };
  if (call.policies.resource !== null) simulation.resourcePolicy = call.policies.resource.policy.document;
  if (call.policies.session !== null) simulation.sessionPolicy = call.policies.session.document;
  if (call.policies.permissionsBoundary.length > 0) simulation.permissionBoundaryPolicies = call.policies.permissionsBoundary.map(named);
  if (call.policies.vpcEndpoint.length > 0) simulation.vpcEndpointPolicies = call.policies.vpcEndpoint.map(named);
  return simulation;
}

const clip = (text: string, max: number = EVALUATION_LIMITS.maxMessageLength): string => (text.length <= max ? text : `${text.slice(0, max - 3)}...`);

function classOf(policyType: string, resourceClass: 'resource' | 'trust'): PolicyClass | null {
  switch (policyType) {
    case 'identity':
      return 'identity';
    case 'resource':
      return resourceClass;
    case 'pb':
      return 'permissions-boundary';
    case 'vpce':
      return 'vpc-endpoint';
    case 'scp':
      return 'scp';
    case 'rcp':
      return 'rcp';
    default:
      return null;
  }
}

type Rec = Record<string, unknown>;
const isRecord = (v: unknown): v is Rec => typeof v === 'object' && v !== null && !Array.isArray(v);

function hasIgnoredConditions(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return Object.values(value).some((side) => isRecord(side) && Object.values(side).some((list) => Array.isArray(list) && list.length > 0));
}

/** Statement attribution: the evaluator reports 1-based statement indexes; the contract uses 0-based indexes. */
function attribution(policyClass: PolicyClass, policyName: string | undefined, level: string | undefined, statementId: string | undefined, statementIndex: number): Attribution | null {
  const index = statementIndex - 1;
  if (!Number.isInteger(index) || index < 0 || index >= EVALUATION_LIMITS.maxStatementsPerPolicy) return null;
  return { policyClass, policyName: policyName === undefined ? null : clip(policyName, 256), level: level === undefined ? null : clip(level, 256), statementId: statementId === undefined ? null : clip(statementId, 256), statementIndex: index };
}

interface SessionStatement {
  readonly policyId?: string;
  readonly statement: { sid(): string | undefined; index(): number };
}

/** Session-policy denials are not reported by getDenialReasons; they are read from the session analysis. */
/** How the evaluator names the AWS managed RCP it adds at every RCP level of the call. */
const EVALUATOR_RCP_FULL_ARN = 'arn:aws:organizations::aws:policy/resource_control_policy/p-RCPFullAWSAccess';

function sessionDenials(analysis: RequestAnalysis, sessionName: string | undefined): { explicit: Attribution[]; implicit: boolean; malformed: boolean } {
  const session = analysis.sessionAnalysis as unknown;
  if (!isRecord(session)) return { explicit: [], implicit: false, malformed: false };
  const result = session['result'];
  if (result === 'ImplicitlyDenied') return { explicit: [], implicit: analysis.result === 'ImplicitlyDenied', malformed: false };
  if (result !== 'ExplicitlyDenied') return { explicit: [], implicit: false, malformed: false };
  const statements = session['denyStatements'];
  if (!Array.isArray(statements)) return { explicit: [], implicit: false, malformed: true };
  const explicit: Attribution[] = [];
  let malformed = false;
  for (const s of statements as SessionStatement[]) {
    // The evaluator names the session policy itself; the contract uses the call's policy name.
    const a = sessionName === undefined ? null : attribution('session', sessionName, undefined, s.statement.sid(), s.statement.index());
    if (a === null) malformed = true;
    else explicit.push(a);
  }
  return { explicit, implicit: false, malformed };
}

function errorIssues(result: Extract<RunSimulationResults, { resultType: 'error' }>): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  const e = result.errors;
  const push = (policyClass: PolicyClass | null, policyName: string | null, list: unknown): void => {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      if (issues.length >= EVALUATION_LIMITS.maxIssues) return;
      const message = isRecord(item) && typeof item['message'] === 'string' ? item['message'] : typeof item === 'string' ? item : JSON.stringify(item);
      const path = isRecord(item) && typeof item['path'] === 'string' ? clip(item['path'], 512) : null;
      issues.push({ code: 'evaluator-validation', policyClass, policyName: policyName === null ? null : clip(policyName, 256), path, message: clip(message) });
    }
  };
  const perPolicy = (policyClass: PolicyClass, record: Record<string, unknown> | undefined): void => {
    for (const [name, list] of Object.entries(record ?? {})) push(policyClass, name, list);
  };
  push('session', 'session', e.sessionPolicyErrors);
  perPolicy('identity', e.identityPolicyErrors);
  perPolicy('scp', e.serviceControlPolicyErrors);
  perPolicy('rcp', e.resourceControlPolicyErrors);
  perPolicy('permissions-boundary', e.permissionBoundaryErrors);
  push('resource', null, e.resourcePolicyErrors);
  perPolicy('vpc-endpoint', e.vpcEndpointErrors);
  push(null, null, e.anonymousRequestErrors);
  if (issues.length === 0) issues.push({ code: 'evaluator-rejected', policyClass: null, policyName: null, path: null, message: clip(e.message) });
  return issues;
}

/** Maps the evaluator result to the observation contract. Never a conclusion. */
export function toObservation(call: EvaluatorCall, result: RunSimulationResults): EvaluatorObservation {
  if (result.resultType === 'error') return { kind: 'invalid-input', issues: errorIssues(result) };
  if (result.resultType === 'wildcard') return { kind: 'evaluator-error', message: 'unexpected wildcard resource expansion for a concrete request' };
  const analysis = result.result.analysis;
  const resourceClass = call.policies.resource?.policyClass ?? 'resource';
  const grants: Attribution[] = [];
  const explicitDenials: Attribution[] = [];
  const implicit = new Set<string>();
  let malformed = false;
  for (const g of getGrantReasons(analysis)) {
    const policyClass = classOf(g.policyType, resourceClass);
    if (policyClass === null) {
      malformed = true;
      continue;
    }
    const name = g.policyType === 'resource' ? call.policies.resource?.policy.name : g.policyType === 'rcp' && g.policyIdentifier === EVALUATOR_RCP_FULL_ARN ? EVALUATOR_MANAGED_RCP : g.policyIdentifier;
    const level = g.policyType === 'scp' || g.policyType === 'rcp' ? g.orgIdentifier : undefined;
    const a = attribution(policyClass, name, level, g.statementId, g.statementIndex);
    if (a === null) malformed = true;
    else grants.push(a);
  }
  for (const d of getDenialReasons(analysis)) {
    const policyClass = classOf(d.policyType, resourceClass);
    if (policyClass === null) {
      malformed = true;
      continue;
    }
    if (d.denialType === 'Explicit') {
      const name = d.policyType === 'resource' ? call.policies.resource?.policy.name : d.policyIdentifier;
      const a = attribution(policyClass, name, undefined, d.statementId, d.statementIndex);
      if (a === null) malformed = true;
      else explicitDenials.push(a);
    } else if (d.denialType === 'Implicit') {
      implicit.add(policyClass);
    } else {
      implicit.add(`${policyClass}:no-policy`);
    }
  }
  const session = sessionDenials(analysis, call.policies.session?.name);
  explicitDenials.push(...session.explicit);
  if (session.implicit) implicit.add('session');
  if (session.malformed) malformed = true;
  if (malformed) return { kind: 'evaluator-error', message: 'evaluator attribution could not be mapped to the contract' };
  const ignored = result.result.ignoredContextKeys ?? [];
  return {
    kind: 'evaluated',
    decision: analysis.result,
    sameAccount: analysis.sameAccount,
    ignoredContextKeys: ignored.slice(0, EVALUATION_LIMITS.maxIgnoredKeys + 1).map((k) => clip(k, EVALUATION_LIMITS.maxContextKeyLength)),
    grants: grants.slice(0, EVALUATION_LIMITS.maxAttributions + 1),
    explicitDenials: explicitDenials.slice(0, EVALUATION_LIMITS.maxAttributions + 1),
    implicitDenials: [...implicit].sort(),
    residualConditions: analysis.conditions !== undefined && analysis.conditions.conditionType !== 'always',
    ignoredConditions: hasIgnoredConditions(analysis.ignoredConditions),
    ignoredRoleSessionName: analysis.ignoredRoleSessionName === true,
  };
}

/** One Strict evaluation; exceptions become an evaluator-error observation (never a decision). */
export async function evaluateStrict(call: EvaluatorCall): Promise<EvaluatorObservation> {
  try {
    const result = await runSimulation(toSimulation(call), { simulationMode: 'Strict' });
    return toObservation(call, result);
  } catch (error) {
    return { kind: 'evaluator-error', message: clip(error instanceof Error ? `${error.name}: ${error.message}` : 'non-error exception') };
  }
}
