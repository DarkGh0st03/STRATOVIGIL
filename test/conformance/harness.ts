// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M2a test-only conformance harness for @actsecurity/iam-simulate@0.1.214.
 *
 * This is NOT the production evaluator adapter. It implements the mapping,
 * outcome and grading rules frozen in docs/phase-08/m2a/CONFORMANCE_VECTORS.md
 * (sections 2 to 4), so that the evaluator can be checked against the frozen,
 * documentation-derived vectors. Nothing here decides an expected outcome.
 */
import {
  getDenialReasons,
  getGrantReasons,
  runSimulation,
  type DiscoveryContextKeyConstraint,
  type RunSimulationResults,
  type Simulation,
  type SimulationOptions,
} from '@actsecurity/iam-simulate';
import type { Decision, DenyKind, NamedPolicy, PolicyClass, Vector } from './vectors.js';

/** Placeholder for a key that is known to be present with an unknown value (frozen rule, section 2). */
export const UNKNOWN_VALUE_PLACEHOLDER = 'stratovigil-unknown-value';

export type Mode = 'Strict' | 'Discovery';

/**
 * Mapping versions (CONFORMANCE_VECTORS.md):
 * - 'frozen': section 2 exactly as frozen;
 * - 'A1': amendment A1, recorded after the first run. The evaluator adds the AWS-managed
 *   RCPFullAWSAccess at every level itself and validates every supplied RCP as a customer
 *   RCP (Deny only, no Action "*"), so the vectors' explicit RCPFullAWSAccess entries are
 *   not passed. Expected outcomes are unchanged.
 */
export type MappingVersion = 'frozen' | 'A1';
export const CURRENT_MAPPING: MappingVersion = 'A1';
export const MANAGED_RCP_NAME = 'RCPFullAWSAccess';

export interface Outcome {
  readonly decision: Decision;
  readonly denyKind?: DenyKind;
  readonly detail: string;
}

export type Status = 'PASS' | 'MISMATCH' | 'FAIL' | 'UNSUPPORTED' | 'ERROR';
export type AttributionStatus = 'PASS' | 'FAIL' | 'NOT_REPORTED' | 'NOT_APPLICABLE';

export interface VectorResult {
  readonly id: string;
  readonly mapping: MappingVersion;
  readonly mode: Mode | null;
  readonly expected: Vector['expected'];
  readonly actual: Outcome;
  readonly status: Status;
  readonly reasons: readonly string[];
  readonly ignoredContextKeys: readonly string[];
  readonly attribution: AttributionStatus;
  readonly attributionDetail: string;
  readonly residual: AttributionStatus;
  readonly scored: boolean;
  readonly raw: unknown;
  readonly simulation: unknown;
  readonly options: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Condition keys referenced by a policy document, from the harness's own scan of Condition blocks. */
export function referencedConditionKeys(document: unknown): Set<string> {
  const keys = new Set<string>();
  if (!isRecord(document)) return keys;
  const statements = document['Statement'];
  const list: unknown[] = Array.isArray(statements) ? statements : [statements];
  for (const statement of list) {
    if (!isRecord(statement)) continue;
    const condition = statement['Condition'];
    if (!isRecord(condition)) continue;
    for (const block of Object.values(condition)) {
      if (!isRecord(block)) continue;
      for (const key of Object.keys(block)) keys.add(key.toLowerCase());
    }
  }
  return keys;
}

function documentOf(policy: NamedPolicy): unknown {
  return policy.documentRaw === undefined ? policy.document : (JSON.parse(policy.documentRaw) as unknown);
}

function allDocuments(vector: Vector): unknown[] {
  const p = vector.policies;
  const docs: unknown[] = p.identity.map(documentOf);
  if (p.resource !== undefined) docs.push(p.resource);
  if (p.session !== undefined) docs.push(p.session);
  for (const pb of p.permissionsBoundary ?? []) docs.push(documentOf(pb));
  for (const e of p.vpcEndpoint ?? []) docs.push(documentOf(e));
  for (const level of [...(p.scp ?? []), ...(p.rcp ?? [])]) for (const x of level.policies) docs.push(documentOf(x));
  return docs;
}

/** Keys referenced by any policy but not declared in the vector context (must be empty). */
export function undeclaredKeys(vector: Vector): string[] {
  const declared = new Set(Object.keys(vector.request.context).map((k) => k.toLowerCase()));
  const missing = new Set<string>();
  for (const doc of allDocuments(vector)) {
    for (const key of referencedConditionKeys(doc)) if (!declared.has(key)) missing.add(key);
  }
  return [...missing].sort();
}

export function modeFor(vector: Vector): Mode {
  const states = Object.values(vector.request.context).map((c) => c.state);
  const needsKnowledge = states.some((s) => s === 'unknown' || s === 'present-value-unknown');
  return needsKnowledge || vector.request.knowledgeAware === true ? 'Discovery' : 'Strict';
}

/** Frozen mapping (section 2): vector to simulation input and options. */
export function toSimulation(
  vector: Vector,
  mapping: MappingVersion = CURRENT_MAPPING,
): { simulation: Simulation; options: Partial<SimulationOptions>; mode: Mode } {
  const contextVariables: Record<string, string | string[]> = {};
  const constraints: DiscoveryContextKeyConstraint[] = [];
  for (const [key, c] of Object.entries(vector.request.context)) {
    switch (c.state) {
      case 'present':
        contextVariables[key] = typeof c.value === 'string' ? c.value : [...c.value];
        constraints.push({ keyName: key, presenceIsKnown: true, valueIsKnown: true });
        break;
      case 'absent':
        constraints.push({ keyName: key, presenceIsKnown: true, valueIsKnown: true });
        break;
      case 'unknown':
        constraints.push({ keyName: key, presenceIsKnown: false, valueIsKnown: false });
        break;
      case 'present-value-unknown':
        contextVariables[key] = UNKNOWN_VALUE_PLACEHOLDER;
        constraints.push({ keyName: key, presenceIsKnown: true, valueIsKnown: false });
        break;
    }
  }
  const p = vector.policies;
  const named = (x: NamedPolicy): { name: string; policy: unknown } => ({ name: x.name, policy: documentOf(x) });
  const org = (levels: Vector['policies']['scp'], dropManagedRcp: boolean) =>
    (levels ?? []).map((l) => ({
      orgIdentifier: l.level,
      policies: l.policies.filter((x) => !(dropManagedRcp && x.name === MANAGED_RCP_NAME)).map(named),
    }));
  const simulation: Simulation = {
    request: {
      principal: vector.request.principal,
      action: vector.request.action,
      resource: { resource: vector.request.resource, accountId: vector.request.resourceAccount },
      contextVariables,
    },
    identityPolicies: p.identity.map(named),
    serviceControlPolicies: org(p.scp, false),
    resourceControlPolicies: org(p.rcp, mapping === 'A1'),
  };
  if (p.resource !== undefined) simulation.resourcePolicy = p.resource;
  if (p.session !== undefined) simulation.sessionPolicy = p.session;
  if (p.permissionsBoundary !== undefined) simulation.permissionBoundaryPolicies = p.permissionsBoundary.map(named);
  if (p.vpcEndpoint !== undefined) simulation.vpcEndpointPolicies = p.vpcEndpoint.map(named);
  const mode = modeFor(vector);
  const options: Partial<SimulationOptions> =
    mode === 'Strict'
      ? { simulationMode: 'Strict' }
      : { simulationMode: 'Discovery', discoveryContextKeyConstraints: constraints };
  return { simulation, options, mode };
}

function hasIgnoredConditions(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return Object.values(value).some(
    (side) => isRecord(side) && Object.values(side).some((list) => Array.isArray(list) && list.length > 0),
  );
}

/** Frozen outcome mapping (section 3). */
export function mapOutcome(result: RunSimulationResults, mode: Mode): Outcome {
  if (result.resultType === 'error') return { decision: 'Error', detail: result.errors.message };
  if (result.resultType === 'wildcard') return { decision: 'Error', detail: 'unexpected wildcard expansion' };
  const analysis = result.result.analysis;
  switch (analysis.result) {
    case 'ExplicitlyDenied':
      return { decision: 'Deny', denyKind: 'explicit', detail: 'ExplicitlyDenied' };
    case 'ImplicitlyDenied':
      return { decision: 'Deny', denyKind: 'implicit', detail: 'ImplicitlyDenied' };
    case 'Allowed': {
      if (mode === 'Strict') return { decision: 'Allow', detail: 'Allowed' };
      const conditional = analysis.conditions !== undefined && analysis.conditions.conditionType !== 'always';
      if (conditional || hasIgnoredConditions(analysis.ignoredConditions) || analysis.ignoredRoleSessionName === true) {
        return { decision: 'Unknown', detail: 'Allowed (Discovery) with conditions or ignored conditions' };
      }
      return { decision: 'Allow', detail: 'Allowed (Discovery) unconditionally' };
    }
  }
}

const UNSUPPORTED_PATTERN = /unsupported|not supported/i;

/** Frozen grading (section 4). */
export function grade(
  expected: Vector['expected'],
  actual: Outcome,
  ignoredContextKeys: readonly string[],
): { status: Status; reasons: string[] } {
  const reasons: string[] = [];
  if (expected.decision !== actual.decision) {
    if (actual.decision === 'Error' && expected.decision !== 'Error' && UNSUPPORTED_PATTERN.test(actual.detail)) {
      return { status: 'UNSUPPORTED', reasons: [`evaluator reports unsupported: ${actual.detail}`] };
    }
    return { status: 'FAIL', reasons: [`expected ${expected.decision}, got ${actual.decision} (${actual.detail})`] };
  }
  if (expected.denyKind !== undefined && expected.denyKind !== actual.denyKind) {
    reasons.push(`expected ${expected.denyKind} deny, got ${String(actual.denyKind)}`);
  }
  const ignored = new Set(ignoredContextKeys.map((k) => k.toLowerCase()));
  for (const key of expected.mustReportIgnoredKeys ?? []) {
    if (!ignored.has(key.toLowerCase())) reasons.push(`ignored key ${key} not reported`);
  }
  return { status: reasons.length === 0 ? 'PASS' : 'MISMATCH', reasons };
}

const DENIAL_TYPE: Partial<Record<PolicyClass, string>> = {
  identity: 'identity',
  resource: 'resource',
  permissionsBoundary: 'pb',
  scp: 'scp',
  rcp: 'rcp',
  vpcEndpoint: 'vpce',
};

/** Attribution check (C7), graded only on vectors with `decisive`. */
export function gradeAttribution(
  expected: Vector['expected'],
  result: RunSimulationResults,
): { status: AttributionStatus; detail: string } {
  if (expected.decisive === undefined) return { status: 'NOT_APPLICABLE', detail: '' };
  if (result.resultType !== 'single') return { status: 'NOT_REPORTED', detail: `resultType ${result.resultType}` };
  const analysis = result.result.analysis;
  const reported: { type: string; sid: string | undefined }[] =
    expected.decision === 'Allow'
      ? getGrantReasons(analysis).map((g) => ({ type: g.policyType, sid: g.statementId }))
      : getDenialReasons(analysis).flatMap((d) =>
          d.denialType === 'Explicit' ? [{ type: d.policyType, sid: d.statementId }] : [],
        );
  if (reported.length === 0) return { status: 'NOT_REPORTED', detail: 'no reasons reported' };
  const text = reported.map((r) => `${r.type}:${r.sid ?? '(no sid)'}`).join(', ');
  const ok = expected.decisive.every((d) =>
    reported.some((r) => r.type === DENIAL_TYPE[d.policyClass] && r.sid === d.sid),
  );
  return { status: ok ? 'PASS' : 'FAIL', detail: text };
}

/** Residual check (C8), graded only on vectors with `residual`. */
export function gradeResidual(expected: Vector['expected'], result: RunSimulationResults): AttributionStatus {
  const want = expected.residual;
  if (want === undefined) return 'NOT_APPLICABLE';
  if (result.resultType !== 'single') return 'NOT_REPORTED';
  const conditions = result.result.analysis.conditions;
  if (conditions === undefined) return 'NOT_REPORTED';
  const leaves: { op: string; key: string; values: string[] }[] = [];
  const walk = (node: unknown): void => {
    if (!isRecord(node)) return;
    if (node['conditionType'] === 'condition') {
      leaves.push({ op: String(node['op']), key: String(node['key']), values: (node['values'] as string[] | undefined) ?? [] });
    }
    const children = node['conditions'];
    if (Array.isArray(children)) for (const child of children) walk(child);
  };
  walk(conditions);
  const match = leaves.some(
    (l) =>
      l.op.toLowerCase() === want.operator.toLowerCase() &&
      l.key.toLowerCase() === want.key.toLowerCase() &&
      l.values.length === want.values.length &&
      want.values.every((v) => l.values.includes(v)),
  );
  return match ? 'PASS' : 'FAIL';
}

/** JSON-safe copy of an evaluator result (drops functions, breaks cycles). */
export function toPlain(value: unknown): unknown {
  const seen = new WeakSet();
  return JSON.parse(
    JSON.stringify(value, (_key, v: unknown) => {
      if (typeof v === 'function') return undefined;
      if (typeof v === 'object' && v !== null) {
        if (seen.has(v)) return '[circular]';
        seen.add(v);
      }
      return v;
    }),
  ) as unknown;
}

export async function runVector(vector: Vector, mapping: MappingVersion = CURRENT_MAPPING): Promise<VectorResult> {
  const scored = vector.mandatory && vector.oracleStrength !== 'ambiguous';
  const missing = undeclaredKeys(vector);
  if (missing.length > 0) {
    return {
      id: vector.id,
      mapping,
      mode: null,
      expected: vector.expected,
      actual: { decision: 'Error', detail: 'harness: undeclared condition keys' },
      status: 'ERROR',
      reasons: [`undeclared condition keys: ${missing.join(', ')}`],
      ignoredContextKeys: [],
      attribution: 'NOT_APPLICABLE',
      attributionDetail: '',
      residual: 'NOT_APPLICABLE',
      scored,
      raw: null,
      simulation: null,
      options: null,
    };
  }
  const { simulation, options, mode } = toSimulation(vector, mapping);
  let result: RunSimulationResults;
  try {
    result = await runSimulation(simulation, options);
  } catch (error) {
    const actual: Outcome = { decision: 'Error', detail: `exception: ${error instanceof Error ? error.message : String(error)}` };
    const graded = grade(vector.expected, actual, []);
    return {
      id: vector.id,
      mapping,
      mode,
      expected: vector.expected,
      actual,
      status: graded.status,
      reasons: graded.reasons,
      ignoredContextKeys: [],
      attribution: 'NOT_APPLICABLE',
      attributionDetail: '',
      residual: 'NOT_APPLICABLE',
      scored,
      raw: { exception: actual.detail },
      simulation: toPlain(simulation),
      options: toPlain(options),
    };
  }
  const actual = mapOutcome(result, mode);
  const ignoredContextKeys = result.resultType === 'single' ? (result.result.ignoredContextKeys ?? []) : [];
  const graded = grade(vector.expected, actual, ignoredContextKeys);
  const attribution = gradeAttribution(vector.expected, result);
  return {
    id: vector.id,
    mapping,
    mode,
    expected: vector.expected,
    actual,
    status: graded.status,
    reasons: graded.reasons,
    ignoredContextKeys,
    attribution: attribution.status,
    attributionDetail: attribution.detail,
    residual: gradeResidual(vector.expected, result),
    scored,
    raw: toPlain(result),
    simulation: toPlain(simulation),
    options: toPlain(options),
  };
}
