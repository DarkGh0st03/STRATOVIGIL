// SPDX-License-Identifier: AGPL-3.0-or-later
/** M2b.1: the versioned evaluation contracts validate shape, bounds and the D/A/V/U and conclusion rules. */
import { describe, expect, it } from 'vitest';
import {
  ContextEntry,
  EVALUATION_CONTRACT_VERSION,
  EVALUATION_LIMITS,
  EvaluatorCall,
  EvaluatorObservation,
  EvaluatorRun,
  RequestConclusion,
  RequestContext,
  RequestSpec,
} from '../../src/domain/index.js';

const DIGEST = 'a'.repeat(64);

const run = {
  schema: 'stratovigil.evaluator-observation/v0.1',
  evaluator: { name: '@actsecurity/iam-simulate', version: '0.1.214' },
  adapter: { name: 'stratovigil-iam-adapter', version: '0.1.0' },
  mode: 'Strict',
  callDigest: DIGEST,
  observation: {
    kind: 'evaluated',
    decision: 'Allowed',
    sameAccount: true,
    ignoredContextKeys: [],
    grants: [{ policyClass: 'identity', policyName: 'p', level: null, statementId: 'S', statementIndex: 0 }],
    explicitDenials: [],
    implicitDenials: [],
    residualConditions: false,
    ignoredConditions: false,
    ignoredRoleSessionName: false,
  },
} as const;

const provenance = {
  requestId: 'r1',
  specDigest: DIGEST,
  resolvedDigest: DIGEST,
  semanticConfigDigest: DIGEST,
  catalogVersion: '0.1.0',
  registryVersion: '0.1.0',
  registryEntry: 'sqs-queue',
  contractVersion: EVALUATION_CONTRACT_VERSION,
  run,
  policies: [],
};

const unconditional = { conditional: false, assumptions: [], attackerChoices: [] };
const scope = { kind: 'iam-authorization', statement: 's', limitations: [] };
const conclusion = (result: unknown, blockers: unknown[] = [], prov: unknown = provenance, conditions: unknown = unconditional): unknown => ({
  schema: 'stratovigil.request-conclusion/v0.2',
  result,
  blockers,
  obligations: [],
  conditions,
  scope,
  provenance: prov,
});
const blocker = { code: 'x', message: 'm', evidence: [] };

describe('context entries (MC2/MC3, FR13)', () => {
  it('accepts the four value states with matching justifications', () => {
    const ok = [
      { key: 'aws:PrincipalAccount', value: { state: 'present', value: '111111111111' }, classification: 'D', justification: { kind: 'evidence', refs: ['o1'], rule: 'r' } },
      { key: 'aws:PrincipalOrgID', value: { state: 'known-absent' }, classification: 'D', justification: { kind: 'known-absent', refs: ['o2'], rule: 'r' } },
      { key: 'sts:RoleSessionName', value: { state: 'present', value: 'x' }, classification: 'A', justification: { kind: 'attacker-choice', variable: 'session-name', rule: 'assume-role/role-session-name' } },
      { key: 'aws:SourceIp', value: { state: 'unknown-presence' }, classification: 'V', justification: { kind: 'environment', variable: 'source-ip', scope: 'per-request' } },
      { key: 'aws:PrincipalTag/team', value: { state: 'present-unknown-value' }, classification: 'U', justification: { kind: 'blocker', reason: 'tags not evidenced' } },
      { key: 'aws:MultiValue', value: { state: 'present', value: [] }, classification: 'D', justification: { kind: 'declared-assumption', assumptionId: 'a1' } },
    ];
    for (const entry of ok) expect(ContextEntry.safeParse(entry).success, entry.key).toBe(true);
  });

  it.each([
    ['U with a concrete value', { value: { state: 'present', value: 'x' }, classification: 'U', justification: { kind: 'blocker', reason: 'r' } }],
    ['U with a known absence', { value: { state: 'known-absent' }, classification: 'U', justification: { kind: 'blocker', reason: 'r' } }],
    ['D justified by an attacker choice', { value: { state: 'present', value: 'x' }, classification: 'D', justification: { kind: 'attacker-choice', variable: 'v', rule: 'r' } }],
    ['A without the catalog rule that admits it (M2b-R3)', { value: { state: 'present', value: 'x' }, classification: 'A', justification: { kind: 'attacker-choice', variable: 'v' } }],
    ['A justified by evidence', { value: { state: 'present', value: 'x' }, classification: 'A', justification: { kind: 'evidence', refs: ['o'], rule: 'r' } }],
    ['V justified by an assumption', { value: { state: 'present', value: 'x' }, classification: 'V', justification: { kind: 'declared-assumption', assumptionId: 'a' } }],
    ['a known-absent justification with a present value', { value: { state: 'present', value: 'x' }, classification: 'D', justification: { kind: 'known-absent', refs: ['o'], rule: 'r' } }],
    ['an unjustified value', { value: { state: 'present', value: 'x' }, classification: 'D' }],
  ])('refuses %s', (_name, partial) => {
    expect(ContextEntry.safeParse({ key: 'k:k', ...partial }).success).toBe(false);
  });

  it('refuses case-insensitive duplicate keys and oversized contexts', () => {
    const e = (key: string): unknown => ({ key, value: { state: 'unknown-presence' }, classification: 'U', justification: { kind: 'blocker', reason: 'r' } });
    expect(RequestContext.safeParse({ entries: [e('aws:SourceIp'), e('aws:sourceip')] }).success).toBe(false);
    expect(RequestContext.safeParse({ entries: Array.from({ length: EVALUATION_LIMITS.maxContextEntries + 1 }, (_, i) => e(`k:${String(i)}`)) }).success).toBe(false);
  });
});

describe('request specification', () => {
  const spec = {
    schema: 'stratovigil.request-spec/v0.1',
    requestId: 'r1',
    principalArn: 'arn:aws:iam::111111111111:role/app',
    action: 'sqs:SendMessage',
    resourceArn: 'arn:aws:sqs:us-east-1:111111111111:orders',
    resourceAccountId: '111111111111',
    sessionPolicy: { state: 'unknown' },
    network: { state: 'unknown' },
    declaredContext: [],
  };
  it('accepts a minimal spec and keeps unknown as the default for session policy and network', () => {
    expect(RequestSpec.safeParse(spec).success).toBe(true);
  });
  it('refuses a declared context value claimed as evidence, and unknown members', () => {
    expect(RequestSpec.safeParse({ ...spec, declaredContext: [{ key: 'aws:PrincipalOrgID', value: { state: 'present', value: 'o-x' }, justification: { kind: 'evidence', refs: ['o'], rule: 'r' } }] }).success).toBe(false);
    expect(RequestSpec.safeParse({ ...spec, completeness: 'complete' }).success).toBe(false);
    expect(RequestSpec.safeParse({ ...spec, action: 'sqs:*' }).success).toBe(false);
  });
});

describe('evaluator call and observation (both directions)', () => {
  const call = {
    schema: 'stratovigil.evaluator-call/v0.1',
    mode: 'Strict',
    request: { principal: 'arn:aws:iam::111111111111:user/a', action: 'sqs:SendMessage', resource: 'arn:aws:sqs:us-east-1:111111111111:q', resourceAccount: '111111111111', context: [] },
    policies: { identity: [], resource: null, permissionsBoundary: [], session: null, scp: [], rcp: [], vpcEndpoint: [] },
  };
  it('accepts a Strict call and refuses Discovery or an unknown member', () => {
    expect(EvaluatorCall.safeParse(call).success).toBe(true);
    expect(EvaluatorCall.safeParse({ ...call, mode: 'Discovery' }).success).toBe(false);
    expect(EvaluatorCall.safeParse({ ...call, options: {} }).success).toBe(false);
    expect(EvaluatorCall.safeParse({ ...call, policies: { ...call.policies, permissionsBoundary: [{ name: 'a', document: {} }, { name: 'b', document: {} }] } }).success).toBe(false);
  });
  it('accepts a valid run and refuses unknown kinds, empty issue lists and oversized lists', () => {
    expect(EvaluatorRun.safeParse(run).success).toBe(true);
    expect(EvaluatorObservation.safeParse({ kind: 'decision', decision: 'Allowed' }).success).toBe(false);
    expect(EvaluatorObservation.safeParse({ kind: 'invalid-input', issues: [] }).success).toBe(false);
    expect(
      EvaluatorObservation.safeParse({ ...run.observation, ignoredContextKeys: Array.from({ length: EVALUATION_LIMITS.maxIgnoredKeys + 1 }, () => 'k') }).success,
    ).toBe(false);
    expect(EvaluatorObservation.safeParse({ kind: 'operational-error', code: 'timeout', message: 'x'.repeat(EVALUATION_LIMITS.maxMessageLength + 1) }).success).toBe(false);
  });
});

describe('request conclusions are distinct from evaluator observations', () => {
  it('accepts ALLOW without blockers, DENY with a basis, UNKNOWN with blockers and a separate ERROR', () => {
    expect(RequestConclusion.safeParse(conclusion({ kind: 'conclusion', conclusion: 'ALLOW', denyBasis: null, decisive: [] })).success).toBe(true);
    expect(RequestConclusion.safeParse(conclusion({ kind: 'conclusion', conclusion: 'DENY', denyBasis: 'robust-explicit-deny', decisive: [] })).success).toBe(true);
    expect(RequestConclusion.safeParse(conclusion({ kind: 'conclusion', conclusion: 'DENY', denyBasis: 'implicit-deny-complete-filter', decisive: [] })).success).toBe(true);
    const bound = { conditional: true, assumptions: [{ assumptionId: 'no-endpoint', subject: 'policy class vpc-endpoint' }], attackerChoices: [] };
    expect(RequestConclusion.safeParse(conclusion({ kind: 'conclusion', conclusion: 'ALLOW', denyBasis: null, decisive: [] }, [], provenance, bound)).success).toBe(true);
    expect(RequestConclusion.safeParse(conclusion({ kind: 'conclusion', conclusion: 'UNKNOWN', denyBasis: null, decisive: [] }, [blocker])).success).toBe(true);
    expect(RequestConclusion.safeParse(conclusion({ kind: 'error', stage: 'operational', code: 'timeout', message: 'deadline' }, [], { ...provenance, run: null })).success).toBe(true);
  });
  it.each([
    ['ALLOW with a blocker', { kind: 'conclusion', conclusion: 'ALLOW', denyBasis: null, decisive: [] }, [blocker], provenance],
    ['UNKNOWN without a blocker', { kind: 'conclusion', conclusion: 'UNKNOWN', denyBasis: null, decisive: [] }, [], provenance],
    ['DENY without a basis', { kind: 'conclusion', conclusion: 'DENY', denyBasis: null, decisive: [] }, [], provenance],
    ['ALLOW with a deny basis', { kind: 'conclusion', conclusion: 'ALLOW', denyBasis: 'robust-explicit-deny', decisive: [] }, [], provenance],
    ['a decision without an evaluator run', { kind: 'conclusion', conclusion: 'DENY', denyBasis: 'robust-explicit-deny', decisive: [] }, [], { ...provenance, run: null }],
    ['a raw evaluator decision as a conclusion', { kind: 'conclusion', conclusion: 'Allowed', denyBasis: null, decisive: [] }, [], provenance],
  ])('refuses %s', (_name, result, blockers, prov) => {
    expect(RequestConclusion.safeParse(conclusion(result, blockers, prov)).success).toBe(false);
  });

  it('refuses a conclusion that hides its conditions or has no scope (M2b-R3, M2b-R4)', () => {
    const allow = { kind: 'conclusion', conclusion: 'ALLOW', denyBasis: null, decisive: [] };
    const hidden = { conditional: false, assumptions: [{ assumptionId: 'a', subject: 's' }], attackerChoices: [] };
    expect(RequestConclusion.safeParse(conclusion(allow, [], provenance, hidden)).success).toBe(false);
    const noScope = { ...(conclusion(allow) as Record<string, unknown>) };
    delete noScope['scope'];
    expect(RequestConclusion.safeParse(noScope).success).toBe(false);
  });
});
