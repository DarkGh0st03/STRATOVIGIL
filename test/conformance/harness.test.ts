// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Unit tests for the frozen harness rules (CONFORMANCE_VECTORS.md, sections 2 to 4),
 * independent of the evaluator's behaviour.
 */
import type { RunSimulationResults } from '@actsecurity/iam-simulate';
import { describe, expect, it } from 'vitest';
import {
  grade,
  mapOutcome,
  modeFor,
  referencedConditionKeys,
  toSimulation,
  undeclaredKeys,
  UNKNOWN_VALUE_PLACEHOLDER,
} from './harness.js';
import type { Vector } from './vectors.js';

function vector(context: Vector['request']['context'], condition?: Record<string, unknown>, knowledgeAware?: boolean): Vector {
  const statement: Record<string, unknown> = { Effect: 'Allow', Action: 'sqs:SendMessage', Resource: '*' };
  if (condition !== undefined) statement['Condition'] = condition;
  return {
    id: 'T',
    title: 't',
    capabilities: [],
    mandatory: true,
    oracleStrength: 'explicit',
    request: {
      principal: 'arn:aws:iam::111111111111:user/alice',
      action: 'sqs:SendMessage',
      resource: 'arn:aws:sqs:us-east-1:111111111111:q',
      resourceAccount: '111111111111',
      context,
      ...(knowledgeAware === undefined ? {} : { knowledgeAware }),
    },
    policies: { identity: [{ name: 'p', document: { Version: '2012-10-17', Statement: [statement] } }] },
    expected: { decision: 'Allow' },
    rationale: '',
    citations: [{ source: 'x', section: 'y' }],
  };
}

function single(analysis: Record<string, unknown>): RunSimulationResults {
  return { resultType: 'single', overallResult: 'Allowed', result: { analysis } } as unknown as RunSimulationResults;
}

describe('harness mapping (section 2)', () => {
  it('uses Strict when every key is present or absent, and omits absent keys', () => {
    const v = vector({ 'aws:PrincipalTag/team': { state: 'absent' }, 'aws:SourceIp': { state: 'present', value: '203.0.113.1' } });
    const { simulation, options, mode } = toSimulation(v);
    expect(mode).toBe('Strict');
    expect(options).toEqual({ simulationMode: 'Strict' });
    expect(simulation.request.contextVariables).toEqual({ 'aws:SourceIp': '203.0.113.1' });
  });

  it('uses Discovery with explicit constraints for unknown knowledge', () => {
    const v = vector({
      a: { state: 'unknown' },
      b: { state: 'present-value-unknown' },
      c: { state: 'absent' },
      d: { state: 'present', value: ['x', 'y'] },
    });
    const { simulation, options, mode } = toSimulation(v);
    expect(mode).toBe('Discovery');
    expect(simulation.request.contextVariables).toEqual({ b: UNKNOWN_VALUE_PLACEHOLDER, d: ['x', 'y'] });
    expect(options.discoveryContextKeyConstraints).toEqual([
      { keyName: 'a', presenceIsKnown: false, valueIsKnown: false },
      { keyName: 'b', presenceIsKnown: true, valueIsKnown: false },
      { keyName: 'c', presenceIsKnown: true, valueIsKnown: true },
      { keyName: 'd', presenceIsKnown: true, valueIsKnown: true },
    ]);
  });

  it('honours knowledgeAware', () => {
    expect(modeFor(vector({ a: { state: 'absent' } }, undefined, true))).toBe('Discovery');
  });

  it('detects condition keys not declared in the context', () => {
    const v = vector({}, { StringEquals: { 'aws:PrincipalTag/team': 'blue' } });
    expect(undeclaredKeys(v)).toEqual(['aws:principaltag/team']);
    expect(referencedConditionKeys({ Statement: { Condition: { Null: { K: 'true' } } } })).toEqual(new Set(['k']));
  });
});

describe('outcome mapping (section 3)', () => {
  it('maps errors and wildcard expansions to Error', () => {
    expect(mapOutcome({ resultType: 'error', errors: { message: 'bad' } }, 'Strict').decision).toBe('Error');
    expect(mapOutcome({ resultType: 'wildcard', overallResult: 'Allowed', results: [] }, 'Strict').decision).toBe('Error');
  });

  it('maps Strict results directly', () => {
    expect(mapOutcome(single({ result: 'Allowed' }), 'Strict')).toMatchObject({ decision: 'Allow' });
    expect(mapOutcome(single({ result: 'ExplicitlyDenied' }), 'Strict')).toMatchObject({ decision: 'Deny', denyKind: 'explicit' });
    expect(mapOutcome(single({ result: 'ImplicitlyDenied' }), 'Strict')).toMatchObject({ decision: 'Deny', denyKind: 'implicit' });
  });

  it('never turns a conditional Discovery Allow into Allow', () => {
    const leaf = { conditionType: 'condition', op: 'StringEquals', key: 'k', values: ['v'], sources: [] };
    expect(mapOutcome(single({ result: 'Allowed', conditions: leaf }), 'Discovery').decision).toBe('Unknown');
    expect(mapOutcome(single({ result: 'Allowed', ignoredConditions: { identity: { deny: [leaf] } } }), 'Discovery').decision).toBe('Unknown');
    expect(mapOutcome(single({ result: 'Allowed', ignoredRoleSessionName: true }), 'Discovery').decision).toBe('Unknown');
    expect(mapOutcome(single({ result: 'Allowed', conditions: { conditionType: 'always' } }), 'Discovery').decision).toBe('Allow');
    expect(mapOutcome(single({ result: 'Allowed', ignoredConditions: { identity: { allow: [] } } }), 'Discovery').decision).toBe('Allow');
  });
});

describe('grading (section 4)', () => {
  const allow = { decision: 'Allow', detail: '' } as const;
  it('grades decisions, deny kinds and reported keys', () => {
    expect(grade({ decision: 'Allow' }, allow, []).status).toBe('PASS');
    expect(grade({ decision: 'Deny', denyKind: 'implicit' }, allow, []).status).toBe('FAIL');
    expect(grade({ decision: 'Unknown' }, allow, []).status).toBe('FAIL');
    expect(grade({ decision: 'Deny', denyKind: 'implicit' }, { decision: 'Deny', denyKind: 'explicit', detail: '' }, []).status).toBe('MISMATCH');
    expect(grade({ decision: 'Allow', mustReportIgnoredKeys: ['s3:prefix'] }, allow, []).status).toBe('MISMATCH');
    expect(grade({ decision: 'Allow', mustReportIgnoredKeys: ['s3:prefix'] }, allow, ['s3:prefix']).status).toBe('PASS');
  });

  it('separates unsupported constructs from other errors', () => {
    expect(grade({ decision: 'Allow' }, { decision: 'Error', detail: 'operator not supported' }, []).status).toBe('UNSUPPORTED');
    expect(grade({ decision: 'Allow' }, { decision: 'Error', detail: 'invalid policy' }, []).status).toBe('FAIL');
    expect(grade({ decision: 'Error' }, { decision: 'Error', detail: 'invalid policy' }, []).status).toBe('PASS');
  });
});
