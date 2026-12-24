// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Differential check of the fragment of an atom against the pinned evaluator
 * (M4b, MC5). For every atom of a fixed table and every request state of a
 * small universe, one Allow statement whose only condition is the atom is
 * evaluated in strict mode; the request is allowed exactly when the state is
 * in the fragment. The evaluator is not an oracle: an agreement here is
 * evidence of a common reading, not a proof, and a disagreement would be
 * reported, never resolved in favour of either side.
 */
import { runSimulation } from '@actsecurity/iam-simulate';
import { describe, expect, it } from 'vitest';
import { contains, extractAtoms, fragmentOf, type RequestValue } from '../../src/validation/index.js';

const ACCOUNT = '111111111111';
const TABLE: readonly (readonly [family: string, key: string, valueSets: readonly (readonly string[])[], operators: readonly string[]])[] = [
  ['string', 'aws:PrincipalTag/team', [['a'], ['a', 'b']], ['StringEquals', 'StringNotEquals', 'StringEqualsIfExists', 'StringNotEqualsIfExists', 'StringLike', 'StringNotLike']],
  ['numeric', 'aws:MultiFactorAuthAge', [['1'], ['0.5', '2']], ['NumericEquals', 'NumericNotEquals', 'NumericLessThan', 'NumericLessThanEquals', 'NumericGreaterThan', 'NumericGreaterThanEquals', 'NumericLessThanIfExists']],
  ['date', 'aws:CurrentTime', [['2026-01-02T00:00:00Z']], ['DateEquals', 'DateNotEquals', 'DateLessThan', 'DateGreaterThanEquals', 'DateLessThanIfExists']],
  ['bool', 'aws:SecureTransport', [['true'], ['false']], ['Bool', 'BoolIfExists']],
  ['ip', 'aws:SourceIp', [['10.0.0.0/30'], ['10.0.0.6']], ['IpAddress', 'IpAddressIfExists', 'NotIpAddress', 'NotIpAddressIfExists']],
  ['null', 'aws:PrincipalTag/team', [['true'], ['false']], ['Null']],
];
const STATES: Readonly<Record<string, readonly string[]>> = {
  string: ['a', 'b', 'c'],
  numeric: ['0', '0.5', '1', '2', '3'],
  date: ['2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', '2026-01-03T00:00:00Z'],
  bool: ['true', 'false'],
  ip: ['10.0.0.1', '10.0.0.5', '10.0.0.6'],
  null: ['a'],
};

async function allowed(condition: Record<string, unknown>, context: Record<string, string>): Promise<string> {
  const r = await runSimulation(
    {
      request: { principal: `arn:aws:iam::${ACCOUNT}:user/alice`, action: 'sqs:SendMessage', resource: { resource: `arn:aws:sqs:us-east-1:${ACCOUNT}:q`, accountId: ACCOUNT }, contextVariables: context },
      identityPolicies: [{ name: 'p', policy: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 'sqs:SendMessage', Resource: '*', Condition: condition }] } }],
      serviceControlPolicies: [],
      resourceControlPolicies: [],
    },
    { simulationMode: 'Strict' },
  );
  return r.resultType === 'single' ? r.result.analysis.result : r.resultType;
}

describe('the fragment of an atom and the pinned evaluator', () => {
  it('agree on every atom of the table and every state, absence included', async () => {
    const differences: string[] = [];
    let compared = 0;
    for (const [family, key, valueSets, operators] of TABLE)
      for (const values of valueSets)
        for (const operator of operators) {
          const condition = { [operator]: { [key]: values } };
          const atom = extractAtoms({ Statement: { Effect: 'Allow', Condition: condition } }).atoms[0];
          if (atom === undefined) throw new Error(`no atom for ${operator}`);
          const fragment = fragmentOf(atom);
          for (const s of [null, ...(STATES[family] ?? [])]) {
            const state: RequestValue = s === null ? { kind: 'absent' } : { kind: 'value', value: s };
            const observed = await allowed(condition, s === null ? {} : { [key]: s });
            compared++;
            if ((observed === 'Allowed') !== contains(fragment, state)) differences.push(`${operator} ${values.join()} at ${s ?? 'absent'}: evaluator ${observed}`);
          }
        }
    expect(compared).toBe(200);
    expect(differences).toEqual([]);
  }, 120_000);

  it('agree on wildcard patterns of string and ARN operators, absence included', async () => {
    const strings = ['', 'a', 'ab', 'aXb', 'b', 'a/b', 'A', 'a*b'];
    const arns = ['arn:aws:iam::111111111111:role/x', 'arn:aws:iam::111111111111:role/x/y', 'arn:aws:iam::222222222222:role/x', 'arn:aws:s3:::b1', 'arn:aws:s3:::b'];
    const table: [string, string[][], string[], string[]][] = [
      ['aws:PrincipalTag/team', [['a*'], ['a?b'], ['*b', 'A'], ['*'], ['?'], ['a**b']], ['StringLike', 'StringNotLike', 'StringLikeIfExists'], strings],
      ['aws:PrincipalArn', [['arn:aws:iam::*:role/x'], ['arn:*:s3:::b?', 'arn:aws:iam::1*:role/*']], ['ArnLike', 'ArnEquals', 'ArnNotLike', 'ArnNotEquals'], arns],
    ];
    const differences: string[] = [];
    let compared = 0;
    for (const [key, valueSets, operators, states] of table)
      for (const values of valueSets)
        for (const operator of operators) {
          const condition = { [operator]: { [key]: values } };
          const atom = extractAtoms({ Statement: { Effect: 'Allow', Condition: condition } }).atoms[0];
          if (atom === undefined) throw new Error(`no atom for ${operator}`);
          const fragment = fragmentOf(atom);
          for (const s of [null, ...states]) {
            const observed = await allowed(condition, s === null ? {} : { [key]: s });
            compared++;
            if ((observed === 'Allowed') !== contains(fragment, s === null ? { kind: 'absent' } : { kind: 'value', value: s })) differences.push(`${operator} ${values.join()} at ${s ?? 'absent'}: evaluator ${observed}`);
          }
        }
    expect(compared).toBe(210);
    expect(differences).toEqual([]);
  }, 120_000);
});
