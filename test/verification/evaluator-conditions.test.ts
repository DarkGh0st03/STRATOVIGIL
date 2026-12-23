// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The pinned evaluator and the verifier's reading of conditions, compared
 * one condition at a time over boundary values (M4c). Where they differ, the
 * adapter must refuse the comparison: no difference may reach a decision.
 * The evaluator's own condition module is loaded from the pinned package.
 */
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { validateCall } from '../../src/adapters/index.js';
import { EVALUATOR_CALL_SCHEMA, type EvaluatorCall } from '../../src/domain/index.js';
import { absentHolds, readConditions, setHolds, valueHolds } from '../../src/verification/index.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });
const KEY = 'aws:x';
type Requested = string | string[] | undefined;
type Compare = (document: object, requested: Requested) => boolean;
let evaluator: Compare;

beforeAll(async () => {
  const base = new URL('../../node_modules/@actsecurity/iam-simulate/dist/esm/', import.meta.url);
  const load = async (path: string): Promise<Record<string, unknown>> => (await import(/* @vite-ignore */ new URL(path, base).href)) as Record<string, unknown>;
  const { singleConditionMatchesRequest: matches } = (await load('condition/condition.js')) as { singleConditionMatchesRequest: (request: unknown, condition: unknown, parameters: unknown) => { matches: boolean } };
  const { RequestContextImpl: Context } = (await load('requestContext.js')) as { RequestContextImpl: new (values: object) => { contextKeyExists: (k: string) => boolean; contextKeyValue: (k: string) => unknown } };
  const policies = createRequire(new URL('condition/condition.js', base)).resolve('@actsecurity/iam-policy');
  const { loadPolicy } = (await import(/* @vite-ignore */ pathToFileURL(policies).href)) as { loadPolicy: (document: object) => { statements: () => { conditions: () => unknown[] }[] } };
  evaluator = (document, requested) => {
    const context = new Context(requested === undefined ? {} : { [KEY]: requested });
    const request = { contextKeyExists: (k: string) => context.contextKeyExists(k), getContextKeyValue: (k: string) => context.contextKeyValue(k) };
    return matches(request, loadPolicy(document).statements()[0]?.conditions()[0], { simulationMode: 'Strict' }).matches;
  };
});

const compared = ['Equals', 'NotEquals', 'LessThan', 'LessThanEquals', 'GreaterThan', 'GreaterThanEquals'];
const groups: Readonly<Record<string, { readonly operators: readonly string[]; readonly policy: readonly string[]; readonly request: readonly string[] }>> = {
  addresses: {
    operators: ['IpAddress', 'NotIpAddress'],
    policy: ['0.0.0.0/0', '10.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1', '10.0.0.0/8', '10.0.0.0/9', '10.1.2.3', '10.1.2.3/32', '10.1.2.3/31', '10.1.2.3/8', '::/0', '::/1', '8000::/1', '::1', '::1/128', '0:0:0:0:0:0:0:1', '2001:DB8::/32', '2001:db8::1', 'fe80::/10', '1:2:3:4:5:6:7::/112'],
    request: ['0.0.0.0', '10.0.0.0', '10.0.0.1', '10.127.255.255', '10.128.0.0', '10.1.2.3', '10.1.2.2', '127.255.255.255', '128.0.0.0', '255.255.255.255', '::', '::1', '0:0:0:0:0:0:0:1', '7fff::', '8000::', '2001:db8::1', '2001:DB8::1', '2001:db9::', 'fe80::1', 'fec0::', '1:2:3:4:5:6:7::', '1:2:3:4:5:6:7:0'],
  },
  numbers: {
    operators: compared.map((c) => `Numeric${c}`),
    policy: ['0', '1', '1.0', '-1', '-0', '0.1', '10', '9', '1.5', '9007199254740992', '9007199254740993', '0.30000000000000004', '0.3', '100000000000000000000'],
    request: ['0', '1', '1.0', '-1', '-0', '0.1', '10', '9', '1.5', '9007199254740992', '9007199254740993', '0.3', '0.30000000000000004', '100000000000000000001', '123456789012345'],
  },
  instants: {
    operators: compared.map((c) => `Date${c}`),
    policy: ['2026-01-01', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00.001Z', '2026-01-01T01:00:00+01:00', '1767225600', '0', '2024-02-29'],
    request: ['2025-12-31T23:59:59Z', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00.001Z', '2026-01-01T00:00:01Z', '2026-01-01T01:00:00+01:00', '2026-01-01', '1767225600', '1767225601', '0', '2024-02-29T00:00:00Z', '2024-03-01'],
  },
  truths: { operators: ['Bool'], policy: ['true', 'false'], request: ['true', 'false'] },
  texts: {
    operators: ['StringEquals', 'StringNotEquals', 'StringLike', 'StringNotLike'],
    policy: ['', 'a', '*', 'a*', '*a', 'a?', '?', '**', 'a*b*c', 'a.b', '[a]', '(a', 'a|b', 'a\\', 'é', '😀', '?😀', '$', '^a', 'a/b'],
    request: ['', 'a', 'A', 'ab', 'ba', 'abc', 'aXbYc', 'a.b', 'aXb', '[a]', '(a', 'a|b', 'a\\', 'a\nb', 'a\n', 'é', 'e\u0301', '😀', 'x😀', '$', '^a', 'a/b'],
  },
  arns: {
    operators: ['ArnEquals', 'ArnLike', 'ArnNotEquals', 'ArnNotLike'],
    policy: ['arn:aws:iam::1:role/a', 'arn:aws:iam::*:role/a', 'arn:aws:iam::1:role/*', 'arn:aws:iam::1:*', 'arn:*:iam::1:role/a', 'arn:aws:iam::1:role/?', 'arn:aws:s3:::b/*', 'arn:aws:sns:r:1:t:s', 'arn:aws:*:*:*:*'],
    request: ['arn:aws:iam::1:role/a', 'arn:aws:iam::2:role/a', 'arn:aws:iam::1:role/ab', 'arn:aws:iam::1:role/a/b', 'arn:aws:iam::1:user/a', 'arn:aws-cn:iam::1:role/a', 'arn:aws:s3:::b/k', 'arn:aws:s3:::b', 'arn:aws:sns:r:1:t:s', 'arn:aws:sns:r:1:t', 'arn:aws:iam::1:role/A', 'arn:aws:iam::12:role/a', 'a', ''],
  },
};

function refused(document: object, requested: Requested): boolean {
  const call: EvaluatorCall = {
    schema: EVALUATOR_CALL_SCHEMA,
    mode: 'Strict',
    request: { principal: 'arn:aws:iam::111111111111:role/a', action: 'sqs:SendMessage', resource: 'arn:aws:sqs:us-east-1:111111111111:q', resourceAccount: '111111111111', context: requested === undefined ? [] : [{ key: KEY, value: requested }] },
    policies: { identity: [{ name: 'i', document }], resource: null, permissionsBoundary: [], session: null, scp: [], rcp: [], vpcEndpoint: [] },
  };
  return validateCall(call).length > 0;
}

describe('every difference between the evaluator and the reading of conditions is refused by the adapter', () => {
  it.each(Object.keys(groups))('%s', (name) => {
    const group = groups[name];
    if (group === undefined) throw new Error('unreachable');
    let agreed = 0;
    const differing = new Set<string>();
    const unguarded: string[] = [];
    for (const base of group.operators) for (const value of [...group.policy, group.policy.slice(0, 2)]) for (const operator of [base, `${base}IfExists`, `ForAllValues:${base}`, `ForAnyValue:${base}`]) {
      const document = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*', Condition: { [operator]: { [KEY]: value } } }] };
      const test = readConditions([document]).tests[0];
      if (test === undefined) continue;
      const sets = test.quantifier !== null;
      const requests: Requested[] = [undefined, ...(sets ? [[], ...group.request.map((r) => [r]), ...group.request.slice(1).map((r, i) => [group.request[i] ?? '', r])] : group.request)];
      for (const requested of requests) {
        const mine = requested === undefined ? absentHolds(test) : typeof requested === 'string' ? valueHolds(test, requested) : setHolds(test, requested);
        if (mine === null) {
          // The reading gives no answer about a text that is no ARN. The evaluator does, so it must not be asked.
          if (name === 'arns' && [requested ?? []].flat().some((v) => !v.startsWith('arn:'))) {
            differing.add(operator);
            if (!refused(document, requested)) unguarded.push(JSON.stringify([operator, value, requested, mine]));
          }
          continue;
        }
        if (mine === evaluator(document, requested)) agreed += 1;
        else {
          differing.add(operator);
          if (!refused(document, requested)) unguarded.push(JSON.stringify([operator, value, requested, mine]));
        }
      }
    }
    expect(unguarded).toEqual([]);
    expect(agreed).toBeGreaterThan(name === 'truths' ? 20 : 1000);
    // The comparison does find the known differences.
    expect(differing.size > 0).toBe(!['truths', 'instants'].includes(name));
  });
});
