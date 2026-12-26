// SPDX-License-Identifier: AGPL-3.0-or-later
/** M2b.3, P5: class-specific grammar validation before evaluation (invalid vs valid-but-unsupported vs supported). */
import { describe, expect, it } from 'vitest';
import { validateCall, validatePolicy } from '../../src/adapters/index.js';
import { EVALUATOR_CALL_SCHEMA, type EvaluatorCall, type PolicyClass } from '../../src/domain/index.js';

const doc = (...statements: object[]): object => ({ Version: '2012-10-17', Statement: statements });
const allow = { Effect: 'Allow', Action: 'sqs:SendMessage', Resource: '*' };
const verdicts = (policyClass: PolicyClass, document: unknown, customerRcp = true): string[] => validatePolicy(policyClass, 'p', document, { customerRcp }).map((i) => `${i.verdict}:${i.code}`);

describe('identity, session and boundary policies', () => {
  it('accepts a supported identity policy, including IfExists and set operators', () => {
    expect(verdicts('identity', doc(allow, { ...allow, Effect: 'Deny', Condition: { StringNotEqualsIfExists: { 'aws:PrincipalOrgID': 'o-x' }, 'ForAnyValue:StringLike': { 'aws:TagKeys': ['a*'] }, Null: { 'aws:SourceVpc': 'true' } } }))).toEqual([]);
  });

  it.each(['identity', 'session', 'permissions-boundary', 'scp'] as const)('refuses Principal and NotPrincipal in %s policies (ERR-08)', (policyClass) => {
    expect(verdicts(policyClass, doc({ ...allow, Principal: '*' }))).toContain('invalid:principal-element');
    expect(verdicts(policyClass, doc({ ...allow, Effect: 'Deny', NotPrincipal: { AWS: '111111111111' } }))).toContain('invalid:principal-element');
  });

  it('refuses an unknown operator (ERR-03, D1) and an IfExists suffix on Null', () => {
    expect(verdicts('identity', doc({ ...allow, Effect: 'Deny', Condition: { StringEqualsSometimes: { 'aws:PrincipalOrgID': 'o-x' } } }))).toEqual(['invalid:condition-operator']);
    expect(verdicts('identity', doc({ ...allow, Condition: { NullIfExists: { 'aws:SourceVpc': 'true' } } }))).toEqual(['invalid:condition-operator']);
  });

  it('marks a case variant of a documented operator, BinaryEquals, policy variables and case-duplicate keys as unsupported', () => {
    expect(verdicts('identity', doc({ ...allow, Condition: { stringequals: { 'aws:PrincipalOrgID': 'o-x' } } }))).toEqual(['unsupported:condition-operator']);
    expect(verdicts('identity', doc({ ...allow, Condition: { BinaryEquals: { 'aws:x': 'QmluYXJ5' } } }))).toEqual(['unsupported:condition-operator']);
    expect(verdicts('identity', doc({ ...allow, Resource: 'arn:aws:s3:::bucket/${aws:username}/*' }))).toEqual(['unsupported:policy-variable']);
    expect(verdicts('identity', doc({ ...allow, Condition: { StringEquals: { 'aws:PrincipalTag/team': 'a', 'aws:principaltag/team': 'b' } } }))).toEqual(['unsupported:condition-key-case-duplicate']);
  });

  it('refuses structural errors', () => {
    expect(verdicts('identity', doc({ ...allow, Effect: 'Permit' }))).toContain('invalid:effect');
    expect(verdicts('identity', doc({ Effect: 'Allow', Resource: '*' }))).toContain('invalid:action-element');
    expect(verdicts('identity', doc({ ...allow, NotAction: 's3:*' }))).toContain('invalid:action-element');
    expect(verdicts('identity', doc({ Effect: 'Allow', Action: 'sqs:SendMessage' }))).toContain('invalid:resource-element');
    expect(verdicts('identity', doc({ ...allow, Actions: 'x' }))).toContain('invalid:statement-element');
    expect(verdicts('identity', doc({ ...allow, Action: 'sqs SendMessage' }))).toContain('invalid:action-grammar');
    expect(verdicts('identity', doc({ ...allow, Resource: 'bucket' }))).toContain('invalid:resource-grammar');
    expect(verdicts('identity', { Version: '2012-10-17' })).toEqual(['invalid:statement-missing']);
    expect(verdicts('identity', { Version: '2013-01-01', Statement: [allow] })).toEqual(['invalid:version']);
    expect(verdicts('identity', [allow])).toEqual(['invalid:document-type']);
    expect(verdicts('identity', doc({ ...allow, Condition: { StringEquals: { 'aws:x': { nested: true } } } }))).toContain('invalid:condition-value');
  });
});

describe('resource and trust policies', () => {
  it('requires Principal or NotPrincipal in a resource statement (ERR-09, D6)', () => {
    expect(verdicts('resource', doc({ ...allow, Effect: 'Deny' }))).toEqual(['invalid:principal-element']);
  });

  it('accepts NotPrincipal in a resource Deny, and refuses NotPrincipal with Allow as invalid (erratum GR2-02)', () => {
    expect(verdicts('resource', doc({ ...allow, Effect: 'Deny', NotPrincipal: { AWS: 'arn:aws:iam::111111111111:role/app' } }))).toEqual([]);
    expect(verdicts('resource', doc({ ...allow, NotPrincipal: { AWS: 'arn:aws:iam::111111111111:role/app' } }))).toEqual(['invalid:notprincipal-allow']);
  });

  it('does not support NotPrincipal in a trust policy, where AWS documents that it cannot be used', () => {
    const trust = (extra: object) => doc({ Effect: 'Deny', Action: 'sts:AssumeRole', ...extra });
    expect(verdicts('trust', trust({ NotPrincipal: { AWS: 'arn:aws:iam::111111111111:role/app' } }))).toEqual(['unsupported:notprincipal-trust']);
    expect(verdicts('trust', trust({ NotPrincipal: { AWS: ['111111111111', 'arn:aws:iam::111111111111:role/app'] } }))).toEqual(['unsupported:notprincipal-trust']);
    expect(verdicts('trust', trust({ Effect: 'Allow', NotPrincipal: { AWS: '111111111111' } }))).toEqual(['invalid:notprincipal-allow']);
    expect(verdicts('trust', trust({ Principal: { AWS: '111111111111' } }))).toEqual([]);
  });

  it('checks principal values (IAM-PRIN)', () => {
    for (const ok of ['*', '111111111111', 'arn:aws:iam::111111111111:root', 'arn:aws:iam::111111111111:user/a', 'arn:aws:sts::111111111111:assumed-role/r/s', 'AROAEXAMPLEEXAMPLE01']) {
      expect(verdicts('resource', doc({ ...allow, Principal: { AWS: ok } })), ok).toEqual([]);
    }
    expect(verdicts('resource', doc({ ...allow, Principal: { AWS: 'arn:aws:iam::111111111111:usr/alice' } }))).toEqual(['invalid:principal-grammar']);
    expect(verdicts('resource', doc({ ...allow, Principal: { Service: 'sqs.amazonaws.com' } }))).toEqual([]);
    expect(verdicts('resource', doc({ ...allow, Principal: { Federated: 'cognito-identity.amazonaws.com' } }))).toEqual(['unsupported:principal-kind']);
    expect(verdicts('resource', doc({ ...allow, Principal: { Human: 'x' } }))).toEqual(['invalid:principal-grammar']);
  });

  it('refuses a Resource element in a role trust policy', () => {
    expect(verdicts('trust', doc({ Effect: 'Allow', Principal: { AWS: '111111111111' }, Action: 'sts:AssumeRole' }))).toEqual([]);
    expect(verdicts('trust', doc({ Effect: 'Allow', Principal: { AWS: '111111111111' }, Action: 'sts:AssumeRole', Resource: '*' }))).toEqual(['invalid:resource-element']);
  });
});

describe('SCPs and RCPs (ORG-SCPSYN, ORG-RCPSYN)', () => {
  it('accepts FullAWSAccess and refuses an SCP Allow with a specific resource', () => {
    expect(verdicts('scp', doc({ Effect: 'Allow', Action: '*', Resource: '*' }))).toEqual([]);
    expect(verdicts('scp', doc({ ...allow, Resource: 'arn:aws:sqs:us-east-1:111111111111:q' }))).toEqual(['invalid:scp-allow-resource']);
    expect(verdicts('scp', doc({ ...allow, Effect: 'Deny', Resource: 'arn:aws:sqs:us-east-1:111111111111:q', Condition: { StringEquals: { 'aws:x': 'y' } } }))).toEqual([]);
  });

  it('enforces the customer RCP rules, so that a customer policy named RCPFullAWSAccess with an Allow is an error, never a Deny (P4)', () => {
    const rcpFull = doc({ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' });
    expect(verdicts('rcp', rcpFull)).toEqual(['invalid:rcp-effect', 'invalid:rcp-action']);
    expect(verdicts('rcp', doc({ Effect: 'Deny', Principal: '*', Action: 'sqs:*', Resource: '*', Condition: { StringNotEqualsIfExists: { 'aws:PrincipalOrgID': 'o-x' } } }))).toEqual([]);
    expect(verdicts('rcp', doc({ Effect: 'Deny', Principal: { AWS: '111111111111' }, Action: 'sqs:*', Resource: '*' }))).toEqual(['invalid:rcp-principal']);
    expect(verdicts('rcp', doc({ Effect: 'Deny', Principal: '*', NotAction: 'sqs:*', Resource: '*' }))).toEqual(['invalid:rcp-notaction']);
    expect(verdicts('rcp', doc({ Effect: 'Deny', NotPrincipal: '*', Action: 'sqs:*', Resource: '*' }))).toEqual(['invalid:rcp-notprincipal']);
  });
});

describe('whole calls', () => {
  const call = (principal: string, identity: object): EvaluatorCall => ({
    schema: EVALUATOR_CALL_SCHEMA,
    mode: 'Strict',
    request: { principal, action: 'sqs:SendMessage', resource: 'arn:aws:sqs:us-east-1:111111111111:q', resourceAccount: '111111111111', context: [] },
    policies: { identity: [{ name: 'i', document: identity }], resource: null, permissionsBoundary: [], session: null, scp: [], rcp: [], vpcEndpoint: [] },
  });
  it('refuses a malformed request principal (ERR-07, D5)', () => {
    expect(validateCall(call('arn:aws:iam::111111111111:usr/alice', doc(allow))).map((i) => i.code)).toEqual(['request-principal']);
    expect(validateCall(call('arn:aws:iam::111111111111:user/alice', doc(allow)))).toEqual([]);
  });
  it('reports invalid issues first even when many unsupported issues precede them', () => {
    const many = Array.from({ length: 80 }, (_, i) => ({ ...allow, Resource: `arn:aws:s3:::b/\${aws:username}/${String(i)}` }));
    const issues = validateCall(call('arn:aws:iam::111111111111:user/alice', doc(...many, { ...allow, Effect: 'Permit' })));
    expect(issues[0]?.verdict).toBe('invalid');
    expect(issues.length).toBeLessThanOrEqual(64);
  });

  it('comparisons the pinned evaluator decides otherwise than IAM are unsupported, and their neighbours are not', () => {
    const codes = (operator: string, value: unknown, requested: string | string[] | null): string[] => {
      const c = call('arn:aws:iam::111111111111:user/alice', doc({ ...allow, Condition: { [operator]: { 'aws:X': value } } }));
      return validateCall({ ...c, request: { ...c.request, context: requested === null ? [] : [{ key: 'AWS:x', value: requested }] } }).map((i) => `${i.verdict}:${i.code}`);
    };
    const D = ['unsupported:evaluator-condition'];
    const table: readonly (readonly [string, unknown, string | string[] | null, readonly string[]])[] = [
      ['IpAddress', '0.0.0.0/0', '10.0.0.1', D],
      ['NotIpAddressIfExists', '10.0.0.0/00', '10.0.0.1', D],
      ['ForAnyValue:IpAddress', ['10.0.0.0/8', '0.0.0.0/0'], ['10.0.0.1'], D],
      ['IpAddress', '0.0.0.0/0', '::1', []],
      ['IpAddress', '0.0.0.0/0', null, []],
      ['IpAddress', ['0.0.0.0/1', '128.0.0.0/1'], '10.0.0.1', []],
      ['IpAddress', '::/0', '2001:db8::1', []],
      ['IpAddress', '::/0', '10.0.0.1', []],
      ['IpAddress', '2001:db8::1', '2001:db8:0:0:0:0:0:1', D],
      ['IpAddress', '2001:db8::1/128', '2001:db8:0:0:0:0:0:1', []],
      ['IpAddress', '2001:db8::1', '10.0.0.1', []],
      ['NotIpAddress', '2001:db8::1', '10.0.0.1', D],
      ['NotIpAddress', '10.0.0.1', '2001:db8::1', D],
      ['NotIpAddress', '10.0.0.1/32', '2001:db8::1', []],
      ['NotIpAddress', '10.0.0.1', '10.0.0.2', []],
      ['IpAddress', '10.0.0.1', '2001:db8::1', []],
      ['NumericEquals', '9007199254740993', '1', D],
      ['NumericLessThan', 1, '9007199254740993', D],
      ['NumericEquals', '0.30000000000000004', '0.3', D],
      ['NumericEquals', '123456789012345', '-0.00123456789012345', []],
      ['NumericEquals', '1234567890123450000', '1', []],
      ['NumericEquals', '1234567890123456', '1', D],
      ['NumericEquals', '-1234567890123456', '1', D],
      ['NumericEquals', '9007199254740993', null, []],
      ['StringLike', 'a*', 'a\n', D],
      ['StringNotLike', '?', '\u{1f600}', D],
      ['StringNotLikeIfExists', ['a', 'b?'], 'b\u2028', D],
      ['StringLike', 'a', 'a\n', []],
      ['StringLike', 'a*', 'a\u00e9', []],
      ['StringEquals', 'a*', 'a\n', []],
      ['ArnNotLike', 'arn:aws:iam::1:role/a', 'a', D],
      ['ArnEquals', 'arn:aws:iam::1:role/*', 'arn:aws:iam::1:role/a\n', D],
      ['ArnNotEquals', 'arn:aws:iam::1:role/a', 'arn:aws:iam::1:role/b', []],
      ['Null', 'true', '9007199254740993', []],
      ['DateGreaterThan', '2026-11-01T00:00:00Z', '1796083200', D],
      ['DateLessThanIfExists', '1796083200', '2026-11-01T00:00:00Z', D],
      ['ForAnyValue:DateEquals', '2026-11-01', ['2026-12-01', '1796083200'], D],
      ['DateGreaterThan', '1793491200', '1796083200', D],
      ['DateLessThan', '2030', '1796083200', D],
      ['DateLessThan', ['2026-11-01', '2030'], '2026-12-01T00:00:00Z', D],
      ['DateGreaterThan', '2026-11-01', '2026-12-01T00:00:00Z', []],
      ['DateGreaterThan', '1793491200', null, []],
      ['NumericGreaterThan', '1793491200', '1796083200', []],
      ['Null', 'true', [], D],
      ['Null', 'false', [], D],
      ['Null', 'true', ['a'], []],
      ['Null', 'true', null, []],
      ['ForAllValues:StringEquals', 'a', [], []],
    ];
    for (const [operator, value, requested, expected] of table) expect(codes(operator, value, requested), JSON.stringify([operator, value, requested])).toEqual(expected);
  });

  it('they are found in every class of policy', () => {
    const c = call('arn:aws:iam::111111111111:user/alice', doc(allow));
    const Condition = { IpAddress: { 'aws:SourceIp': '0.0.0.0/0' } };
    const policy = (name: string, extra: object = {}): { name: string; document: unknown } => ({ name, document: doc({ ...allow, Effect: 'Deny', Condition, ...extra }) });
    const everyone = { Principal: '*' };
    const policies: EvaluatorCall['policies'] = {
      identity: [policy('identity')],
      resource: { policyClass: 'resource', policy: policy('resource', everyone) },
      permissionsBoundary: [policy('boundary')],
      session: policy('session'),
      scp: [{ level: 'r', policies: [policy('scp')] }],
      rcp: [{ level: 'r', policies: [policy('rcp', everyone)] }],
      vpcEndpoint: [policy('endpoint', everyone)],
    };
    const issues = validateCall({ ...c, request: { ...c.request, context: [{ key: 'aws:SourceIp', value: '10.0.0.1' }] }, policies });
    expect(issues.map((i) => [i.policyName, i.code])).toEqual(['identity', 'resource', 'boundary', 'session', 'scp', 'rcp', 'endpoint'].map((n) => [n, 'evaluator-condition']));
  });
});
