// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Values that no request of its caller for its action has, by the AWS pages
 * about the global keys, the STS API and the endpoints of AWS STS. Nothing is
 * concluded about such a request; one with a value that it can have keeps its
 * outcome. The engine and the verifier are asked alone. Synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification } from '../../src/application/request-exposure.js';
import type { SuppliedRequestInput } from '../../src/application/request-exposure.js';
import type { DeclaredKeyDomain, RequestSpec } from '../../src/domain/index.js';
import { MULTIVALUED_KEYS } from '../../src/validation/index.js';
import { documentedBounds, holdsOne } from '../../src/validation/request-values.js';
import { canHave, isSingle, takesTooMuch } from '../../src/verification/possible-values.js';
import { suppliedByUser } from './group-request-world.js';
import { allow, asSession, assumed, deny, doc, environment, supplied } from './request-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(() => evaluator.dispose());

type Who = 'user' | 'role' | 'session';
type Value = string | null;
type Values = Readonly<Record<string, Value>>;
interface Said {
  readonly said?: RequestSpec['declaredContext'];
  readonly domains?: DeclaredKeyDomain[];
}
const says = (values: Values): RequestSpec['declaredContext'] => Object.entries(values).map(([key, value]) => assumed(key, value));
const among = (key: string, values: readonly Value[]): DeclaredKeyDomain => ({ key, valued: 'single', absent: values.includes(null), empty: false, values: values.filter((v) => v !== null), assumptionId: 'one-of-these' });

/** Allowed whatever the key holds; a condition reads it, so that its states count. */
const whatever = (keys: readonly string[]): object => doc(allow(), ...keys.map((key) => allow({ Null: { [key]: 'true' } })));
function request(who: Who, policy: object, s: Said): SuppliedRequestInput {
  const spec = { declaredContext: s.said ?? [] };
  const given = { inline: { ask: policy }, domains: s.domains ?? [] };
  if (who === 'user') return suppliedByUser({ ...given, spec }, evaluator);
  return supplied(who === 'role' ? { ...given, spec } : { ...asSession(spec), ...given }, evaluator);
}
async function classified(who: Who, policy: object, s: Said) {
  const input = request(who, policy, s);
  const r = await classifySuppliedRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return { input, ...r.value };
}
const outcome = async (who: Who, policy: object, s: Said): Promise<unknown[]> => {
  const r = await classified(who, policy, s);
  return [r.verification.verificationStatus, r.outcome, r.dependsOn];
};
/** The engine concludes nothing, and the verifier neither, also from the claim about the request that says nothing. */
const refused = async (who: Who, s: Said, keys: readonly string[] = [...(s.said ?? []), ...(s.domains ?? [])].map((d) => d.key)): Promise<void> => {
  const why = JSON.stringify([who, s]);
  const { input, outcome: own, classification } = await classified(who, whatever(keys), s);
  const free = await classified(who, whatever(keys), {});
  expect([own, classification.engineStatus, classification.reasons.some((r) => /^(?:domain-against-evidence|context-inconsistent-with-evidence)$/u.test(r.code)), free.outcome], why).toEqual(['UNKNOWN', 'unknown', true, 'VALIDATED']);
  const e = await exposeClassification({ ...free.classification, binding: classification.binding }, input);
  expect(e.ok ? [e.value.outcome, JSON.stringify(e.value.verification.checks)] : [], why).toEqual(['UNKNOWN', expect.stringMatching(/contradicts the request/u)]);
};
const accepted = async (who: Who, s: Said): Promise<void> => {
  const keys = [...(s.said ?? []), ...(s.domains ?? [])].map((d) => d.key);
  expect(await outcome(who, whatever(keys), s), JSON.stringify([who, s])).toEqual(['VERIFIED', 'VALIDATED', null]);
};
/** One key: declared with the value, and with a domain that holds it beside a value that is possible. */
const eachWay = (key: string, value: Value, possible: string, beside: Values = {}): Said[] => [
  { said: says({ ...beside, [key]: value }) },
  { said: says(beside), domains: [among(key, [value])] },
  { said: says(beside), domains: [among(key, [possible, value])] },
];

const ALL: readonly Who[] = ['user', 'role', 'session'];
const ROLES: readonly Who[] = ['role', 'session'];
const [NOW, EPOCH, ISSUED] = ['aws:CurrentTime', 'aws:EpochTime', 'aws:TokenIssueTime'];
const [MFA, AGE] = ['aws:MultiFactorAuthPresent', 'aws:MultiFactorAuthAge'];
const [INSTANCE, DELIVERY] = ['ec2:SourceInstanceArn', 'ec2:RoleDelivery'];
const AN_INSTANCE = 'arn:aws:ec2:eu-south-1:111122223333:instance/i-0123456789abcdef0';
const NOON = '2026-12-01T12:00:00Z';
const after = (seconds: number): string => new Date(Date.parse(NOON) + seconds * 1000).toISOString();
const inSeconds = (iso: string): string => String(Date.parse(iso) / 1000);
const HOUR = 3600;

describe('the credentials of a request', () => {
  it('are not issued after it, under either name of its time', async () => {
    for (const who of ALL) {
      for (const at of [after(1), after(86_400)]) {
        for (const s of eachWay(ISSUED, at, NOON, { [NOW]: NOON })) await refused(who, s);
        for (const s of eachWay(ISSUED, at, NOON, { [EPOCH]: inSeconds(NOON) })) await refused(who, s);
        for (const s of eachWay(NOW, NOON, at, { [ISSUED]: at })) await refused(who, s);
        for (const s of eachWay(EPOCH, inSeconds(NOON), inSeconds(at), { [ISSUED]: at })) await refused(who, s);
      }
      // The issue counts whole seconds.
      await accepted(who, { said: says({ [NOW]: NOON, [ISSUED]: NOON }) });
      await accepted(who, { said: says({ [NOW]: NOON, [ISSUED]: NOON.replace('Z', '.900Z') }) });
      await accepted(who, { said: says({ [NOW]: NOON }), domains: [among(ISSUED, [after(-60), after(-HOUR)])] });
    }
  });

  it('are not older than accepted: 12 hours for a role, 36 for a user', async () => {
    for (const who of ALL) {
      const most = (who === 'user' ? 36 : 12) * HOUR;
      for (const s of eachWay(NOW, after(most + 1), NOON, { [ISSUED]: NOON })) await refused(who, s);
      for (const s of eachWay(EPOCH, inSeconds(after(most + 1)), inSeconds(NOON), { [ISSUED]: NOON })) await refused(who, s);
      for (const s of eachWay(ISSUED, NOON, after(most), { [NOW]: after(most + 1) })) await refused(who, s);
      await accepted(who, { said: says({ [NOW]: after(most), [ISSUED]: NOON }) });
      await accepted(who, { said: says({ [EPOCH]: inSeconds(after(most)), [ISSUED]: NOON }) });
      // Alone, neither time says anything of the other.
      for (const key of [NOW, ISSUED]) await accepted(who, { said: says({ [key]: NOON }) });
    }
  });

  it('are those of the caller: a user has no key of a role session', async () => {
    const keys = [INSTANCE, 'aws:Ec2InstanceSourceVpc', 'aws:Ec2InstanceSourcePrivateIPv4', 'lambda:SourceFunctionArn', 'ssm:SourceInstanceArn', 'glue:RoleAssumedBy', 'glue:CredentialIssuingService', 'aws:ChatbotSourceArn', 'aws:FederatedProvider', 'saml:sub', 'saml:namequalifier', 'accounts.google.com:aud', 'graph.facebook.com:id', 'identitystore:UserId'];
    for (const key of keys) {
      for (const s of eachWay(key, 'x', 'y')) await refused('user', s);
      await accepted('user', { said: says({ [key]: null }) });
      await accepted('role', { said: says({ [key]: 'x' }) });
      expect(await outcome('user', doc(allow({ StringEquals: { [key]: 'x' } })), { said: [environment(key)] })).toEqual(['VERIFIED', 'UNKNOWN', null]);
      // An address is not compared with a text.
      if (key !== 'aws:Ec2InstanceSourcePrivateIPv4') expect(await outcome('role', doc(allow({ StringEquals: { [key]: 'x' } })), { said: [environment(key)] })).toEqual(['VERIFIED', 'CONDITIONAL', key.toLowerCase()]);
    }
    await refused('user', { said: says({ [DELIVERY]: '2.0' }) });
    // The evaluator does not read these where they are absent; no condition is about them here.
    for (const key of ['codebuild:BuildArn', 'codebuild:ProjectArn', 'aws:CrossPartitionSourceRegion', 'saml:aud', 'token.actions.githubusercontent.com:sub', 'identitystore:IdentityStoreArn', 'aws:SourceIdentity', 'aws:OriginIdentity/InitialAWSSessionIssueTime']) await refused('user', { said: says({ [key]: 'x' }) }, []);
    // The name of a tag can look like the key of a provider.
    await accepted('user', { said: says({ 'aws:PrincipalTag/example.com:aud': 'x' }) });
  });

  it('that are long-term do not say that no second factor was used', async () => {
    for (const s of eachWay(MFA, 'false', 'true', { [ISSUED]: null })) await refused('user', s);
    await refused('user', { said: says({ [MFA]: 'false' }), domains: [among(ISSUED, [NOON, null])] });
    // The call itself can bring one, and temporary credentials can say that there was none.
    await accepted('user', { said: says({ [MFA]: 'true', [ISSUED]: null }) });
    await accepted('user', { said: says({ [MFA]: null, [ISSUED]: null }) });
    await accepted('user', { said: says({ [MFA]: 'false' }) });
    await accepted('user', { said: says({ [MFA]: 'false', [ISSUED]: NOON }) });
    const needed = doc(allow({ Bool: { [MFA]: 'true' } }));
    expect(await outcome('user', needed, { said: [environment(MFA)] })).toEqual(['VERIFIED', 'CONDITIONAL', MFA.toLowerCase()]);
    expect(await outcome('user', needed, { said: [environment(MFA), assumed(ISSUED, null)] })).toEqual(['VERIFIED', 'UNKNOWN', null]);
  });

  it('come from one origin', async () => {
    const origins = [INSTANCE, 'lambda:SourceFunctionArn', 'ssm:SourceInstanceArn', 'glue:RoleAssumedBy', 'aws:ChatbotSourceArn', 'saml:sub', 'accounts.google.com:aud'];
    for (const [i, key] of origins.entries()) {
      const other = origins[(i + 1) % origins.length] ?? '';
      for (const who of ROLES) {
        for (const s of eachWay(key, 'x', 'y', { [other]: 'x' })) await refused(who, s);
        await accepted(who, { said: says({ [key]: 'x', [other]: null }) });
        expect(await outcome(who, doc(allow({ StringEquals: { [key]: 'x' } })), { said: [environment(key), assumed(other, 'x')] })).toEqual(['VERIFIED', 'UNKNOWN', null]);
      }
    }
    await refused('role', { said: says({ 'codebuild:BuildArn': 'x', 'lambda:SourceFunctionArn': 'x' }) }, []);
    // A key that says nothing of an origin is no other origin.
    for (const [key, value] of [['aws:PrincipalTag/team', 'blue'], ['aws:RequestedRegion', 'eu-south-1'], ['aws:SourceIdentity', 'someone'], [ISSUED, NOON]] as const) {
      const s = { said: says({ 'lambda:SourceFunctionArn': 'x', [key]: value }) };
      if (key !== 'aws:SourceIdentity') await accepted('role', s);
      else expect((await classified('role', doc(allow()), s)).classification.reasons.map((r) => r.code)).not.toContain('context-inconsistent-with-evidence');
    }
    // Two keys of one origin.
    await accepted('role', { said: says({ 'glue:RoleAssumedBy': 'glue.amazonaws.com', 'glue:CredentialIssuingService': 'glue.amazonaws.com' }) });
    await accepted('role', { said: says({ 'saml:sub': 'x', 'saml:namequalifier': 'y' }) });
    await accepted('role', { said: says({ [INSTANCE]: AN_INSTANCE, [DELIVERY]: '2.0', 'aws:Ec2InstanceSourceVpc': 'vpc-1' }) });
  });

  it('of an instance say which one and how they were delivered, or neither', async () => {
    for (const who of ROLES) {
      await refused(who, { said: says({ [INSTANCE]: AN_INSTANCE, [DELIVERY]: null }) });
      await refused(who, { said: says({ [INSTANCE]: null, [DELIVERY]: '2.0' }) });
      await refused(who, { said: says({ [INSTANCE]: null }), domains: [among(DELIVERY, ['1.0'])] });
      await refused(who, { said: says({ [DELIVERY]: '2.0' }), domains: [among(INSTANCE, [AN_INSTANCE, null])] });
      await accepted(who, { said: says({ [INSTANCE]: null, [DELIVERY]: null }) });
      await accepted(who, { said: says({ [INSTANCE]: AN_INSTANCE, [DELIVERY]: '1.0' }) });
      await accepted(who, { said: says({ [INSTANCE]: AN_INSTANCE }) });
    }
    const there = doc(allow({ StringEquals: { [INSTANCE]: AN_INSTANCE } }));
    expect(await outcome('role', there, { said: [environment(INSTANCE)] })).toEqual(['VERIFIED', 'CONDITIONAL', INSTANCE.toLowerCase()]);
    expect(await outcome('role', there, { said: [environment(INSTANCE), assumed(DELIVERY, null)] })).toEqual(['VERIFIED', 'UNKNOWN', null]);
    // With the one the other is always there, and is no longer a question.
    expect(await outcome('role', doc(allow({ Null: { [INSTANCE]: 'false' } })), { said: [environment(INSTANCE), assumed(DELIVERY, '2.0')] })).toEqual(['VERIFIED', 'VALIDATED', null]);
    const delivered = doc(allow({ NumericEquals: { [DELIVERY]: '2.0' } }));
    expect(await outcome('role', delivered, { said: [environment(DELIVERY)] })).toEqual(['VERIFIED', 'CONDITIONAL', DELIVERY.toLowerCase()]);
    expect(await outcome('role', delivered, { said: [environment(DELIVERY), assumed(INSTANCE, null)] })).toEqual(['VERIFIED', 'UNKNOWN', null]);
  });
});

describe('a request', () => {
  const lawful: Values = { [NOW]: NOON, [EPOCH]: inSeconds(NOON), 'aws:RequestedRegion': 'eu-south-1', 'aws:SecureTransport': 'true', 'aws:ViaAWSService': 'false', 'aws:UserAgent': 'aws-cli/2.0', 'sts:RoleSessionName': 'job' };

  it('always has its time, its Region, its transport, its agent and the name of the session', async () => {
    for (const who of ALL) {
      for (const [key, value] of Object.entries(lawful)) {
        for (const s of eachWay(key, null, value ?? '')) await refused(who, s);
        await accepted(who, { said: says({ [key]: value }) });
        expect(await outcome(who, doc(allow({ Null: { [key]: 'false' } })), { domains: [among(key, [value])] })).toEqual(['VERIFIED', 'VALIDATED', null]);
      }
    }
    // Said to vary, it is still there.
    for (const key of [NOW, 'aws:RequestedRegion', 'aws:UserAgent', 'sts:RoleSessionName']) expect(await outcome('role', doc(allow({ Null: { [key]: 'false' } })), { said: [environment(key)] })).toEqual(['VERIFIED', 'VALIDATED', null]);
  });

  it('has one value of a key that AWS documents with one, and no list', async () => {
    const lists: readonly [string, readonly string[], object, readonly Who[]][] = [
      ['aws:RequestedRegion', ['eu-west-1', 'us-east-1'], { 'ForAnyValue:StringEquals': { 'aws:RequestedRegion': 'eu-west-1' } }, ALL],
      ['aws:SourceIp', ['203.0.113.1', '198.51.100.1'], { 'ForAnyValue:IpAddress': { 'aws:SourceIp': '203.0.113.0/24' } }, ALL],
      [NOW, [NOON, after(86_400)], { 'ForAllValues:DateGreaterThan': { [NOW]: after(-1) } }, ALL],
      ['aws:SecureTransport', ['true', 'true'], { 'ForAnyValue:Bool': { 'aws:SecureTransport': 'true' } }, ALL],
      [MFA, ['true', 'false'], { 'ForAnyValue:Bool': { [MFA]: 'true' } }, ['user']],
      ['sts:RoleSessionName', ['aa', 'bb'], { 'ForAnyValue:StringEquals': { 'sts:RoleSessionName': 'aa' } }, ALL],
      ['aws:PrincipalTag/team', ['blue', 'red'], { 'ForAnyValue:StringEquals': { 'aws:PrincipalTag/team': 'blue' } }, ALL],
      ['aws:SourceArn', ['arn:x', 'arn:y'], { 'ForAnyValue:StringEquals': { 'aws:SourceArn': 'arn:x' } }, ALL],
      ['lambda:SourceFunctionArn', ['x', 'y'], { 'ForAnyValue:StringEquals': { 'lambda:SourceFunctionArn': 'x' } }, ROLES],
      ['saml:sub', ['x', 'y'], { 'ForAnyValue:StringEquals': { 'saml:sub': 'x' } }, ROLES],
    ];
    for (const [key, values, condition, callers] of lists) for (const who of callers) {
      await refused(who, { said: [assumed(key, [...values])] });
      await refused(who, { said: [assumed(key, [values[0] ?? ''])] });
      await refused(who, { domains: [{ ...among(key, values), valued: 'multi' }] });
      expect(await outcome(who, doc(allow(condition)), { said: [assumed(key, [...values])] }), key).toEqual(['VERIFIED', 'UNKNOWN', null]);
      // Said to vary, it does not go through the sets of a list.
      expect(await outcome(who, doc(allow(condition)), { said: [environment(key)] }), key).toEqual(['VERIFIED', 'UNKNOWN', null]);
    }
    // Keys that hold several, by the lists of AWS, or that no list here judges.
    const some = (key: string, value: string): object => doc(allow({ 'ForAnyValue:StringEquals': { [key]: value } }));
    // The evaluator does not read the first two, so no condition is about them here.
    for (const key of ['saml:edupersonaffiliation', 'accounts.google.com:amr', 'aws:CalledVia']) expect(await outcome('role', doc(allow()), { said: [assumed(key, ['x', 'y'])] }), key).toEqual(['VERIFIED', 'VALIDATED', null]);
    expect(await outcome('role', some('aws:CalledVia', 'x'), { said: [assumed('aws:CalledVia', ['x', 'y'])] })).toEqual(['VERIFIED', 'VALIDATED', null]);
    expect(await outcome('role', some('aws:CalledVia', 'x'), { said: [environment('aws:CalledVia')] })).toEqual(['VERIFIED', 'CONDITIONAL', 'aws:calledvia']);
  });

  it('has no list of such a key for the verifier either when the engine takes it for one', async () => {
    const region = 'aws:requestedregion';
    const lists = MULTIVALUED_KEYS as Set<string>;
    const mistaken = async (key: string, s: Said) => {
      lists.add(region);
      try {
        return await classified('role', doc(allow({ 'ForAnyValue:StringEquals': { [key]: 'eu-west-1' } })), s);
      } finally {
        lists.delete(region);
      }
    };
    const { input, classification } = await mistaken('aws:RequestedRegion', { said: [environment('aws:RequestedRegion')] });
    expect(classification.engineStatus).toBe('depends-on-context');
    const e = await exposeClassification(classification, input);
    expect(e.ok ? [e.value.verification.verificationStatus, e.value.outcome] : []).toEqual(['FAILED', 'UNKNOWN']);
    // The same claim about a key that holds a list stands.
    const right = await classified('role', doc(allow({ 'ForAnyValue:StringEquals': { 'aws:CalledVia': 'eu-west-1' } })), { said: [environment('aws:CalledVia')] });
    expect([right.classification.engineStatus, right.verification.verificationStatus, right.outcome]).toEqual(['depends-on-context', 'VERIFIED', 'CONDITIONAL']);
  });

  it('has a time that is read as one', async () => {
    for (const who of ALL) for (const [key, good] of [[NOW, NOON], [EPOCH, inSeconds(NOON)], [ISSUED, NOON]] as const) {
      for (const value of ['soon', 'true', '2026-13-01T00:00:00Z']) {
        for (const s of eachWay(key, value, good)) await refused(who, s);
        expect(await outcome(who, doc(allow({ Null: { [key]: 'false' } })), { said: [assumed(key, value)] })).toEqual(['VERIFIED', 'UNKNOWN', null]);
      }
      await accepted(who, { said: says({ [key]: good }) });
    }
  });

  it('reaches AWS STS only over TLS', async () => {
    const TLS = 'aws:SecureTransport';
    for (const who of ALL) for (const s of eachWay(TLS, 'false', 'true')) await refused(who, s);
    const needed = doc(allow({ Bool: { [TLS]: 'true' } }));
    expect(await outcome('role', needed, { said: [assumed(TLS, 'true')] })).toEqual(['VERIFIED', 'VALIDATED', null]);
    expect(await outcome('role', needed, { domains: [among(TLS, ['true'])] })).toEqual(['VERIFIED', 'VALIDATED', null]);
    // The key does not decide: one of its two states does not occur.
    expect(await outcome('role', needed, { said: [environment(TLS)] })).toEqual(['VERIFIED', 'UNKNOWN', null]);
    expect(await outcome('role', doc(allow(), deny({ Bool: { [TLS]: 'false' } })), { said: [environment(TLS)] })).toEqual(['VERIFIED', 'UNKNOWN', null]);
  });

  it('reaches IAM and AWS KMS only over TLS too, and not every other service', () => {
    const asked = (action: string): RequestSpec => ({ ...(request('role', doc(allow()), {}).spec as RequestSpec), action });
    const allowsFalse = (action: string): boolean[] => [
      documentedBounds('aws:securetransport', asked(action), false).every((b) => b.fits('false')),
      canHave('aws:securetransport', ['false'], false, asked(action)),
      !takesTooMuch('aws:securetransport', [], false, asked(action)),
    ];
    for (const action of ['sts:AssumeRole', 'iam:PutRolePolicy', 'IAM:AttachRolePolicy', 'kms:Decrypt']) expect([action, ...allowsFalse(action)]).toEqual([action, false, false, false]);
    // Amazon EC2 asks for the passing of a role in a request that it gets itself.
    for (const action of ['s3:GetObject', 'ec2:RunInstances', 'iam:PassRole', 'IAM:passrole', 'kmsx:Decrypt']) expect([action, ...allowsFalse(action)]).toEqual([action, true, true, true]);
  });

  it('has a list only for the keys of AWS KMS and Amazon S3 that hold one', () => {
    for (const key of ['kms:viaservice', 'kms:keyorigin', 's3:prefix', 's3:x-amz-acl']) expect([key, holdsOne(key), isSingle(key)]).toEqual([key, true, true]);
    for (const key of ['kms:resourcealiases', 'kms:encryptioncontextkeys', 's3:requestobjecttagkeys', 'accounts.google.com:amr', 'dynamodb:attributes']) expect([key, holdsOne(key), isSingle(key)]).toEqual([key, false, false]);
  });

  const long = 'a'.repeat(65);
  it.each<[string, readonly string[], readonly string[], readonly Who[]]>([
    ['aws:RequestedRegion', ['nowhere', 'eu-south', 'EU-SOUTH-1', 'eu-south-1a', ''], ['us-east-1', 'us-gov-west-1', 'cn-north-1', 'ap-southeast-4'], ALL],
    ['sts:RoleSessionName', ['x', long, 'a b', 'a/b', ''], ['ab', 'a'.repeat(64), 'me@example.com', 'a_b=c,d.e+f-g'], ALL],
    ['sts:ExternalId', ['x', 'a'.repeat(1225), 'a b', ''], ['ab', 'a'.repeat(1224), 'urn:x/y'], ALL],
    ['aws:ViaAWSService', ['yes', 'True', '1', ''], ['true', 'false'], ALL],
    ['aws:PrincipalTag/team', ['v'.repeat(257)], ['v'.repeat(256), ''], ALL],
    ['aws:ResourceTag/team', ['v'.repeat(257)], ['v'.repeat(256), ''], ALL],
    [`aws:PrincipalTag/${'k'.repeat(129)}`, ['v'], [], ALL],
    [`aws:PrincipalTag/${'k'.repeat(128)}`, [], ['v'], ALL],
    [AGE, ['-5', '1.5', 'short', '129601'], ['0', '129600'], ['user']],
    [DELIVERY, ['3.0', '0', '1.5', 'v2'], ['1.0', '2.0', '2'], ROLES],
    ['aws:SourceIp', ['10.0.0.1', '172.16.5.4', '172.31.255.255', '192.168.1.1', '127.0.0.1', '169.254.169.254', '100.64.0.1', '0.0.0.1', '224.0.0.1', '255.255.255.255', '::1', 'fe80::1', 'fd00::1', 'hello', '7', '203.0.113.0/24', '0.0.0.0/0', '::ffff:8.8.8.8'], ['8.8.8.8', '172.15.0.1', '172.32.0.1', '100.128.0.1', '203.0.113.7', '223.255.255.255', '2001:db8::1', '3fff::1'], ALL],
  ])('has %s only in the form that AWS writes', async (key, bad, good, callers) => {
    const other = good[0] ?? 'v';
    for (const who of callers) {
      for (const value of bad) for (const s of eachWay(key, value, other).filter((x) => value !== '' || x.domains === undefined)) await refused(who, s);
      for (const value of good) await accepted(who, { said: says({ [key]: value }) });
      if (good.length > 1) await accepted(who, { domains: [among(key, good.filter((v) => v !== ''))] });
    }
  });

  // The value of the policy is one that no request has: it would split the key where nothing varies.
  it.each<[Who, object, string, boolean]>([
    ['role', { StringEquals: { 'aws:RequestedRegion': 'nowhere' } }, 'aws:requestedregion', false],
    ['role', { StringNotEquals: { 'aws:RequestedRegion': 'nowhere' } }, 'aws:requestedregion', false],
    ['role', { StringEquals: { 'aws:RequestedRegion': 'eu-south-1' } }, 'aws:requestedregion', true],
    ['role', { StringLike: { 'aws:RequestedRegion': 'eu-*' } }, 'aws:requestedregion', true],
    ['role', { StringEquals: { 'sts:ExternalId': 'x' } }, 'sts:externalid', false],
    ['role', { StringEquals: { 'sts:ExternalId': 'xy' } }, 'sts:externalid', true],
    ['role', { IpAddress: { 'aws:SourceIp': '10.0.0.0/8' } }, 'aws:sourceip', false],
    ['role', { IpAddress: { 'aws:SourceIp': '172.16.0.0/11' } }, 'aws:sourceip', true],
    ['role', { IpAddress: { 'aws:SourceIp': 'fd00::/8' } }, 'aws:sourceip', false],
    ['role', { IpAddress: { 'aws:SourceIp': '2001:db8::/32' } }, 'aws:sourceip', true],
    ['role', { IpAddress: { 'aws:SourceIp': '::/2' } }, 'aws:sourceip', true],
    ['role', { IpAddress: { 'aws:SourceIp': '::/1' } }, 'aws:sourceip', true],
    ['role', { IpAddress: { 'aws:SourceIp': '8000::/1' } }, 'aws:sourceip', false],
    ['role', { IpAddress: { 'aws:SourceIp': '4000::/2' } }, 'aws:sourceip', false],
    ['role', { NumericEquals: { [DELIVERY]: '3' } }, DELIVERY.toLowerCase(), false],
    ['role', { NumericEquals: { [DELIVERY]: ['1', '2'] } }, DELIVERY.toLowerCase(), false],
    ['user', { NumericLessThan: { [AGE]: '3600' } }, AGE.toLowerCase(), true],
    ['user', { NumericLessThan: { [AGE]: '129601' } }, AGE.toLowerCase(), false],
    ['user', { NumericLessThan: { [AGE]: '-1' } }, AGE.toLowerCase(), false],
  ])('%s: %j on a key that varies', async (who, condition, key, decides) => {
    const names = Object.values(condition).flatMap((c) => Object.keys(c as object));
    const s: Said = { said: [...names.map((n) => environment(n)), ...(names.includes(AGE) ? [assumed(MFA, 'true')] : [])] };
    expect(await outcome(who, doc(allow(condition)), s)).toEqual(['VERIFIED', ...(decides ? ['CONDITIONAL', key] : ['UNKNOWN', null])]);
  });

  it('is not split over two keys that limit each other', async () => {
    const pairs: readonly [Who, string, string, string, string][] = [
      ['role', NOW, NOON, ISSUED, after(-60)],
      ['role', EPOCH, inSeconds(NOON), ISSUED, after(-60)],
      ['user', MFA, 'true', ISSUED, NOON],
      ['role', INSTANCE, 'x', DELIVERY, '2.0'],
      ['role', INSTANCE, 'x', 'lambda:SourceFunctionArn', 'x'],
    ];
    for (const [who, a, x, b, y] of pairs) {
      for (const s of [{ domains: [among(a, [x]), among(b, [y])] }, { domains: [among(a, [x])], said: [environment(b)] }, { domains: [among(b, [y])], said: [environment(a)] }]) await refused(who, s);
      // Read alone, each has its domain.
      expect(await outcome(who, whatever([a]), { domains: [among(a, [x]), among(b, [y])] })).toEqual(['VERIFIED', 'VALIDATED', null]);
    }
  });
});
