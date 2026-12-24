// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M2b.3: evidence-aware request conclusions end to end (snapshot → resolver
 * → context → real worker from dist → conclusion), with the acceptance
 * obligations P1–P7 recorded on every conclusion.
 *
 * Since M2b-R1 the default principal is an IAM role: an IAM user can inherit
 * group policies that M1 does not record, so user tests are kept for the
 * group rules and for robust explicit denials only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { RequestConclusion, type DeclaredContextEntry, type ObligationId, type RequestSpec } from '../../src/domain/index.js';
import { evaluateRequest, type EvaluationOutcome } from '../../src/validation/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import { MemoryStore } from './memory-store.js';
import { spec } from './support.js';
import { MEMBER, MGMT, OUTSIDE, ORG_ID, buildWorld, standardAttachments, standardOrg, standardOrgPolicies, type WorldSpec } from './world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(async () => {
  await evaluator.dispose();
});

const USER = `arn:aws:iam::${MEMBER}:user/alice`;
/** Default principal: an IAM role (no group membership exists for roles, M2b-R1). */
const APP = `arn:aws:iam::${MEMBER}:role/app`;
const TRUST = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }] };
const QUEUE = `arn:aws:sqs:us-east-1:${MEMBER}:orders`;
const doc = (...statements: object[]): object => ({ Version: '2012-10-17', Statement: statements });
const ALLOW_SEND = doc({ Sid: 'AllowSend', Effect: 'Allow', Action: 'sqs:SendMessage', Resource: QUEUE });

function standalone(overrides: Partial<WorldSpec> = {}): WorldSpec {
  return {
    accounts: [{ id: MEMBER, membership: 'not-member' }],
    principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { send: ALLOW_SEND }, boundary: null }],
    resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: null }],
    ...overrides,
  };
}
function member(overrides: Partial<WorldSpec> = {}, extra: Parameters<typeof standardAttachments>[1] = {}, policies = standardOrgPolicies()): WorldSpec {
  return {
    accounts: [
      { id: MGMT, membership: 'member' },
      { id: MEMBER, membership: 'member' },
    ],
    org: standardOrg(),
    orgPolicies: policies,
    attachments: standardAttachments([MEMBER, MGMT], extra),
    principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { send: ALLOW_SEND }, boundary: null }],
    resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: null }],
    ...overrides,
  };
}

async function run(world: WorldSpec, overrides: Partial<RequestSpec> = {}, store?: (s: MemoryStore) => Partial<RequestSpec>): Promise<Extract<EvaluationOutcome, { kind: 'concluded' }>> {
  const w = buildWorld(world);
  const memory = MemoryStore.of(w.files);
  const extra = store?.(memory) ?? {};
  const out = await evaluateRequest({ snapshot: w.snapshot, spec: spec({ principalArn: APP, ...overrides, ...extra }), store: memory, evaluator });
  if (out.kind !== 'concluded') throw new Error(`rejected: ${out.issues.join('; ')}`);
  expect(RequestConclusion.safeParse(out.conclusion).success).toBe(true);
  return out;
}
const summary = (o: { conclusion: RequestConclusion }): string => {
  const r = o.conclusion.result;
  return r.kind === 'error' ? `ERROR:${r.stage}:${r.code}` : r.conclusion === 'DENY' ? `DENY:${r.denyBasis ?? ''}` : r.conclusion;
};
const obligation = (o: { conclusion: RequestConclusion }, id: ObligationId): string => o.conclusion.obligations.find((x) => x.obligation === id)?.disposition ?? 'missing';
const codes = (o: { conclusion: RequestConclusion }): string[] => o.conclusion.blockers.map((b) => b.code);

describe('raw evaluator decisions are not conclusions', () => {
  it('ALLOW only with complete deny-capable sources and verified grants', async () => {
    const o = await run(standalone());
    expect(summary(o)).toBe('ALLOW');
    expect(o.conclusion.result).toMatchObject({ decisive: [{ policyClass: 'identity', policyName: 'identity:inline:send', statementId: 'AllowSend' }] });
    expect(o.conclusion.provenance.run?.observation).toMatchObject({ decision: 'Allowed' });
    expect(o.conclusion.obligations.map((x) => x.obligation)).toEqual(['P1', 'P2', 'P3', 'P4', 'P5', 'P6', 'P7', 'P8']);
  });

  it('never concludes ALLOW from an evaluator Allow while a deny-capable class is unknown (VPC endpoint, session policy)', async () => {
    const o = await run(standalone(), { network: { state: 'unknown' } });
    expect(o.conclusion.provenance.run?.observation).toMatchObject({ decision: 'Allowed' });
    expect(summary(o)).toBe('UNKNOWN');
    expect(codes(o)).toEqual(['deny-sources-incomplete']);
  });

  it('P1: an Allow over a material unknown key is UNKNOWN; a concrete declared value makes it definitive', async () => {
    const conditional = doc({ Sid: 'TeamOnly', Effect: 'Allow', Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { StringEquals: { 'aws:PrincipalTag/team': 'blue' } } });
    const unknown = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { send: conditional }, boundary: null }] }));
    expect(summary(unknown)).toBe('UNKNOWN');
    expect(codes(unknown)).toContain('material-unknown-key');
    expect(obligation(unknown, 'P1')).toBe('blocks-conclusion');
    const declared: DeclaredContextEntry = { key: 'aws:PrincipalTag/team', value: { state: 'present', value: 'blue' }, justification: { kind: 'declared-assumption', assumptionId: 'tag-team' } };
    const known = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { send: conditional }, boundary: null }] }), { declaredContext: [declared] });
    expect(summary(known)).toBe('ALLOW');
    expect(obligation(known, 'P1')).toBe('satisfied');
  });

  it('DENY with a robust explicit Deny regardless of other incomplete classes; UNKNOWN when the Deny depends on an unknown key', async () => {
    const deny = doc({ Sid: 'NoSend', Effect: 'Deny', Action: 'sqs:SendMessage', Resource: '*' });
    const o = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { send: ALLOW_SEND, deny }, boundary: null }] }), { network: { state: 'unknown' } });
    expect(summary(o)).toBe('DENY:robust-explicit-deny');
    expect(o.conclusion.result).toMatchObject({ decisive: [{ policyName: 'identity:inline:deny', statementId: 'NoSend' }] });
    const conditional = doc({ Sid: 'NoSendOffNet', Effect: 'Deny', Action: 'sqs:SendMessage', Resource: '*', Condition: { NotIpAddress: { 'aws:SourceIp': '203.0.113.0/24' } } });
    const u = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { send: ALLOW_SEND, deny: conditional }, boundary: null }] }));
    expect(summary(u)).toBe('UNKNOWN');
  });

  it('implicit DENY only with complete grant sources; incomplete grant sources keep it UNKNOWN', async () => {
    const none = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: {}, boundary: null }] }));
    expect(summary(none)).toBe('DENY:implicit-deny-complete-grant-sources');
    const truncated = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: {}, boundary: null, listings: 'truncated' }] }));
    expect(summary(truncated)).toBe('UNKNOWN');
    expect(codes(truncated)).toContain('grant-sources-incomplete');
    const unobservedQueuePolicy = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: {}, boundary: null }], resources: [{ arn: QUEUE, type: 'queue', account: MEMBER }] }));
    expect(summary(unobservedQueuePolicy)).toBe('UNKNOWN');
  });

  it('keeps unmodelled grant and deny sources visible (KMS grants, S3 Block Public Access)', async () => {
    const key = `arn:aws:kms:us-east-1:${MEMBER}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
    const keyPolicy = doc({ Sid: 'Root', Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:root` }, Action: 'kms:*', Resource: '*' });
    const kms = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: {}, boundary: null }], resources: [{ arn: key, type: 'key', account: MEMBER, policy: keyPolicy }] }), { action: 'kms:Decrypt', resourceArn: key });
    expect(summary(kms)).toBe('UNKNOWN');
    expect(codes(kms)).toContain('unmodelled-grant-source');
    const bucket = 'arn:aws:s3:::data';
    const s3 = await run(
      standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { get: doc({ Sid: 'Get', Effect: 'Allow', Action: 's3:GetObject', Resource: `${bucket}/*` }) }, boundary: null }], resources: [{ arn: bucket, type: 'bucket', account: MEMBER, region: null, policy: null }] }),
      { action: 's3:GetObject', resourceArn: `${bucket}/k` },
    );
    expect(summary(s3)).toBe('UNKNOWN');
    expect(codes(s3)).toEqual(['object-owner-not-declared']);
  });
});

describe('acceptance obligations', () => {
  const ROLE = `arn:aws:iam::${MEMBER}:role/AppRole`;
  const SESSION = `arn:aws:sts::${MEMBER}:assumed-role/AppRole/app-session`;
  const sessionWorld = (queuePolicy: object, identity: Record<string, object> = {}): WorldSpec =>
    standalone({ principals: [{ arn: ROLE, type: 'role', inline: identity, boundary: null, trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }) }], sessions: [{ arn: SESSION, roleArn: ROLE, sessionName: 'app-session' }], resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: queuePolicy }] });
  const sessionPolicy = JSON.stringify(doc({ Sid: 'SessionAllowReceive', Effect: 'Allow', Action: 'sqs:ReceiveMessage', Resource: '*' }));
  const declareSession = (s: MemoryStore): Partial<RequestSpec> => {
    const refs = s.add(sessionPolicy);
    if (refs.canonical === null) throw new Error('unreachable');
    return { principalArn: SESSION, sessionPolicy: { state: 'declared', assumptionId: 'session-policy', document: { raw: refs.raw, canonical: refs.canonical } } };
  };

  it('P2: SESS-04 (resource policy names the session ARN) is UNKNOWN, never the evaluator Deny', async () => {
    const queue = doc({ Sid: 'QueueAllowSession', Effect: 'Allow', Principal: { AWS: SESSION }, Action: 'sqs:SendMessage', Resource: QUEUE });
    const o = await run(sessionWorld(queue), {}, declareSession);
    expect(o.conclusion.provenance.run?.observation).toMatchObject({ decision: 'ImplicitlyDenied' });
    expect(summary(o)).toBe('UNKNOWN');
    expect(codes(o)).toContain('session-arn-grant');
    expect(obligation(o, 'P2')).toBe('blocks-conclusion');
    for (const principal of ['*', { AWS: `arn:aws:sts::${MEMBER}:assumed-role/AppRole/*` }]) {
      const variant = await run(sessionWorld(doc({ Sid: 'Q', Effect: 'Allow', Principal: principal, Action: 'sqs:SendMessage', Resource: QUEUE })), {}, declareSession);
      expect(summary(variant), JSON.stringify(principal)).toBe('UNKNOWN');
    }
    const byKey = await run(sessionWorld(doc({ Sid: 'Q', Effect: 'Allow', Principal: { AWS: MEMBER }, Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { ArnLike: { 'aws:PrincipalArn': ROLE } } })), {}, declareSession);
    expect(obligation(byKey, 'P2')).toBe('blocks-conclusion');
  });

  it('P2: SESS-05 (resource policy names the role ARN) stays an implicit DENY', async () => {
    const queue = doc({ Sid: 'QueueAllowRole', Effect: 'Allow', Principal: { AWS: ROLE }, Action: 'sqs:SendMessage', Resource: QUEUE });
    const o = await run(sessionWorld(queue, { send: ALLOW_SEND }), {}, declareSession);
    expect(summary(o)).toBe('DENY:implicit-deny-complete-grant-sources');
    expect(obligation(o, 'P2')).toBe('satisfied');
  });

  it('P3: SCPs of the management account and service-linked roles are not applied; unknown membership blocks', async () => {
    const denyAll = { id: 'p-denysqs0001', type: 'SERVICE_CONTROL_POLICY' as const, name: 'DenySqs', awsManaged: false, doc: doc({ Sid: 'NoSqs', Effect: 'Deny', Action: 'sqs:*', Resource: '*' }) };
    const policies = standardOrgPolicies([denyAll]);
    const applied = await run(member({}, { scp: { [MEMBER]: ['p-denysqs0001'] } }, policies));
    expect(summary(applied)).toBe('DENY:robust-explicit-deny');
    expect(applied.conclusion.result).toMatchObject({ decisive: [{ policyClass: 'scp', statementId: 'NoSqs' }] });
    const mgmtUser = `arn:aws:iam::${MGMT}:role/admin`;
    const mgmtQueue = `arn:aws:sqs:us-east-1:${MGMT}:q`;
    const mgmt = await run(
      member({ principals: [{ arn: mgmtUser, type: 'role', trust: TRUST, inline: { send: doc({ Sid: 'S', Effect: 'Allow', Action: 'sqs:SendMessage', Resource: '*' }) }, boundary: null }], resources: [{ arn: mgmtQueue, type: 'queue', account: MGMT, policy: null }] }, { scp: { [MGMT]: ['p-denysqs0001'] } }, policies),
      { principalArn: mgmtUser, resourceArn: mgmtQueue, resourceAccountId: MGMT },
    );
    expect(summary(mgmt)).toBe('ALLOW');
    expect(obligation(mgmt, 'P3')).toBe('satisfied');
    const unknownMembership = await run(member({ accounts: [{ id: MGMT, membership: 'member' }, { id: MEMBER, membership: 'unknown' }] }));
    expect(summary(unknownMembership)).toBe('UNKNOWN');
    expect(obligation(unknownMembership, 'P3')).toBe('blocks-conclusion');
  });

  it('P4: the AWS managed RCP by provenance, a same-named customer RCP as a customer policy (ERROR when it allows), unknown provenance blocks', async () => {
    const managed = await run(member());
    expect(summary(managed)).toBe('ALLOW');
    expect(obligation(managed, 'P4')).toBe('satisfied');
    const sameName = { id: 'p-customer01', type: 'RESOURCE_CONTROL_POLICY' as const, name: 'RCPFullAWSAccess', awsManaged: false, doc: doc({ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' }) };
    const customer = await run(member({}, { rcp: { [MEMBER]: ['p-customer01'] } }, standardOrgPolicies([sameName])));
    expect(summary(customer)).toBe('ERROR:policy-validation:rcp-effect');
    const guard = { id: 'p-orgguard01', type: 'RESOURCE_CONTROL_POLICY' as const, name: 'OrgGuard', awsManaged: false, doc: doc({ Sid: 'OrgOnly', Effect: 'Deny', Principal: '*', Action: 'sqs:*', Resource: '*', Condition: { StringNotEqualsIfExists: { 'aws:PrincipalOrgID': ORG_ID } } }) };
    const outsider = `arn:aws:iam::${OUTSIDE}:user/eve`;
    const crossAccount = member(
      {
        accounts: [{ id: MGMT, membership: 'member' }, { id: MEMBER, membership: 'member' }, { id: OUTSIDE, membership: 'not-member' }],
        principals: [{ arn: outsider, type: 'user', inline: { send: ALLOW_SEND }, boundary: null }],
        resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: doc({ Sid: 'Grant', Effect: 'Allow', Principal: { AWS: outsider }, Action: 'sqs:SendMessage', Resource: QUEUE }) }],
      },
      { rcp: { [MEMBER]: ['p-orgguard01'] } },
      standardOrgPolicies([guard]),
    );
    const blocked = await run(crossAccount, { principalArn: outsider });
    expect(summary(blocked)).toBe('DENY:robust-explicit-deny');
    expect(blocked.conclusion.result).toMatchObject({ decisive: [{ policyClass: 'rcp', statementId: 'OrgOnly' }] });
    const unknownProvenance = { ...guard, id: 'p-unknownprv', awsManaged: 'unknown' as const };
    const unk = await run(member({}, { rcp: { [MEMBER]: ['p-unknownprv'] } }, standardOrgPolicies([unknownProvenance])));
    expect(summary(unk)).toBe('UNKNOWN');
    expect(obligation(unk, 'P4')).toBe('blocks-conclusion');
  });

  it('P5: invalid policies are ERROR, valid unsupported constructs UNKNOWN, supported ones evaluated', async () => {
    const invalid = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { send: ALLOW_SEND, bad: doc({ Effect: 'Deny', Action: 'sqs:SendMessage', Resource: '*', Condition: { StringEqualsSometimes: { 'aws:x': 'y' } } }) }, boundary: null }] }));
    expect(summary(invalid)).toBe('ERROR:policy-validation:condition-operator');
    expect(obligation(invalid, 'P5')).toBe('error');
    const unsupported = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { send: doc({ Effect: 'Allow', Action: 'sqs:SendMessage', Resource: `arn:aws:sqs:us-east-1:${MEMBER}:\${aws:username}` }) }, boundary: null }] }));
    expect(summary(unsupported)).toBe('UNKNOWN');
    expect(obligation(unsupported, 'P5')).toBe('blocks-conclusion');
  });

  it('P5: a condition the pinned evaluator compares otherwise than IAM is UNKNOWN: neither a false ALLOW nor a false DENY', async () => {
    const send = (Effect: string, block: string): object => ({ Effect, Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { IpAddress: { 'aws:SourceIp': block } } });
    const from = async (...inline: object[]): Promise<string> => {
      const o = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { send: doc(...inline) }, boundary: null }] }), {
        declaredContext: [{ key: 'aws:SourceIp', value: { state: 'present', value: '8.8.8.8' }, justification: { kind: 'declared-assumption', assumptionId: 'ip' } }],
      });
      return `${summary(o)} ${obligation(o, 'P5')}`;
    };
    const open = { Effect: 'Allow', Action: 'sqs:SendMessage', Resource: QUEUE };
    // The block of every address holds 8.8.8.8: IAM denies the first request and allows the second.
    expect(await from(open, send('Deny', '0.0.0.0/0'))).toBe('UNKNOWN blocks-conclusion');
    expect(await from(send('Allow', '0.0.0.0/0'))).toBe('UNKNOWN blocks-conclusion');
    expect((await from(open, send('Deny', '0.0.0.0/1'))).startsWith('DENY')).toBe(true);
    expect((await from(send('Allow', '0.0.0.0/1'))).startsWith('ALLOW')).toBe(true);
  });

  it('P6: a duplicate key is an ERROR at the parsing boundary (ERR-10), also for a declared session policy', async () => {
    const dup = '{"Version":"2012-10-17","Statement":[{"Sid":"Dup","Effect":"Deny","Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}]}';
    const o = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { bad: dup }, boundary: null }] }));
    expect(summary(o)).toBe('ERROR:input:policy-document-duplicate-key');
    expect(obligation(o, 'P6')).toBe('error');
    expect(o.conclusion.provenance.run).toBeNull();
    const ROLE2 = `arn:aws:iam::${MEMBER}:role/AppRole`;
    const SESSION2 = `arn:aws:sts::${MEMBER}:assumed-role/AppRole/s1`;
    const session = await run(standalone({ principals: [{ arn: ROLE2, type: 'role', inline: { send: ALLOW_SEND }, boundary: null }], sessions: [{ arn: SESSION2, roleArn: ROLE2, sessionName: 's1' }] }), {}, (s) => {
      const refs = s.add(dup);
      const fake = s.add('{"Version":"2012-10-17","Statement":[]}');
      if (fake.canonical === null) throw new Error('unreachable');
      return { principalArn: SESSION2, sessionPolicy: { state: 'declared', assumptionId: 'sp', document: { raw: refs.raw, canonical: fake.canonical } } };
    });
    expect(summary(session)).toBe('ERROR:input:policy-document-duplicate-key');
  });

  it('P7: an ignored key of another service has no prefix-only proof of irrelevance (KEY-01 after M2b-R2)', async () => {
    const cond = doc({ Sid: 'Conditional', Effect: 'Allow', Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { StringEquals: { 's3:prefix': 'home/' } } });
    const declared: DeclaredContextEntry = { key: 's3:prefix', value: { state: 'present', value: 'home/' }, justification: { kind: 'declared-assumption', assumptionId: 'prefix' } };
    const key01 = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { cond }, boundary: null }] }), { declaredContext: [declared] });
    expect(key01.conclusion.provenance.run?.observation).toMatchObject({ ignoredContextKeys: ['s3:prefix'] });
    expect(summary(key01)).toBe('UNKNOWN');
    expect(codes(key01)).toContain('ignored-context-key');
    expect(obligation(key01, 'P7')).toBe('blocks-conclusion');
  });

  it('operational failures are ERROR conclusions, never decisions', async () => {
    const hanging = new WorkerEvaluator({ workerUrl: new URL(`data:text/javascript,${encodeURIComponent("import { parentPort } from 'node:worker_threads'; parentPort.on('message', () => {});")}`), deadlineMs: 200 });
    const w = buildWorld(standalone());
    const out = await evaluateRequest({ snapshot: w.snapshot, spec: spec({ principalArn: APP }), store: MemoryStore.of(w.files), evaluator: hanging });
    await hanging.dispose();
    expect(out.kind === 'concluded' && summary(out)).toBe('ERROR:operational:timeout');
  });

  it('rejects a specification that violates its contract, and records missing documents as input errors', async () => {
    const w = buildWorld(standalone());
    const rejected = await evaluateRequest({ snapshot: w.snapshot, spec: { ...spec({ principalArn: APP }), completeness: 'complete' }, store: MemoryStore.of(w.files), evaluator });
    expect(rejected.kind).toBe('rejected');
    const empty = await evaluateRequest({ snapshot: w.snapshot, spec: spec({ principalArn: APP }), store: new MemoryStore(), evaluator });
    expect(empty.kind === 'concluded' && summary(empty)).toBe('ERROR:input:document-unavailable');
  });
});

describe('defects found by the M2b.4 normative run (regression)', () => {
  const ROLE = `arn:aws:iam::${MEMBER}:role/AppRole`;
  const SESSION = `arn:aws:sts::${MEMBER}:assumed-role/AppRole/app-session`;

  it('attributes an explicit Deny of a declared session policy to that policy, so it is a robust DENY (v0.1 SESS-06)', async () => {
    const world = standalone({ principals: [{ arn: ROLE, type: 'role', inline: { send: ALLOW_SEND }, boundary: null, trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }) }], sessions: [{ arn: SESSION, roleArn: ROLE, sessionName: 'app-session' }] });
    const o = await run(world, {}, (s) => {
      const refs = s.add(JSON.stringify(doc({ Sid: 'All', Effect: 'Allow', Action: '*', Resource: '*' }, { Sid: 'SessionDenySend', Effect: 'Deny', Action: 'sqs:SendMessage', Resource: '*' })));
      if (refs.canonical === null) throw new Error('unreachable');
      return { principalArn: SESSION, sessionPolicy: { state: 'declared', assumptionId: 'sp', document: { raw: refs.raw, canonical: refs.canonical } } };
    });
    expect(summary(o)).toBe('DENY:robust-explicit-deny');
    expect(o.conclusion.result).toMatchObject({ decisive: [{ policyClass: 'session', policyName: 'session', statementId: 'SessionDenySend', statementIndex: 1 }] });
  });

  it('accepts the AWS managed RCP that the evaluator adds next to a customer RCP as a verified filter pass (v0.1 RCP-02)', async () => {
    const guard = { id: 'p-orgguard01', type: 'RESOURCE_CONTROL_POLICY' as const, name: 'OrgGuard', awsManaged: false, doc: doc({ Sid: 'OrgOnly', Effect: 'Deny', Principal: '*', Action: 'sqs:*', Resource: '*', Condition: { StringNotEqualsIfExists: { 'aws:PrincipalOrgID': ORG_ID } } }) };
    const o = await run(member({}, { rcp: { [MEMBER]: ['p-orgguard01'] } }, standardOrgPolicies([guard])));
    expect(o.conclusion.provenance.run?.observation).toMatchObject({ grants: expect.arrayContaining([expect.objectContaining({ policyClass: 'rcp', policyName: 'aws-managed-rcp:RCPFullAWSAccess' })]) as unknown });
    expect(summary(o)).toBe('ALLOW');
    expect(o.conclusion.result).toMatchObject({ decisive: expect.arrayContaining([expect.objectContaining({ policyClass: 'identity', statementId: 'AllowSend' })]) as unknown });
    expect(o.conclusion.result.kind === 'conclusion' && o.conclusion.result.decisive.some((d) => d.policyName === 'aws-managed-rcp:RCPFullAWSAccess')).toBe(false);
  });

  it('does not ask for KMS key-manager evidence when the key account is standalone (v0.1 KMS-02); a member account still needs it', async () => {
    const key = `arn:aws:kms:us-east-1:${MEMBER}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
    const keyPolicy = doc({ Sid: 'Root', Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:root` }, Action: 'kms:*', Resource: '*' });
    const decrypt = doc({ Sid: 'AllowDecrypt', Effect: 'Allow', Action: 'kms:Decrypt', Resource: key });
    const overrides = { principals: [{ arn: APP, type: 'role' as const, trust: TRUST, inline: { decrypt }, boundary: null }], resources: [{ arn: key, type: 'key', account: MEMBER, policy: keyPolicy }] };
    expect(summary(await run(standalone(overrides), { action: 'kms:Decrypt', resourceArn: key }))).toBe('ALLOW');
    const inOrg = await run(member(overrides), { action: 'kms:Decrypt', resourceArn: key });
    expect(summary(inOrg)).toBe('UNKNOWN');
    expect(inOrg.conclusion.blockers[0]?.message).toContain('rcp');
  });
});

describe('AC-P7: an ignored key referenced by an Allow or by a Deny', () => {
  const key = 's3:prefix';
  const declared: DeclaredContextEntry = { key, value: { state: 'present', value: 'x' }, justification: { kind: 'declared-assumption', assumptionId: 'other-service-key' } };

  it('is UNKNOWN without a documented applicability rule when an Allow references it', async () => {
    const cond = doc({ Sid: 'Cond', Effect: 'Allow', Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { StringEquals: { [key]: 'x' } } });
    const o = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { cond }, boundary: null }] }), { declaredContext: [declared] });
    expect(o.conclusion.provenance.run?.observation).toMatchObject({ ignoredContextKeys: [key] });
    expect(summary(o)).toBe('UNKNOWN');
    expect(codes(o)).toContain('ignored-context-key');
    expect(obligation(o, 'P7')).toBe('blocks-conclusion');
  });

  it('is UNKNOWN without a documented applicability rule when a Deny references it, even though the evaluator allows', async () => {
    const guard = doc({ Sid: 'Guard', Effect: 'Deny', Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { StringEquals: { [key]: 'x' } } });
    const o = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { send: ALLOW_SEND, guard }, boundary: null }] }), { declaredContext: [declared] });
    expect(o.conclusion.provenance.run?.observation).toMatchObject({ ignoredContextKeys: [key] });
    expect(summary(o)).toBe('UNKNOWN');
    expect(obligation(o, 'P7')).toBe('blocks-conclusion');
  });
});

describe('M2b-R1: policies inherited from IAM groups', () => {
  const user = (inline: Record<string, object>) => ({ arn: USER, type: 'user' as const, inline, boundary: null });
  const groupCoverage = (o: Extract<EvaluationOutcome, { kind: 'concluded' }>) => o.resolved.coverage.find((c) => c.policyClass === 'identity-group');

  it('an evaluator Allow for a user is UNKNOWN: an inherited explicit Deny is possible, complete own listings notwithstanding', async () => {
    const o = await run(standalone({ principals: [user({ send: ALLOW_SEND })] }), { principalArn: USER });
    expect(o.conclusion.provenance.run?.observation).toMatchObject({ decision: 'Allowed' });
    expect(o.resolved.coverage.find((c) => c.policyClass === 'identity')).toMatchObject({ applicability: 'applicable', completeness: 'complete' });
    expect(groupCoverage(o)).toMatchObject({ applicability: 'applicable', completeness: 'unknown', capability: { grant: true, deny: true } });
    expect(summary(o)).toBe('UNKNOWN');
    expect(codes(o)).toEqual(expect.arrayContaining(['deny-sources-incomplete', 'inherited-deny-possible']));
  });

  it('an evaluator implicit denial for a user is UNKNOWN: an inherited Allow is possible', async () => {
    const o = await run(standalone({ principals: [user({})] }), { principalArn: USER });
    expect(o.conclusion.provenance.run?.observation).toMatchObject({ decision: 'ImplicitlyDenied' });
    expect(summary(o)).toBe('UNKNOWN');
    expect(codes(o)).toEqual(expect.arrayContaining(['grant-sources-incomplete', 'inherited-grant-possible']));
  });

  it('keeps definitive denials that do not depend on group policies: a robust explicit Deny, and a complete SCP without an Allow', async () => {
    const deny = doc({ Sid: 'NoSend', Effect: 'Deny', Action: 'sqs:SendMessage', Resource: '*' });
    expect(summary(await run(standalone({ principals: [user({ send: ALLOW_SEND, deny })] }), { principalArn: USER }))).toBe('DENY:robust-explicit-deny');
    const onlyS3 = { id: 'p-onlys3scp01', type: 'SERVICE_CONTROL_POLICY' as const, name: 'OnlyS3', awsManaged: false, doc: doc({ Sid: 'S3', Effect: 'Allow', Action: 's3:*', Resource: '*' }) };
    const world: WorldSpec = {
      ...member({ principals: [user({ send: ALLOW_SEND })] }, {}, standardOrgPolicies([onlyS3])),
      attachments: [
        ...standardAttachments([MGMT]),
        { target: MEMBER, kind: 'scp', policies: ['p-onlys3scp01'] },
        { target: MEMBER, kind: 'rcp', policies: ['p-RCPFullAWSAccess'] },
      ],
    };
    const scpDenied = await run(world, { principalArn: USER });
    expect(scpDenied.conclusion.provenance.run?.observation).toMatchObject({ decision: 'ImplicitlyDenied' });
    expect(summary(scpDenied)).toBe('DENY:implicit-deny-complete-filter');
  });

  it('roles and role sessions inherit no group policy (negative controls)', async () => {
    const role = await run(standalone());
    expect(groupCoverage(role)).toMatchObject({ applicability: 'not-applicable' });
    expect(summary(role)).toBe('ALLOW');
    const none = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: {}, boundary: null }] }));
    expect(summary(none)).toBe('DENY:implicit-deny-complete-grant-sources');
  });
});

describe('M2b-R2: condition-key applicability', () => {
  const role = (inline: Record<string, object>) => ({ arn: APP, type: 'role' as const, trust: TRUST, inline, boundary: null });
  const entry = (o: Extract<EvaluationOutcome, { kind: 'concluded' }>, key: string) => o.resolved.context.entries.find((e) => e.key.toLowerCase() === key.toLowerCase());

  it('a cross-service key referenced by an Allow is unknown, never absent (ec2:SourceInstanceArn)', async () => {
    const cond = doc({ Sid: 'FromInstance', Effect: 'Allow', Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { ArnEquals: { 'ec2:SourceInstanceArn': `arn:aws:ec2:us-east-1:${MEMBER}:instance/i-0123456789abcdef0` } } });
    const o = await run(standalone({ principals: [role({ cond })] }));
    expect(entry(o, 'ec2:SourceInstanceArn')).toMatchObject({ classification: 'U', value: { state: 'unknown-presence' } });
    expect(JSON.stringify(entry(o, 'ec2:SourceInstanceArn')?.justification)).toContain('cross-service');
    expect(summary(o)).toBe('UNKNOWN');
    expect(codes(o)).toContain('material-unknown-key');
  });

  it('a cross-service key referenced by a Deny keeps the evaluator Allow from becoming ALLOW (lambda:SourceFunctionArn)', async () => {
    const guard = doc({ Sid: 'NotFromLambda', Effect: 'Deny', Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { ArnLike: { 'lambda:SourceFunctionArn': '*' } } });
    const o = await run(standalone({ principals: [role({ send: ALLOW_SEND, guard })] }));
    expect(o.conclusion.provenance.run?.observation).toMatchObject({ decision: 'Allowed' });
    expect(summary(o)).toBe('UNKNOWN');
    expect(codes(o)).toContain('material-unknown-key');
  });

  it('a declared cross-service key is evaluated, not ignored, and the conclusion is bound to the assumption (v0.3 R2-03)', async () => {
    const fn = `arn:aws:lambda:us-east-1:${MEMBER}:function:producer`;
    const cond = doc({ Sid: 'FromFunction', Effect: 'Allow', Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { StringEquals: { 'lambda:SourceFunctionArn': fn } } });
    const declared = (value: string): DeclaredContextEntry => ({ key: 'lambda:SourceFunctionArn', value: { state: 'present', value }, justification: { kind: 'declared-assumption', assumptionId: 'creds-from-function' } });
    const matching = await run(standalone({ principals: [role({ cond })] }), { declaredContext: [declared(fn)] });
    expect(matching.conclusion.provenance.run?.observation).toMatchObject({ decision: 'Allowed', ignoredContextKeys: [] });
    expect(summary(matching)).toBe('ALLOW');
    expect(matching.conclusion.conditions.conditional).toBe(true);
    expect(matching.conclusion.conditions.assumptions).toContainEqual({ assumptionId: 'creds-from-function', subject: 'context key lambda:SourceFunctionArn' });
    const other = await run(standalone({ principals: [role({ cond })] }), { declaredContext: [declared(`${fn}-other`)] });
    expect(other.conclusion.provenance.run?.observation).toMatchObject({ decision: 'ImplicitlyDenied', ignoredContextKeys: [] });
    expect(summary(other)).not.toBe('ALLOW');
  });

  it('a key of another service without a cited rule is unknown (s3:prefix in an SQS request)', async () => {
    const cond = doc({ Sid: 'Cond', Effect: 'Allow', Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { StringEquals: { 's3:prefix': 'home/' } } });
    const o = await run(standalone({ principals: [role({ cond })] }));
    expect(entry(o, 's3:prefix')).toMatchObject({ classification: 'U' });
    expect(JSON.stringify(entry(o, 's3:prefix')?.justification)).toContain('not established');
    expect(summary(o)).toBe('UNKNOWN');
  });

  it('a documented service-specific absence is used: SQS defines no sqs: key (Allow does not apply, Deny does not apply)', async () => {
    const key = 'sqs:ExampleUndefinedKey';
    const cond = doc({ Sid: 'Cond', Effect: 'Allow', Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { StringEquals: { [key]: 'x' } } });
    const allowOnly = await run(standalone({ principals: [role({ cond })] }));
    expect(entry(allowOnly, key)).toMatchObject({ classification: 'D', value: { state: 'known-absent' }, justification: { kind: 'known-absent' } });
    expect(summary(allowOnly)).toBe('DENY:implicit-deny-complete-grant-sources');
    const guard = doc({ Sid: 'Guard', Effect: 'Deny', Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { StringEquals: { [key]: 'x' } } });
    expect(summary(await run(standalone({ principals: [role({ send: ALLOW_SEND, guard })] })))).toBe('ALLOW');
    const declared: DeclaredContextEntry = { key, value: { state: 'present', value: 'x' }, justification: { kind: 'declared-assumption', assumptionId: 'undefined-key' } };
    const contradicted = await run(standalone({ principals: [role({ cond })] }), { declaredContext: [declared] });
    expect(summary(contradicted)).toBe('UNKNOWN');
    expect(codes(contradicted)).toContain('context-inconsistent-with-key-applicability');
  });
});

describe('M2b-R3: attacker choices only through catalog rules, conclusions bound to their conditions', () => {
  const TARGET = `arn:aws:iam::${MEMBER}:role/target`;
  const assume = doc({ Sid: 'Assume', Effect: 'Allow', Action: 'sts:AssumeRole', Resource: TARGET });
  const trust = doc({ Sid: 'TrustApp', Effect: 'Allow', Principal: { AWS: APP }, Action: 'sts:AssumeRole', Condition: { StringLike: { 'sts:RoleSessionName': 'ops-*' } } });
  const world = (): WorldSpec =>
    standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { assume }, boundary: null }, { arn: TARGET, type: 'role', trust, inline: {}, boundary: null }], resources: [] });
  const choice = (value: string): DeclaredContextEntry => ({ key: 'sts:RoleSessionName', value: { state: 'present', value }, justification: { kind: 'attacker-choice', variable: 'session-name' } });

  it('a catalogued choice with a value in its documented domain is A, and the ALLOW records it as a condition', async () => {
    const o = await run(world(), { action: 'sts:AssumeRole', resourceArn: TARGET, declaredContext: [choice('ops-1')] });
    expect(o.resolved.context.entries.find((e) => e.key === 'sts:RoleSessionName')).toMatchObject({ classification: 'A', justification: { kind: 'attacker-choice', rule: 'assume-role/role-session-name' } });
    expect(summary(o)).toBe('ALLOW');
    expect(o.conclusion.conditions).toMatchObject({ conditional: true, attackerChoices: [{ key: 'sts:RoleSessionName', variable: 'session-name', rule: 'assume-role/role-session-name' }] });
    expect(o.conclusion.conditions.assumptions).toEqual(expect.arrayContaining([{ assumptionId: 'no-endpoint', subject: 'policy class vpc-endpoint' }]));
  });

  it('a value outside the documented domain is not A', async () => {
    const o = await run(world(), { action: 'sts:AssumeRole', resourceArn: TARGET, declaredContext: [choice('x')] });
    expect(o.resolved.context.entries.find((e) => e.key === 'sts:RoleSessionName')).toMatchObject({ classification: 'U' });
    expect(summary(o)).toBe('UNKNOWN');
  });

  it('a declared choice without a catalog rule stays U, neither A nor V (also for network keys)', async () => {
    const cond = doc({ Sid: 'Team', Effect: 'Allow', Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { StringEquals: { 'aws:PrincipalTag/team': 'blue' }, IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } } });
    const o = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { cond }, boundary: null }] }), {
      declaredContext: [
        { key: 'aws:PrincipalTag/team', value: { state: 'present', value: 'blue' }, justification: { kind: 'attacker-choice', variable: 'team' } },
        { key: 'aws:SourceIp', value: { state: 'present', value: '203.0.113.10' }, justification: { kind: 'attacker-choice', variable: 'ip' } },
      ],
    });
    for (const key of ['aws:PrincipalTag/team', 'aws:SourceIp']) expect(o.resolved.context.entries.find((e) => e.key === key), key).toMatchObject({ classification: 'U' });
    expect(summary(o)).toBe('UNKNOWN');
    expect(o.conclusion.conditions.attackerChoices).toEqual([]);
  });

  it('a definitive conclusion that relies on declared assumptions lists them', async () => {
    const conditional = doc({ Sid: 'TeamOnly', Effect: 'Allow', Action: 'sqs:SendMessage', Resource: QUEUE, Condition: { StringEquals: { 'aws:PrincipalTag/team': 'blue' } } });
    const declared: DeclaredContextEntry = { key: 'aws:PrincipalTag/team', value: { state: 'present', value: 'blue' }, justification: { kind: 'declared-assumption', assumptionId: 'tag-team' } };
    const o = await run(standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { send: conditional }, boundary: null }] }), { declaredContext: [declared] });
    expect(summary(o)).toBe('ALLOW');
    expect(o.conclusion.conditions.conditional).toBe(true);
    expect(o.conclusion.conditions.assumptions).toEqual(expect.arrayContaining([{ assumptionId: 'tag-team', subject: 'context key aws:PrincipalTag/team' }]));
  });
});

describe('M2b-R4: supported action scope and document provenance', () => {
  it('an action outside the entry is UNKNOWN even when the evaluator allows; an invalid action is still an ERROR', async () => {
    const all = doc({ Sid: 'AllSqs', Effect: 'Allow', Action: 'sqs:*', Resource: QUEUE });
    const world = standalone({ principals: [{ arn: APP, type: 'role', trust: TRUST, inline: { all }, boundary: null }] });
    const del = await run(world, { action: 'sqs:DeleteQueue' });
    expect(del.conclusion.provenance.run?.observation).toMatchObject({ decision: 'Allowed' });
    expect(summary(del)).toBe('UNKNOWN');
    expect(codes(del)).toContain('action-not-supported');
    const invalid = await run(world, { action: 'sqs:NotARealAction' });
    expect(summary(invalid)).toMatch(/^ERROR:/);
  });

  it('records the conclusion as IAM authorization only, with action-specific limitations', async () => {
    const o = await run(standalone());
    expect(summary(o)).toBe('ALLOW');
    expect(o.conclusion.scope.kind).toBe('iam-authorization');
    expect(o.conclusion.scope.limitations.join(' ')).toContain('kms:GenerateDataKey');
  });

  it('keeps the raw document of each policy and never takes another raw document with the same canonical form', async () => {
    const managedA = `arn:aws:iam::${MEMBER}:policy/SendA`;
    const managedB = `arn:aws:iam::${MEMBER}:policy/SendB`;
    const rawA = `{"Version":"2012-10-17","Statement":[{"Sid":"AllowSend","Effect":"Allow","Action":"sqs:SendMessage","Resource":"${QUEUE}"}]}`;
    const rawB = `{ "Statement": [ { "Resource": "${QUEUE}", "Action": "sqs:SendMessage", "Effect": "Allow", "Sid": "AllowSend" } ], "Version": "2012-10-17" }`;
    const world = standalone({
      principals: [{ arn: APP, type: 'role', trust: TRUST, inline: {}, managed: [managedB], boundary: null }],
      managedPolicies: [
        { arn: managedA, doc: rawA },
        { arn: managedB, doc: rawB },
      ],
    });
    const o = await run(world);
    const sha = (text: string): string => sha256Hex(new TextEncoder().encode(text));
    const b = o.resolved.policies.find((p) => p.entryId === `identity:managed:${managedB}`);
    expect(b?.document.raw?.sha256).toBe(sha(rawB));
    expect(b?.documentSources.map((s) => s.raw.sha256)).toEqual([sha(rawB)]);
    expect(b?.documentSources[0]?.observationId).not.toBeNull();
    expect(summary(o)).toBe('ALLOW');
  });

  it('records every supporting raw document, and no single raw reference, when one policy is observed with different raw bytes', async () => {
    const managed = `arn:aws:iam::${MEMBER}:policy/Send`;
    const raw1 = `{"Version":"2012-10-17","Statement":[{"Sid":"AllowSend","Effect":"Allow","Action":"sqs:SendMessage","Resource":"${QUEUE}"}]}`;
    const raw2 = `{"Statement":[{"Effect":"Allow","Sid":"AllowSend","Resource":"${QUEUE}","Action":"sqs:SendMessage"}],"Version":"2012-10-17"}`;
    const world = standalone({
      principals: [{ arn: APP, type: 'role', trust: TRUST, inline: {}, managed: [managed], boundary: null }],
      managedPolicies: [
        { arn: managed, doc: raw1 },
        { arn: managed, doc: raw2 },
      ],
    });
    const o = await run(world);
    const p = o.resolved.policies.find((x) => x.entryId === `identity:managed:${managed}`);
    expect(p?.document.raw).toBeNull();
    expect(new Set(p?.documentSources.map((s) => s.raw.sha256)).size).toBe(2);
  });
});

describe('M2b-R1: implicit denials independent of group policies', () => {
  it('a cross-account request without a resource-policy grant is denied for a user (required resource grant)', async () => {
    const outsider = `arn:aws:iam::${OUTSIDE}:user/eve`;
    const world: WorldSpec = {
      accounts: [{ id: MEMBER, membership: 'not-member' }, { id: OUTSIDE, membership: 'not-member' }],
      principals: [{ arn: outsider, type: 'user', inline: { send: ALLOW_SEND }, boundary: null }],
      resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: null }],
    };
    const o = await run(world, { principalArn: outsider });
    expect(o.conclusion.provenance.run?.observation).toMatchObject({ decision: 'ImplicitlyDenied' });
    expect(summary(o)).toBe('DENY:implicit-deny-required-resource-grant');
  });

  it('a trust policy that does not admit the user denies AssumeRole (required trust grant); a same-account queue without a grant stays UNKNOWN for a user', async () => {
    const target = `arn:aws:iam::${MEMBER}:role/target`;
    const other = doc({ Sid: 'TrustOther', Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:user/bob` }, Action: 'sts:AssumeRole' });
    const world = standalone({ principals: [{ arn: USER, type: 'user', inline: { assume: doc({ Sid: 'A', Effect: 'Allow', Action: 'sts:AssumeRole', Resource: target }) }, boundary: null }, { arn: target, type: 'role', trust: other, inline: {}, boundary: null }], resources: [] });
    expect(summary(await run(world, { principalArn: USER, action: 'sts:AssumeRole', resourceArn: target }))).toBe('DENY:implicit-deny-required-resource-grant');
    const same = await run(standalone({ principals: [{ arn: USER, type: 'user', inline: {}, boundary: null }] }), { principalArn: USER });
    expect(summary(same)).toBe('UNKNOWN');
  });
});
