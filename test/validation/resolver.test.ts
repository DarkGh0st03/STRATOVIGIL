// SPDX-License-Identifier: AGPL-3.0-or-later
/** M2b.2: the effective policy resolver over verified M1 snapshots (MC1, MC6, P3, P4, P6). */
import { describe, expect, it } from 'vitest';
import { RCP_FULL_AWS_ACCESS_DIGEST, parsePrincipalArn, resolvePolicies, resourceTypeOf, type PolicyResolution } from '../../src/validation/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { spec } from './support.js';
import {
  MEMBER,
  MEMBER2,
  MGMT,
  OUTSIDE,
  OU_ID,
  P_RCP_FULL,
  RCP_FULL,
  ROOT_ID,
  STALE,
  buildWorld,
  standardAttachments,
  standardOrg,
  standardOrgPolicies,
  type WorldSpec,
} from './world.js';

const ALLOW_SEND = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 'sqs:SendMessage', Resource: '*' }] };
const USER = `arn:aws:iam::${MEMBER}:user/alice`;
const QUEUE = `arn:aws:sqs:us-east-1:${MEMBER}:orders`;

const cov = (r: PolicyResolution, policyClass: string) => r.coverage.find((c) => c.policyClass === policyClass);

function memberWorld(overrides: Partial<WorldSpec> = {}): WorldSpec {
  return {
    accounts: [
      { id: MGMT, membership: 'member' },
      { id: MEMBER, membership: 'member' },
      { id: MEMBER2, membership: 'member' },
    ],
    org: standardOrg(),
    orgPolicies: standardOrgPolicies(),
    attachments: standardAttachments([MEMBER, MEMBER2, MGMT]),
    principals: [{ arn: USER, type: 'user', inline: { send: ALLOW_SEND }, boundary: null }],
    resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: null }],
    ...overrides,
  };
}

function standaloneWorld(overrides: Partial<WorldSpec> = {}): WorldSpec {
  return {
    accounts: [{ id: MEMBER, membership: 'not-member' }],
    principals: [{ arn: USER, type: 'user', inline: { send: ALLOW_SEND }, boundary: null }],
    resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: null }],
    ...overrides,
  };
}

describe('request facts and registry selection', () => {
  it('parses users, roles and assumed-role sessions, and refuses other principals', () => {
    expect(parsePrincipalArn(USER)).toMatchObject({ ok: true, kind: 'iam-user', name: 'alice', path: '/' });
    expect(parsePrincipalArn(`arn:aws:iam::${MEMBER}:role/aws-service-role/sqs.amazonaws.com/AWSServiceRoleForX`)).toMatchObject({ ok: true, kind: 'iam-role', path: '/aws-service-role/sqs.amazonaws.com/' });
    expect(parsePrincipalArn(`arn:aws:sts::${MEMBER}:assumed-role/app/s1`)).toMatchObject({ ok: true, kind: 'role-session', roleName: 'app', sessionName: 's1' });
    expect(parsePrincipalArn(`arn:aws:iam::${MEMBER}:root`)).toMatchObject({ ok: false, error: 'unsupported' });
    expect(parsePrincipalArn('arn:aws:iam::12345:user/alice')).toMatchObject({ ok: false, error: 'invalid' });
    expect(parsePrincipalArn(`arn:aws:iam::${MEMBER}:user/al ice`)).toMatchObject({ ok: false, error: 'invalid' });
    expect(resourceTypeOf('s3', 'bucket/key')).toBe('object');
    expect(resourceTypeOf('kms', 'key/1234')).toBe('key');
    expect(resourceTypeOf('iam', 'role/app')).toBe('role');
  });

  it('refuses inconsistent requests as input errors, not decisions', () => {
    const w = buildWorld(standaloneWorld());
    expect(resolvePolicies(w.snapshot, spec({ principalArn: USER, resourceAccountId: MEMBER2 })).inputErrors.map((e) => e.code)).toEqual(['resource-account-mismatch']);
    expect(resolvePolicies(w.snapshot, spec({ principalArn: USER, action: 'sns:Publish' })).inputErrors.map((e) => e.code)).toEqual(['action-resource-mismatch']);
    const root = resolvePolicies(w.snapshot, spec({ principalArn: `arn:aws:iam::${MEMBER}:root` }));
    expect(root.inputErrors).toEqual([]);
    expect(root.blockers.map((b) => b.code)).toEqual(['principal-unsupported']);
  });

  it('has no default registry entry', () => {
    const w = buildWorld(standaloneWorld({ resources: [{ arn: `arn:aws:sns:us-east-1:${MEMBER}:t`, type: 'topic', account: MEMBER }] }));
    const r = resolvePolicies(w.snapshot, spec({ principalArn: USER, action: 'sns:Publish', resourceArn: `arn:aws:sns:us-east-1:${MEMBER}:t` }));
    expect(r.registryEntry).toBeNull();
    expect(r.blockers.map((b) => b.code)).toContain('no-registry-entry');
    expect(r.coverage).toEqual([]);
  });
});

describe('identity, boundary and resource classes (current state only)', () => {
  it('resolves a standalone same-account request completely', () => {
    const w = buildWorld(standaloneWorld());
    const r = resolvePolicies(w.snapshot, spec({ principalArn: USER }));
    expect(r.blockers).toEqual([]);
    expect(r.inputErrors).toEqual([]);
    expect(r.registryEntry?.entryId).toBe('sqs-queue');
    expect(r.facts?.sameAccount).toBe(true);
    expect(cov(r, 'identity')).toMatchObject({ applicability: 'applicable', completeness: 'complete', capability: { grant: true } });
    expect(cov(r, 'resource')).toMatchObject({ applicability: 'applicable', completeness: 'complete' });
    expect(cov(r, 'permissions-boundary')).toMatchObject({ applicability: 'not-applicable' });
    expect(cov(r, 'session')).toMatchObject({ applicability: 'not-applicable' });
    expect(cov(r, 'scp')).toMatchObject({ applicability: 'not-applicable', applicabilityReason: expect.stringContaining('not a member') as unknown });
    expect(cov(r, 'rcp')).toMatchObject({ applicability: 'not-applicable' });
    expect(cov(r, 'vpc-endpoint')).toMatchObject({ applicability: 'not-applicable' });
    expect(r.policies.map((p) => p.entryId)).toEqual(['identity:inline:send']);
    expect(r.policies[0]?.source).toMatchObject({ kind: 'inline-slot' });
  });

  it('keeps truncated listings, missing listings and unobserved resource policies incomplete', () => {
    for (const listings of ['truncated', 'missing'] as const) {
      const w = buildWorld(standaloneWorld({ principals: [{ arn: USER, type: 'user', inline: { send: ALLOW_SEND }, boundary: null, listings }] }));
      expect(cov(resolvePolicies(w.snapshot, spec({ principalArn: USER })), 'identity')?.completeness, listings).toBe('incomplete');
    }
    const w = buildWorld(standaloneWorld({ resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: 'unknown' }] }));
    expect(cov(resolvePolicies(w.snapshot, spec({ principalArn: USER })), 'resource')?.completeness).toBe('incomplete');
  });

  it('does not use historical or stale principals as current state', () => {
    const w = buildWorld(standaloneWorld({ principals: [{ arn: USER, type: 'user', inline: { send: ALLOW_SEND }, boundary: null, at: STALE }] }));
    const r = resolvePolicies(w.snapshot, spec({ principalArn: USER }));
    expect(r.blockers.map((b) => b.code)).toContain('principal-not-current');
    expect(cov(r, 'identity')).toMatchObject({ applicability: 'unknown', completeness: 'unknown' });
    expect(cov(r, 'permissions-boundary')).toMatchObject({ applicability: 'unknown' });
  });

  it('never treats a missing managed policy document as an empty policy', () => {
    const arn = `arn:aws:iam::${MEMBER}:policy/p`;
    const w = buildWorld(standaloneWorld({ principals: [{ arn: USER, type: 'user', managed: [arn], boundary: null }], managedPolicies: [{ arn, doc: null }] }));
    const r = resolvePolicies(w.snapshot, spec({ principalArn: USER }));
    expect(cov(r, 'identity')?.completeness).toBe('incomplete');
    expect(r.policies).toEqual([]);
  });

  it('binds a managed policy to its evidenced default version, and refuses an unknown version', () => {
    const arn = `arn:aws:iam::${MEMBER}:policy/p`;
    const ok = resolvePolicies(buildWorld(standaloneWorld({ principals: [{ arn: USER, type: 'user', managed: [arn], boundary: null }], managedPolicies: [{ arn, doc: ALLOW_SEND, version: 'v3' }] })).snapshot, spec({ principalArn: USER }));
    expect(ok.policies[0]?.source).toMatchObject({ kind: 'managed-policy', policyArn: arn, versionId: 'v3', awsManaged: false });
    const unknown = resolvePolicies(buildWorld(standaloneWorld({ principals: [{ arn: USER, type: 'user', managed: [arn], boundary: null }], managedPolicies: [{ arn, doc: ALLOW_SEND, version: 'unknown' }] })).snapshot, spec({ principalArn: USER }));
    expect(cov(unknown, 'identity')?.completeness).toBe('incomplete');
  });

  it('resolves a permissions boundary to its managed policy', () => {
    const arn = `arn:aws:iam::${MEMBER}:policy/boundary`;
    const w = buildWorld(standaloneWorld({ principals: [{ arn: USER, type: 'user', inline: { send: ALLOW_SEND }, boundary: arn }], managedPolicies: [{ arn, doc: ALLOW_SEND }] }));
    const r = resolvePolicies(w.snapshot, spec({ principalArn: USER }));
    expect(cov(r, 'permissions-boundary')).toMatchObject({ applicability: 'applicable', completeness: 'complete' });
    expect(r.policies.map((p) => p.entryId)).toContain(`boundary:${arn}`);
  });

  it('P6: a duplicate-key or invalid document rejected by M1 is an input error, with the raw digest retained', () => {
    const w = buildWorld(standaloneWorld({ principals: [{ arn: USER, type: 'user', inline: { send: '{"Version":"2012-10-17","Version":"2008-10-17","Statement":[]}' }, boundary: null }] }));
    const r = resolvePolicies(w.snapshot, spec({ principalArn: USER }));
    expect(r.inputErrors.map((e) => e.code)).toEqual(['policy-document-duplicate-key']);
    expect(r.inputErrors[0]?.evidence.some((e) => /^raw:[0-9a-f]{64}$/.test(e))).toBe(true);
    const bad = buildWorld(standaloneWorld({ resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: '{"Statement":' }] }));
    expect(resolvePolicies(bad.snapshot, spec({ principalArn: USER })).inputErrors.map((e) => e.code)).toEqual(['policy-document-invalid']);
  });
});

describe('slots whose current status is not present (M3 finding F-M3-01)', () => {
  // A slot with an accepted document whose evidence is no longer current (stale, conflicting, historical) must
  // never be used and must never leave its class complete: the class is incomplete, so no ALLOW can rest on it.
  const notCurrent = (snapshot: ReturnType<typeof buildWorld>['snapshot'], slotClass: string) => ({
    ...snapshot,
    policySlots: snapshot.policySlots.map((slot) =>
      slot.slotClass === slotClass ? { ...slot, status: 'unknown' as const, freshness: 'stale' as const, applicability: { state: 'unknown' as const, reason: 'evidence not fresh (stale)' } } : slot,
    ),
  });

  it('an identity inline slot that is not current is not used and keeps the class incomplete', () => {
    const w = buildWorld(standaloneWorld());
    const r = resolvePolicies(notCurrent(w.snapshot, 'identity-inline'), spec({ principalArn: USER }));
    expect(r.policies.filter((p) => p.policyClass === 'identity')).toEqual([]);
    expect(cov(r, 'identity')?.completeness).toBe('incomplete');
  });

  it('a resource policy slot that is not current is not used and keeps the class incomplete', () => {
    const w = buildWorld(standaloneWorld({ resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: ALLOW_SEND }] }));
    const before = resolvePolicies(w.snapshot, spec({ principalArn: USER }));
    expect(before.policies.some((p) => p.policyClass === 'resource')).toBe(true);
    const r = resolvePolicies(notCurrent(w.snapshot, 'resource-policy'), spec({ principalArn: USER }));
    expect(r.policies.filter((p) => p.policyClass === 'resource')).toEqual([]);
    expect(cov(r, 'resource')?.completeness).toBe('incomplete');
  });
});

describe('SCP applicability (P3)', () => {
  it('applies SCPs to a member account, with the organisation path root first', () => {
    const w = buildWorld(memberWorld());
    const r = resolvePolicies(w.snapshot, spec({ principalArn: USER }));
    expect(cov(r, 'scp')).toMatchObject({ applicability: 'applicable', completeness: 'complete' });
    expect(r.policies.filter((p) => p.policyClass === 'scp').map((p) => p.level)).toEqual([
      { index: 0, target: ROOT_ID },
      { index: 1, target: MEMBER },
    ]);
  });

  it('follows organisational units between the root and the account', () => {
    const w = buildWorld(
      memberWorld({
        accounts: [
          { id: MGMT, membership: 'member' },
          { id: MEMBER, membership: 'member', parent: OU_ID },
        ],
        org: standardOrg({ ous: [{ id: OU_ID, parent: ROOT_ID }] }),
        attachments: standardAttachments([OU_ID, MEMBER, MGMT]),
      }),
    );
    const r = resolvePolicies(w.snapshot, spec({ principalArn: USER }));
    expect(r.policies.filter((p) => p.policyClass === 'scp').map((p) => p.level?.target)).toEqual([ROOT_ID, OU_ID, MEMBER]);
  });

  it('does not apply SCPs to the management account or to service-linked roles', () => {
    const mgmtUser = `arn:aws:iam::${MGMT}:user/admin`;
    const w = buildWorld(memberWorld({ principals: [{ arn: mgmtUser, type: 'user', inline: { send: ALLOW_SEND }, boundary: null }], resources: [{ arn: `arn:aws:sqs:us-east-1:${MGMT}:q`, type: 'queue', account: MGMT, policy: null }] }));
    const r = resolvePolicies(w.snapshot, spec({ principalArn: mgmtUser, resourceArn: `arn:aws:sqs:us-east-1:${MGMT}:q`, resourceAccountId: MGMT }));
    expect(cov(r, 'scp')).toMatchObject({ applicability: 'not-applicable', applicabilityReason: expect.stringContaining('management account') as unknown });
    expect(cov(r, 'rcp')).toMatchObject({ applicability: 'not-applicable', applicabilityReason: expect.stringContaining('management account') as unknown });
    const slr = `arn:aws:iam::${MEMBER}:role/aws-service-role/sqs.amazonaws.com/AWSServiceRoleForX`;
    const w2 = buildWorld(memberWorld({ principals: [{ arn: slr, type: 'role', inline: { send: ALLOW_SEND }, boundary: null }] }));
    const r2 = resolvePolicies(w2.snapshot, spec({ principalArn: slr }));
    expect(r2.facts?.principal.serviceLinked).toBe(true);
    expect(cov(r2, 'scp')?.applicability).toBe('not-applicable');
    expect(cov(r2, 'rcp')?.applicability).toBe('not-applicable');
  });

  it('leaves SCP applicability unknown when membership, management account or enablement is not evidenced', () => {
    const unknownMembership = buildWorld(memberWorld({ accounts: [{ id: MGMT, membership: 'member' }, { id: MEMBER, membership: 'unknown' }] }));
    expect(cov(resolvePolicies(unknownMembership.snapshot, spec({ principalArn: USER })), 'scp')?.applicability).toBe('unknown');
    const unknownType = buildWorld(memberWorld({ org: standardOrg({ scp: 'unknown' }) }));
    expect(cov(resolvePolicies(unknownType.snapshot, spec({ principalArn: USER })), 'scp')?.applicability).toBe('unknown');
    const disabled = buildWorld(memberWorld({ org: standardOrg({ scp: 'disabled' }) }));
    expect(cov(resolvePolicies(disabled.snapshot, spec({ principalArn: USER })), 'scp')?.applicability).toBe('not-applicable');
  });

  it('keeps an SCP level with a truncated attachment listing incomplete', () => {
    const attachments = standardAttachments([MEMBER, MGMT]).map((a) => (a.kind === 'scp' && a.target === MEMBER ? { ...a, listing: 'truncated' as const } : a));
    const r = resolvePolicies(buildWorld(memberWorld({ attachments })).snapshot, spec({ principalArn: USER }));
    expect(cov(r, 'scp')).toMatchObject({ applicability: 'applicable', completeness: 'incomplete' });
  });
});

describe('RCP identity, provenance and applicability (P4)', () => {
  it('recognises the AWS managed RCP by provenance and content, and does not pass it to the evaluator', () => {
    expect(RCP_FULL_AWS_ACCESS_DIGEST).toBe((canonicalDigest(RCP_FULL) as { ok: true; value: string }).value);
    const r = resolvePolicies(buildWorld(memberWorld()).snapshot, spec({ principalArn: USER }));
    expect(cov(r, 'rcp')).toMatchObject({ applicability: 'applicable', completeness: 'complete' });
    expect(r.policies.filter((p) => p.policyClass === 'rcp')).toEqual([]);
    expect(r.awsManagedRcps).toEqual([
      { level: ROOT_ID, policyId: P_RCP_FULL },
      { level: MEMBER, policyId: P_RCP_FULL },
    ]);
  });

  it('passes a customer RCP that has the same name as the AWS managed one as a customer policy', () => {
    const customer = { id: 'p-customer01', type: 'RESOURCE_CONTROL_POLICY' as const, name: 'RCPFullAWSAccess', awsManaged: false, doc: RCP_FULL };
    const r = resolvePolicies(buildWorld(memberWorld({ orgPolicies: standardOrgPolicies([customer]), attachments: standardAttachments([MEMBER, MGMT], { rcp: { [MEMBER]: ['p-customer01'] } }) })).snapshot, spec({ principalArn: USER }));
    expect(r.policies.filter((p) => p.policyClass === 'rcp').map((p) => [p.entryId, p.source.kind === 'org-policy' && p.source.awsManaged])).toEqual([['rcp:1:p-customer01', false]]);
  });

  it('keeps an RCP of unknown provenance, or AWS managed with other content, from completing the class', () => {
    const unknown = { id: 'p-unknown001', type: 'RESOURCE_CONTROL_POLICY' as const, name: 'x', awsManaged: 'unknown' as const, doc: RCP_FULL };
    const r = resolvePolicies(buildWorld(memberWorld({ orgPolicies: standardOrgPolicies([unknown]), attachments: standardAttachments([MEMBER, MGMT], { rcp: { [MEMBER]: ['p-unknown001'] } }) })).snapshot, spec({ principalArn: USER }));
    expect(cov(r, 'rcp')?.completeness).toBe('incomplete');
    expect(cov(r, 'rcp')?.reasons.join(' ')).toContain('provenance');
    const odd = { id: 'p-oddmanaged', type: 'RESOURCE_CONTROL_POLICY' as const, name: 'RCPFullAWSAccess', awsManaged: true, doc: { Version: '2012-10-17', Statement: [{ Effect: 'Deny', Principal: '*', Action: 'sqs:*', Resource: '*' }] } };
    const r2 = resolvePolicies(buildWorld(memberWorld({ orgPolicies: standardOrgPolicies([odd]), attachments: standardAttachments([MEMBER, MGMT], { rcp: { [MEMBER]: ['p-oddmanaged'] } }) })).snapshot, spec({ principalArn: USER }));
    expect(cov(r2, 'rcp')?.completeness).toBe('incomplete');
  });

  it('flags a complete RCP level without the AWS managed RCP, which cannot be detached', () => {
    const attachments = standardAttachments([MEMBER, MGMT]).map((a) => (a.kind === 'rcp' && a.target === MEMBER ? { ...a, policies: [] } : a));
    const r = resolvePolicies(buildWorld(memberWorld({ attachments })).snapshot, spec({ principalArn: USER }));
    expect(cov(r, 'rcp')?.completeness).toBe('incomplete');
  });

  it('applies RCPs by the resource account, also to principals outside the organisation', () => {
    const outsider = `arn:aws:iam::${OUTSIDE}:user/eve`;
    const w = buildWorld(memberWorld({ accounts: [{ id: MGMT, membership: 'member' }, { id: MEMBER, membership: 'member' }, { id: OUTSIDE, membership: 'not-member' }], principals: [{ arn: outsider, type: 'user', inline: { send: ALLOW_SEND }, boundary: null }] }));
    const r = resolvePolicies(w.snapshot, spec({ principalArn: outsider }));
    expect(r.facts?.sameAccount).toBe(false);
    expect(cov(r, 'scp')?.applicability).toBe('not-applicable');
    expect(cov(r, 'rcp')?.applicability).toBe('applicable');
  });

  it('does not apply RCPs to AWS managed KMS keys, and needs the key manager evidenced', () => {
    const key = `arn:aws:kms:us-east-1:${MEMBER}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
    for (const [manager, expected] of [['AWS', 'not-applicable'], ['CUSTOMER', 'applicable'], [null, 'unknown']] as const) {
      const w = buildWorld(memberWorld({ resources: [{ arn: key, type: 'key', account: MEMBER, policy: ALLOW_SEND, attributes: manager === null ? [] : [{ name: 'KeyManager', value: manager }] }] }));
      expect(cov(resolvePolicies(w.snapshot, spec({ principalArn: USER, action: 'kms:Decrypt', resourceArn: key })), 'rcp')?.applicability, String(manager)).toBe(expected);
    }
  });
});

describe('sessions, AssumeRole and S3', () => {
  const ROLE = `arn:aws:iam::${MEMBER}:role/app`;
  const SESSION = `arn:aws:sts::${MEMBER}:assumed-role/app/s1`;

  it('resolves a role session to its evidenced role, and the session policy from the declaration', () => {
    const w = buildWorld(standaloneWorld({ principals: [{ arn: ROLE, type: 'role', inline: { send: ALLOW_SEND }, boundary: null, trust: { Version: '2012-10-17', Statement: [] } }], sessions: [{ arn: SESSION, roleArn: ROLE, sessionName: 's1' }] }));
    const unknown = resolvePolicies(w.snapshot, spec({ principalArn: SESSION }));
    expect(unknown.facts?.principal).toMatchObject({ kind: 'role-session', roleArn: ROLE });
    expect(cov(unknown, 'identity')?.completeness).toBe('complete');
    expect(cov(unknown, 'session')?.applicability).toBe('unknown');
    const none = resolvePolicies(w.snapshot, spec({ principalArn: SESSION, sessionPolicy: { state: 'none', assumptionId: 'no-session-policy' } }));
    expect(cov(none, 'session')?.applicability).toBe('not-applicable');
    const noSession = buildWorld(standaloneWorld({ principals: [{ arn: ROLE, type: 'role', boundary: null }] }));
    expect(resolvePolicies(noSession.snapshot, spec({ principalArn: SESSION })).blockers.map((b) => b.code)).toContain('session-not-current');
  });

  it('refuses a session whose evidenced role differs from its ARN', () => {
    const w = buildWorld(standaloneWorld({ principals: [{ arn: ROLE, type: 'role', boundary: null }, { arn: `arn:aws:iam::${MEMBER}:role/other`, type: 'role', boundary: null }], sessions: [{ arn: SESSION, roleArn: `arn:aws:iam::${MEMBER}:role/other`, sessionName: 's1' }] }));
    expect(resolvePolicies(w.snapshot, spec({ principalArn: SESSION })).inputErrors.map((e) => e.code)).toEqual(['session-role-mismatch']);
  });

  it('resolves sts:AssumeRole with the trust policy of the target role (the M3 request context)', () => {
    const trust = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: USER }, Action: 'sts:AssumeRole' }] };
    const w = buildWorld(standaloneWorld({ principals: [{ arn: USER, type: 'user', inline: { send: ALLOW_SEND }, boundary: null }, { arn: ROLE, type: 'role', trust, boundary: null }] }));
    const r = resolvePolicies(w.snapshot, spec({ principalArn: USER, action: 'sts:AssumeRole', resourceArn: ROLE }));
    expect(r.registryEntry?.entryId).toBe('sts-assume-role');
    expect(cov(r, 'trust')).toMatchObject({ applicability: 'applicable', completeness: 'complete', capability: { grant: true } });
    expect(r.policies.map((p) => p.entryId)).toEqual(['identity:inline:send', 'trust']);
    const unknownTrust = buildWorld(standaloneWorld({ principals: [{ arn: USER, type: 'user', boundary: null }, { arn: ROLE, type: 'role', trust: 'unknown', boundary: null }] }));
    expect(cov(resolvePolicies(unknownTrust.snapshot, spec({ principalArn: USER, action: 'sts:AssumeRole', resourceArn: ROLE })), 'trust')?.completeness).toBe('incomplete');
  });

  it('takes the account of an S3 object from the evidenced bucket', () => {
    const bucket = 'arn:aws:s3:::data';
    const w = buildWorld(standaloneWorld({ resources: [{ arn: bucket, type: 'bucket', account: MEMBER, region: null, policy: null }] }));
    const r = resolvePolicies(w.snapshot, spec({ principalArn: USER, action: 's3:GetObject', resourceArn: `${bucket}/k.txt` }));
    expect(r.registryEntry?.entryId).toBe('s3');
    expect(r.blockers).toEqual([]);
    expect(cov(r, 'resource')?.completeness).toBe('complete');
    const other = resolvePolicies(w.snapshot, spec({ principalArn: USER, action: 's3:GetObject', resourceArn: `${bucket}/k.txt`, resourceAccountId: MEMBER2 }));
    expect(other.blockers.map((b) => b.code)).toContain('resource-account-not-evidenced');
  });
});
