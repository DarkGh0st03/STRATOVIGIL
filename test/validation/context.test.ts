// SPDX-License-Identifier: AGPL-3.0-or-later
/** M2b.2: the request context builder (MC2, MC3, FR13, FR41) and the resolved-request assembly. */
import { describe, expect, it } from 'vitest';
import { ResolvedRequest, type ContextEntry, type DeclaredContextEntry } from '../../src/domain/index.js';
import { REGISTRY_VERSION } from '../../src/transitions/index.js';
import { assembleResolvedRequest, buildRequestContext, referencedConditionKeys, resolvePolicies } from '../../src/validation/index.js';
import { documentsFor, spec } from './support.js';
import { MEMBER, MGMT, OUTSIDE, buildWorld, standardAttachments, standardOrg, standardOrgPolicies, type WorldSpec } from './world.js';

const USER = `arn:aws:iam::${MEMBER}:user/alice`;
const QUEUE = `arn:aws:sqs:us-east-1:${MEMBER}:orders`;
const withCondition = (condition: Record<string, Record<string, unknown>>): object => ({
  Version: '2012-10-17',
  Statement: [{ Effect: 'Allow', Action: 'sqs:SendMessage', Resource: '*', Condition: condition }],
});

function world(doc: object, member: boolean): WorldSpec {
  return member
    ? {
        accounts: [
          { id: MGMT, membership: 'member' },
          { id: MEMBER, membership: 'member' },
        ],
        org: standardOrg(),
        orgPolicies: standardOrgPolicies(),
        attachments: standardAttachments([MEMBER, MGMT]),
        principals: [{ arn: USER, type: 'user', inline: { p: doc }, boundary: null }],
        resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: null }],
      }
    : {
        accounts: [{ id: MEMBER, membership: 'not-member' }],
        principals: [{ arn: USER, type: 'user', inline: { p: doc }, boundary: null }],
        resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: null }],
      };
}

function build(doc: object, member: boolean, declared: DeclaredContextEntry[] = []) {
  const w = buildWorld(world(doc, member));
  const s = spec({ principalArn: USER, declaredContext: declared });
  const resolution = resolvePolicies(w.snapshot, s);
  const built = buildRequestContext({ spec: s, resolution, documents: documentsFor(w, resolution.policies) });
  return { w, s, resolution, built };
}
const entry = (entries: readonly ContextEntry[], key: string): ContextEntry | undefined => entries.find((e) => e.key.toLowerCase() === key.toLowerCase());

describe('referenced condition keys', () => {
  it('collects keys of every condition block case-insensitively and ignores malformed shapes', () => {
    const keys = referencedConditionKeys([
      withCondition({ StringEquals: { 'aws:PrincipalOrgID': 'o-x' }, 'ForAnyValue:StringLike': { 'aws:PrincipalTag/team': ['a'] } }),
      { Statement: { Effect: 'Deny', Condition: { Bool: { 'AWS:SecureTransport': 'false' }, IpAddress: 'not-an-object' } } },
      { Statement: [{ Condition: { StringEquals: { 'aws:principalorgid': 'o-y' } } }] },
      'not a document',
      null,
    ]);
    expect([...keys.entries()]).toEqual([
      ['aws:principalorgid', 'aws:PrincipalOrgID'],
      ['aws:principaltag/team', 'aws:PrincipalTag/team'],
      ['aws:securetransport', 'AWS:SecureTransport'],
    ]);
  });
});

describe('context entries (D/A/V/U with justifications)', () => {
  it('derives organisation keys from membership evidence: present for members, known absent for standalone accounts', () => {
    const doc = withCondition({ StringEquals: { 'aws:PrincipalOrgID': 'o-aaaaaaaaaa', 'aws:ResourceOrgID': 'o-aaaaaaaaaa' } });
    const member = build(doc, true).built.context.entries;
    expect(entry(member, 'aws:PrincipalOrgID')).toMatchObject({ value: { state: 'present', value: 'o-aaaaaaaaaa' }, classification: 'D', justification: { kind: 'evidence' } });
    expect(entry(member, 'aws:ResourceOrgID')).toMatchObject({ value: { state: 'present', value: 'o-aaaaaaaaaa' }, classification: 'D' });
    const standalone = build(doc, false).built.context.entries;
    expect(entry(standalone, 'aws:PrincipalOrgID')).toMatchObject({ value: { state: 'known-absent' }, classification: 'D', justification: { kind: 'known-absent' } });
  });

  it('defaults every referenced key without evidence or declaration to U, and includes unreferenced derived keys only when needed', () => {
    const { built } = build(withCondition({ StringEquals: { 'aws:PrincipalTag/team': 'red' }, Bool: { 'aws:SecureTransport': 'true' } }), false);
    expect(entry(built.context.entries, 'aws:PrincipalTag/team')).toMatchObject({ value: { state: 'unknown-presence' }, classification: 'U', justification: { kind: 'blocker' } });
    expect(entry(built.context.entries, 'aws:SecureTransport')?.classification).toBe('U');
    expect(entry(built.context.entries, 'aws:PrincipalAccount')).toBeUndefined();
    expect(built.referencedKeys).toEqual(new Set(['aws:principaltag/team', 'aws:securetransport']));
  });

  it('records declared assumptions as D and environment values as V; an attacker choice the catalog does not admit for the request stays U (M2b-R3)', () => {
    const declared: DeclaredContextEntry[] = [
      { key: 'aws:SecureTransport', value: { state: 'present', value: 'true' }, justification: { kind: 'declared-assumption', assumptionId: 'tls' } },
      { key: 'sts:RoleSessionName', value: { state: 'present', value: 'ops-1' }, justification: { kind: 'attacker-choice', variable: 'session-name' } },
      { key: 'aws:CurrentTime', value: { state: 'present', value: '2026-12-01T00:00:00Z' }, justification: { kind: 'environment', variable: 'time', scope: 'monotone' } },
    ];
    const { built } = build(withCondition({ Bool: { 'aws:SecureTransport': 'true' } }), false, declared);
    expect(entry(built.context.entries, 'aws:SecureTransport')?.classification).toBe('D');
    // sts:RoleSessionName is admitted only for sts:AssumeRole; this request is sqs:SendMessage.
    expect(entry(built.context.entries, 'sts:RoleSessionName')).toMatchObject({ classification: 'U', justification: { kind: 'blocker', reason: expect.stringContaining('not admitted') as unknown } });
    expect(entry(built.context.entries, 'aws:CurrentTime')?.classification).toBe('V');
  });

  it('FR41: network keys are U unless declared; a network key declared as an attacker choice stays U, never V (M2b-R3)', () => {
    const doc = withCondition({ IpAddress: { 'aws:SourceIp': '203.0.113.0/24' }, StringEquals: { 'aws:SourceVpce': 'vpce-1' } });
    const none = build(doc, false).built.context.entries;
    expect(entry(none, 'aws:SourceIp')).toMatchObject({ classification: 'U', justification: { reason: expect.stringContaining('FR41') as unknown } });
    const declared = build(doc, false, [
      { key: 'aws:SourceIp', value: { state: 'present', value: '203.0.113.7' }, justification: { kind: 'declared-assumption', assumptionId: 'office' } },
      { key: 'aws:SourceVpce', value: { state: 'present', value: 'vpce-1' }, justification: { kind: 'attacker-choice', variable: 'endpoint' } },
    ]).built.context.entries;
    expect(entry(declared, 'aws:SourceIp')?.classification).toBe('D');
    expect(entry(declared, 'aws:SourceVpce')?.classification).toBe('U');
  });

  it('refuses a declaration that contradicts the evidence (RCP-01 topology) and turns the key into U with a blocker', () => {
    const doc = withCondition({ StringEquals: { 'aws:PrincipalOrgID': 'o-aaaaaaaaaa' } });
    const { built } = build(doc, true, [{ key: 'aws:PrincipalOrgID', value: { state: 'present', value: 'o-bbbbbbbbbb' }, justification: { kind: 'declared-assumption', assumptionId: 'other-org' } }]);
    expect(built.blockers.map((b) => b.code)).toEqual(['context-inconsistent-with-evidence']);
    expect(entry(built.context.entries, 'aws:PrincipalOrgID')).toMatchObject({ classification: 'U', value: { state: 'unknown-presence' } });
    const agreeing = build(doc, true, [{ key: 'aws:principalorgid', value: { state: 'present', value: 'o-aaaaaaaaaa' }, justification: { kind: 'declared-assumption', assumptionId: 'same-org' } }]);
    expect(agreeing.built.blockers).toEqual([]);
    expect(entry(agreeing.built.context.entries, 'aws:PrincipalOrgID')).toMatchObject({ classification: 'D', justification: { kind: 'evidence' } });
    const absent = build(doc, false, [{ key: 'aws:PrincipalOrgID', value: { state: 'present', value: 'o-aaaaaaaaaa' }, justification: { kind: 'declared-assumption', assumptionId: 'x' } }]);
    expect(absent.built.blockers.map((b) => b.code)).toEqual(['context-inconsistent-with-evidence']);
  });

  it('keeps organisation keys unknown for an account whose membership is not evidenced', () => {
    const w = buildWorld({
      accounts: [{ id: MEMBER, membership: 'not-member' }, { id: OUTSIDE, membership: 'unknown' }],
      principals: [{ arn: `arn:aws:iam::${OUTSIDE}:user/eve`, type: 'user', inline: { p: withCondition({ StringEquals: { 'aws:PrincipalOrgID': 'o-aaaaaaaaaa' } }) }, boundary: null }],
      resources: [{ arn: QUEUE, type: 'queue', account: MEMBER, policy: null }],
    });
    const s = spec({ principalArn: `arn:aws:iam::${OUTSIDE}:user/eve` });
    const resolution = resolvePolicies(w.snapshot, s);
    const built = buildRequestContext({ spec: s, resolution, documents: documentsFor(w, resolution.policies) });
    expect(entry(built.context.entries, 'aws:PrincipalOrgID')).toMatchObject({ classification: 'U', value: { state: 'unknown-presence' } });
  });

  it('assembles a schema-valid resolved request bound to the specification digest', () => {
    const { w, s, resolution, built } = build(withCondition({ StringEquals: { 'aws:PrincipalOrgID': 'o-aaaaaaaaaa' } }), true);
    const resolved = assembleResolvedRequest(w.snapshot, s, resolution, built);
    expect(ResolvedRequest.safeParse(resolved).success).toBe(true);
    expect(resolved.specDigest).toMatch(/^[0-9a-f]{64}$/);
    expect(resolved.registry).toEqual({ version: REGISTRY_VERSION, entryId: 'sqs-queue' });
    const again = assembleResolvedRequest(w.snapshot, s, resolution, built);
    expect(again).toEqual(resolved);
    const other = assembleResolvedRequest(w.snapshot, { ...s, requestId: 'req-2' }, resolution, built);
    expect(other.specDigest).not.toBe(resolved.specDigest);
  });
});
