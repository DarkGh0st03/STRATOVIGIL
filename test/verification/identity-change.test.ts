// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The request of a call that changes the policies or the boundary of a role
 * or a user (M4d): which policies decide it, by the engine and by the
 * verifier. The table is compared with an oracle written from the
 * documentation, which asks no evaluator. Synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification, type SuppliedRequestInput } from '../../src/application/request-exposure.js';
import type { DeclaredKeyDomain, RequestSpec } from '../../src/domain/index.js';
import { OPERATION_CATALOG } from '../../src/transitions/index.js';
import { MemoryStore } from '../validation/memory-store.js';
import { MEMBER, MEMBER2, buildWorld, type PrincipalSpec } from '../validation/world.js';
import { snapshotOf } from '../evidence/helpers.js';
import { BOB_ID, suppliedByUser } from './group-request-world.js';
import { CALLER, asSession, assumed, doc, environment, inOrganization, supplied, type Case } from './request-world.js';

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

const ROLE = `arn:aws:iam::${MEMBER}:role/changed`;
const USER = `arn:aws:iam::${MEMBER}:user/changed`;
const LIMIT = `arn:aws:iam::${MEMBER}:policy/limit`;
const ACTIONS = OPERATION_CATALOG.map((e) => ({ action: e.operation, target: e.target === 'role' ? ROLE : USER }));
const PUT = 'iam:PutRolePolicy';
const on = (Effect: 'Allow' | 'Deny', Action: string, Resource = '*', Condition?: object): object => ({ Effect, Action, Resource, ...(Condition === undefined ? {} : { Condition }) });
const SERVICE = doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' });

interface Setting {
  readonly inline?: Readonly<Record<string, object>>;
  readonly boundary?: object;
  readonly target?: string;
  readonly action?: string;
  readonly role?: Partial<PrincipalSpec>;
  readonly session?: boolean;
  readonly more?: Case;
}
function setting(s: Setting): Case {
  const asked = s.session === true ? asSession() : {};
  const principals: PrincipalSpec[] = [
    { arn: CALLER, type: 'role', trust: SERVICE, inline: s.inline ?? { change: doc(on('Allow', s.action ?? PUT, s.target ?? ROLE)) }, boundary: s.boundary === undefined ? null : LIMIT },
    { arn: ROLE, type: 'role', trust: SERVICE, boundary: null, ...s.role },
    { arn: USER, type: 'user', boundary: null },
  ];
  return {
    ...s.more,
    spec: { ...asked.spec, action: s.action ?? PUT, resourceArn: s.target ?? ROLE, ...s.more?.spec },
    world: { ...asked.world, principals, managedPolicies: s.boundary === undefined ? [] : [{ arn: LIMIT, doc: s.boundary }], ...s.more?.world },
  };
}
async function classified(input: SuppliedRequestInput) {
  const r = await classifySuppliedRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  const { outcome, dependsOn, classification: claim, verification } = r.value;
  return { outcome, engine: claim.engineStatus, verification: verification.verificationStatus, dependsOn, reasons: claim.reasons.map((x) => x.code), claim };
}
const outcome = (s: Setting) => classified(supplied(setting(s), evaluator));

describe('every documented change of a role or a user', () => {
  it.each(ACTIONS)('$action: granted by the policies of the caller, and denied without them', async ({ action, target }) => {
    expect(await outcome({ action, target })).toMatchObject({ outcome: 'VALIDATED', verification: 'VERIFIED', reasons: [] });
    expect(await outcome({ action, target, inline: { other: doc(on('Allow', 'iam:GetRole')) } })).toMatchObject({ outcome: 'REJECTED', verification: 'VERIFIED' });
    expect(await outcome({ action, target, inline: { elsewhere: doc(on('Allow', action, `${target}-not`)) } })).toMatchObject({ outcome: 'REJECTED', verification: 'VERIFIED' });
    expect(await outcome({ action, target, inline: { all: doc(on('Allow', 'iam:*'), on('Deny', action, target)) } })).toMatchObject({ outcome: 'REJECTED', verification: 'VERIFIED' });
  });
});

describe('the policies that take part', () => {
  const FULL = on('Allow', '*');
  const DENY = on('Deny', PUT);
  const OTHER = on('Allow', 's3:*');
  /** Granted when the caller, the boundary when there is one, and the SCPs allow, and nothing denies. */
  it('identity, boundary and SCPs decide as documented, for a role and for its session', async () => {
    for (const session of [false, true])
      for (const [own, ownAllows] of [[doc(FULL), true], [doc(OTHER), false], [doc(FULL, DENY), false]] as const)
        for (const [boundary, boundaryAllows] of [[undefined, true], [doc(FULL), true], [doc(OTHER), false], [doc(FULL, DENY), false]] as const)
          for (const [scp, scpAllows] of [[doc(FULL), true], [doc(DENY), false]] as const) {
            const r = await outcome({ session, inline: { own }, ...(boundary === undefined ? {} : { boundary }), more: { world: inOrganization({ 'p-owned0001': scp }) } });
            expect([r.outcome, r.verification], JSON.stringify([session, own, boundary, scp])).toEqual([ownAllows && boundaryAllows && scpAllows ? 'VALIDATED' : 'REJECTED', 'VERIFIED']);
          }
  });

  it('not the trust policy of the role, whatever it says or when it is not known, and no RCP', async () => {
    for (const trust of [doc({ Effect: 'Deny', Principal: '*', Action: 'sts:AssumeRole' }), 'unknown']) expect((await outcome({ role: { trust } })).outcome).toBe('VALIDATED');
    const r = await outcome({ more: { world: inOrganization({}, { 'p-owned0002': doc({ Effect: 'Deny', Principal: '*', Action: '*', Resource: '*' }) }) } });
    expect([r.outcome, r.verification]).toEqual(['VALIDATED', 'VERIFIED']);
    expect(r.claim.coverage.map((c) => [c.policyClass, c.applicability])).toEqual([['identity', 'applicable'], ['identity-group', 'not-applicable'], ['permissions-boundary', 'not-applicable'], ['session', 'not-applicable'], ['scp', 'applicable'], ['rcp', 'not-applicable'], ['vpc-endpoint', 'not-applicable']]);
    expect(r.claim.assumptions.map((a) => a.assumptionId)).toEqual(['no-endpoint']);
  });

  it('for a user also its groups, without which nothing is granted', async () => {
    const asked = { spec: { action: PUT, resourceArn: ROLE }, world: { principals: suppliedPrincipals() } };
    expect(await classified(suppliedByUser({ ops: { change: doc(on('Allow', PUT, ROLE)) }, ...asked }, evaluator))).toMatchObject({ outcome: 'VALIDATED', verification: 'VERIFIED' });
    expect((await classified(suppliedByUser({ ops: {}, ...asked }, evaluator))).outcome).toBe('REJECTED');
    expect((await classified({ ...suppliedByUser({ ops: {}, ...asked }, evaluator), groupEvidence: undefined })).outcome).toBe('UNKNOWN');
  });
});

describe('what stays open', () => {
  it('a key of the call that nobody declared, and one key that decides', async () => {
    const key = 'iam:PolicyARN';
    const action = 'iam:AttachRolePolicy';
    const inline = { some: doc(on('Allow', action, ROLE, { ArnEquals: { [key]: LIMIT } })) };
    expect((await outcome({ action, inline })).outcome).toBe('UNKNOWN');
    expect((await outcome({ action, inline, more: { spec: { declaredContext: [assumed(key, LIMIT)] } } })).outcome).toBe('VALIDATED');
    expect((await outcome({ action, inline, more: { spec: { declaredContext: [assumed(key, `${LIMIT}-not`)] } } })).outcome).toBe('REJECTED');
    const agent = { some: doc(on('Allow', PUT, ROLE, { StringLike: { 'aws:UserAgent': 'aws-cli/*' } })) };
    expect(await outcome({ inline: agent, more: { spec: { declaredContext: [environment('aws:UserAgent')] } } })).toMatchObject({ outcome: 'CONDITIONAL', dependsOn: 'aws:useragent' });
    // IAM is asked only over TLS, so the key does not decide.
    const tls = { some: doc(on('Allow', PUT, ROLE, { Bool: { 'aws:SecureTransport': 'true' } })) };
    expect((await outcome({ inline: tls, more: { spec: { declaredContext: [environment('aws:SecureTransport')] } } })).outcome).toBe('UNKNOWN');
  });

  it('the region of a request to IAM, which is one', async () => {
    const key = 'aws:RequestedRegion';
    const wants = (region: string): Setting => ({ inline: { some: doc(on('Allow', PUT, ROLE, { StringEquals: { [key]: region } })) } });
    const said = (region: string, ...declaredContext: RequestSpec['declaredContext']): Setting => ({ ...wants(region), more: { spec: { declaredContext } } });
    const right = await outcome(said('us-east-1', assumed(key, 'us-east-1')));
    expect([right.outcome, right.verification, (await outcome(said('eu-west-1', assumed(key, 'us-east-1')))).outcome]).toEqual(['VALIDATED', 'VERIFIED', 'REJECTED']);
    const among: DeclaredKeyDomain = { key, valued: 'single', values: ['us-east-1', 'eu-west-1'], absent: false, empty: false, assumptionId: 'one-of-these' };
    for (const s of [said('us-east-1', assumed(key, 'eu-west-1')), said('us-east-1', assumed(key, null)), { ...wants('us-east-1'), more: { domains: [among] } }]) {
      const input = supplied(setting(s), evaluator);
      const own = await classified(input);
      expect([own.outcome, own.verification]).toEqual(['UNKNOWN', 'VERIFIED']);
      const e = await exposeClassification({ ...right.claim, binding: own.claim.binding }, input);
      expect(e.ok ? [e.value.outcome, JSON.stringify(e.value.verification.checks)] : []).toEqual(['UNKNOWN', expect.stringMatching(/contradicts the request/u)]);
    }
    expect(await outcome(said('us-east-1', environment(key)))).toMatchObject({ outcome: 'UNKNOWN', verification: 'VERIFIED' });
    // AWS says it of the partition aws alone.
    const inChina = (...declaredContext: RequestSpec['declaredContext']): SuppliedRequestInput => {
      const there = (text: string): string => text.replaceAll('arn:aws:', 'arn:aws-cn:').replaceAll('"partition":"aws"', '"partition":"aws-cn"');
      const w = buildWorld({
        accounts: [{ id: MEMBER, membership: 'not-member' }],
        principals: [
          { arn: CALLER, type: 'role', trust: SERVICE, inline: { change: doc(on('Allow', PUT, there(ROLE))) }, boundary: null },
          { arn: ROLE, type: 'role', trust: SERVICE, boundary: null },
        ],
      });
      const snapshot = snapshotOf(JSON.parse(there(JSON.stringify(w.observations))) as typeof w.observations, w.files, { ...w.config, scope: { ...w.config.scope, partition: 'aws-cn' } });
      const input = supplied(setting(said('us-east-1', ...declaredContext)), evaluator);
      return { ...input, snapshot, store: MemoryStore.of(w.files), spec: { ...(input.spec as RequestSpec), principalArn: there(CALLER), resourceArn: there(ROLE) } };
    };
    const free = await classified(inChina());
    const input = inChina(assumed(key, 'us-east-1'));
    const own = await classified(input);
    const e = await exposeClassification({ ...free.claim, binding: own.claim.binding }, input);
    expect([free.outcome, own.outcome, own.verification, e.ok && e.value.outcome]).toEqual(['VALIDATED', 'UNKNOWN', 'VERIFIED', 'UNKNOWN']);
  });

  it('a boundary or a tag of the target that the evidence or the request contradicts', async () => {
    const other = `${LIMIT}-not`;
    const boundary = 'iam:PermissionsBoundary';
    const allows = (Condition: object, action = PUT) => ({ some: doc(on('Allow', action, ROLE, Condition)) });
    const either: DeclaredKeyDomain = { key: boundary, valued: 'single', values: [LIMIT], absent: true, empty: false, assumptionId: 'one-of-these' };
    const limited: Setting = { inline: allows({ ArnEquals: { [boundary]: LIMIT } }), boundary: doc(on('Allow', '*')), role: { boundary: LIMIT } };
    const said = (s: Setting, ...declaredContext: RequestSpec['declaredContext']): Setting => ({ ...s, more: { spec: { declaredContext } } });
    /** Neither the engine nor the verifier takes the word of the request. */
    const refused = async (s: Setting, from: Setting, code: string): Promise<void> => {
      const input = supplied(setting(s), evaluator);
      const r = await classified(input);
      expect([r.outcome, r.verification, r.reasons], JSON.stringify(s.more)).toEqual(['UNKNOWN', 'VERIFIED', expect.arrayContaining([code])]);
      const { claim } = await outcome(from);
      const e = await exposeClassification({ ...claim, binding: r.claim.binding }, input);
      expect(e.ok ? [e.value.outcome, JSON.stringify(e.value.verification.checks)] : [], JSON.stringify(s.more)).toEqual(['UNKNOWN', expect.stringMatching(/contradicts the request/u)]);
    };
    /** The verifier does not take a claim that depends on a key which the request or the evidence fixes. */
    const fixed = async (s: Setting, from: Setting): Promise<void> => {
      const input = supplied(setting(s), evaluator);
      const own = await classified(input);
      expect([own.outcome, own.verification]).toEqual(['UNKNOWN', 'VERIFIED']);
      const { claim, outcome: free } = await outcome(from);
      expect(free).toBe('CONDITIONAL');
      const e = await exposeClassification({ ...claim, binding: own.claim.binding }, input);
      expect(e.ok && e.value.outcome).toBe('UNKNOWN');
    };
    const wrong = 'context-inconsistent-with-evidence';
    expect((await outcome(said(limited, assumed(boundary, LIMIT)))).outcome).toBe('VALIDATED');
    for (const value of [other, null]) await refused(said(limited, assumed(boundary, value)), said(limited, assumed(boundary, LIMIT)), wrong);
    await refused({ ...limited, more: { domains: [either] } }, said(limited, assumed(boundary, LIMIT)), 'domain-against-evidence');
    const named: Setting = { ...limited, inline: allows({ StringEquals: { [boundary]: LIMIT } }) };
    await fixed(said(named, environment(boundary)), said({ ...named, role: { boundary: undefined } as unknown as Partial<PrincipalSpec> }, environment(boundary)));
    const free: Setting = { inline: allows({ Null: { [boundary]: 'true' } }) };
    expect((await outcome(said(free, assumed(boundary, null)))).outcome).toBe('VALIDATED');
    await refused(said(free, assumed(boundary, LIMIT)), said(free, assumed(boundary, null)), wrong);
    // A boundary that is not known decides nothing, and the one that a call sets is not the one that is there.
    expect((await outcome(said({ ...limited, role: { boundary: undefined } as unknown as Partial<PrincipalSpec> }, assumed(boundary, LIMIT)))).outcome).toBe('VALIDATED');
    const PUTS = 'iam:PutRolePermissionsBoundary';
    expect((await outcome(said({ ...limited, action: PUTS, inline: allows({ ArnEquals: { [boundary]: other } }, PUTS) }, assumed(boundary, other)))).outcome).toBe('VALIDATED');

    const [one, two] = ['aws:ResourceTag/team', 'iam:ResourceTag/team'];
    for (const [a, b] of [[one, two], [two, one]] as const) {
      const red: Setting = { inline: allows({ StringEquals: { [a]: 'red' } }) };
      expect((await outcome(said(red, assumed(a, 'red'), assumed(b, 'red')))).outcome).toBe('VALIDATED');
      for (const value of ['blue', null]) await refused(said(red, assumed(a, 'red'), assumed(b, value)), said(red, assumed(a, 'red'), assumed(b, 'red')), wrong);
      const both: Setting = { inline: allows({ StringEquals: { [a]: 'red', [b]: 'red' } }) };
      await refused({ ...both, more: { spec: { declaredContext: [assumed(a, 'red')] }, domains: [{ ...either, key: b, values: ['blue'], absent: false }] } }, said(both, assumed(a, 'red'), assumed(b, 'red')), 'domain-against-evidence');
      for (const over of [{ values: ['red'], absent: true }, { values: ['red', 'blue'], absent: false }]) await refused({ ...both, more: { spec: { declaredContext: [assumed(a, 'red')] }, domains: [{ ...either, key: b, ...over }] } }, said(both, assumed(a, 'red'), assumed(b, 'red')), 'domain-against-evidence');
      const without: Setting = { inline: allows({ Null: { [a]: 'true' }, StringEqualsIfExists: { [b]: 'red' } }) };
      await refused({ ...without, more: { spec: { declaredContext: [assumed(a, null)] }, domains: [{ ...either, key: b, values: ['red'], absent: false }] } }, said(without, assumed(a, null), assumed(b, null)), 'domain-against-evidence');
      await fixed(said(red, environment(a), assumed(b, 'red')), said(red, environment(a)));
      // One that varies says nothing certain of the other.
      expect((await outcome(said(red, assumed(a, 'red'), { ...assumed(b, 'blue'), justification: environment(b).justification }))).outcome).toBe('VALIDATED');
    }
    // A tag whose name has a slash is another one.
    expect((await outcome(said({ inline: allows({ StringEquals: { [one]: 'red' } }) }, assumed(one, 'red'), assumed(`${two}/x`, 'blue')))).outcome).toBe('VALIDATED');
  });

  it('a target of another account, that is not there or that a service owns', async () => {
    const far = `arn:aws:iam::${MEMBER2}:role/changed`;
    const owned = [`arn:aws:iam::${MEMBER}:role/aws-service-role/x.amazonaws.com/AWSServiceRoleForX`, `arn:aws:iam::${MEMBER}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_x`];
    for (const [target, code, why] of [
      [far, 'target-in-another-account', 'the resource is of another account than the caller'],
      [`arn:aws:iam::${MEMBER}:role/ghost`, 'target-not-current', 'the caller or the target is not current'],
      ...owned.map((o) => [o, 'target-not-modifiable', 'the account does not change a role of a service'] as const),
    ] as const) {
      const s: Setting = { target, inline: { all: doc(on('Allow', 'iam:*')) }, ...(target.endsWith('ghost') ? {} : { role: { arn: target } }), more: { spec: { resourceAccountId: target === far ? MEMBER2 : MEMBER } } };
      const input = supplied(setting(s), evaluator);
      const r = await classified(input);
      expect([r.outcome, r.engine], target).toEqual(['UNKNOWN', 'unknown']);
      expect(r.reasons, target).toContain(code);
      // The verifier reads the target itself: the claim of a target like any other, said to be of this request, gives nothing.
      const { claim } = await outcome({ inline: { all: doc(on('Allow', 'iam:*')) } });
      const e = await exposeClassification({ ...claim, binding: r.claim.binding }, input);
      if (!e.ok) throw new Error(e.issues.join('; '));
      expect([e.value.outcome, e.value.verification.checks.filter((c) => c.status !== 'pass').map((c) => [c.id, c.status, c.detail])], target).toEqual(['UNKNOWN', [['fragment', 'inconclusive', why]]]);
    }
  });

  it('other calls of IAM, and a change asked on the other kind of identity', async () => {
    const inline = { all: doc(on('Allow', 'iam:*')) };
    for (const [action, target] of [['iam:PassRole', USER], ['iam:UpdateAssumeRolePolicy', ROLE], ['iam:DeleteUser', USER], ['iam:PutRolePolicy', USER], ['iam:PutUserPolicy', ROLE]] as const) {
      const r = await outcome({ action, target, inline });
      expect([r.outcome, r.reasons], action).toEqual(['UNKNOWN', ['no-registry-entry']]);
    }
  });
});

function suppliedPrincipals(): PrincipalSpec[] {
  return [
    { arn: `arn:aws:iam::${MEMBER}:user/bob`, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null },
    { arn: ROLE, type: 'role', trust: SERVICE, boundary: null },
  ];
}
