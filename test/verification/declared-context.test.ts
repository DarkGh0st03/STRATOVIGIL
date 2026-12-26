// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a request declares of its context, against what the evidence and the
 * supplied path say of it. An assumption that cannot be true once gave a
 * definite outcome, in the engine and in the verifier alike, so every case is
 * put to each of them alone. The expected answers are written by hand from
 * the AWS page on global condition keys.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import type { SuppliedRequestInput } from '../../src/application/request-exposure.js';
import type { DeclaredKeyDomain, HistoryClassification, RequestSpec } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { extractAtoms, readsAnotherForm } from '../../src/validation/atoms.js';
import { classifyHistory, fragmentProfile, fragmentProfileDigest } from '../../src/validation/index.js';
import { verifyHistoryClassification, verifyRequestClassification } from '../../src/verification/index.js';
import type { MemoryStore } from '../validation/memory-store.js';
import { MEMBER, type WorldSpec } from '../validation/world.js';
import { BOB_ID, groupsOf, suppliedByUser } from './group-request-world.js';
import { historyCase, type HistoryCase, type HistoryInput } from './history-classification-world.js';
import { CALLER, TARGET, allow, asSession, assumed, deny, doc, environment, inOrganization, supplied, trusts, type Case } from './request-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(async () => {
  await evaluator.dispose();
});

const PROFILE = fragmentProfileDigest(fragmentProfile());
const ROLE_ID = 'AROAEXAMPLEEXAMPLE01';
const OTHER_ID = 'AROAEXAMPLEEXAMPLE02';
const BOB = `arn:aws:iam::${MEMBER}:user/bob`;
const ORG = 'o-aaaaaaaaaa';
const reader = (store: { read: MemoryStore['read'] }) => async (ref: Parameters<MemoryStore['read']>[0]) => {
  const r = await store.read(ref);
  return r.ok ? r.value : null;
};

type Who = 'role' | 'session' | 'user';
interface Situation {
  readonly who: Who;
  /** Whether the evidence has the unique id of the caller. */
  readonly known: boolean;
  readonly inline?: Readonly<Record<string, object>>;
  readonly trust?: object;
  readonly declaredContext?: RequestSpec['declaredContext'];
  readonly domains?: readonly DeclaredKeyDomain[];
  readonly world?: Partial<WorldSpec>;
}
function request(c: Situation): SuppliedRequestInput {
  const inline = c.inline ?? { ask: doc(allow()) };
  const target = { arn: TARGET, type: 'role' as const, trust: c.trust ?? doc(trusts()), boundary: null, uniqueId: OTHER_ID };
  const spec = { declaredContext: c.declaredContext ?? [] };
  const domains = c.domains ?? [];
  if (c.who === 'user') {
    const id = c.known ? {} : { userId: 'unknown', world: { principals: [{ arn: BOB, type: 'user' as const, inline, boundary: null }, target] } };
    return suppliedByUser({ inline, spec, domains, ...(c.trust === undefined ? {} : { trust: c.trust }), ...id }, evaluator);
  }
  const session: Pick<Case, 'spec' | 'world'> = c.who === 'session' ? asSession(spec) : { spec };
  const trust = doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' });
  const caller = { arn: CALLER, type: 'role' as const, trust, inline, boundary: null, ...(c.known ? { uniqueId: ROLE_ID } : {}) };
  return supplied({ domains, spec: session.spec ?? {}, world: { ...session.world, ...c.world, principals: [caller, target] } }, evaluator);
}
const engine = async (input: SuppliedRequestInput) => {
  const r = await classifySuppliedRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return r.value.classification;
};
/** What the verifier says of the claim for the request without its declarations and domains: the engine takes no part in those. */
async function verifier(input: ReturnType<typeof request>, honest: ReturnType<typeof request>) {
  const claim = structuredClone(await engine({ ...input, spec: honest.spec, domains: honest.domains }));
  const digest = (v: unknown): string => {
    const d = canonicalDigest(v);
    if (!d.ok) throw new Error('no canonical form');
    return d.value;
  };
  Object.assign(claim.binding, { specDigest: digest(input.spec), domainsDigest: digest(input.domains) });
  const v = await verifyRequestClassification({ classification: claim, spec: input.spec, domains: input.domains, snapshot: input.snapshot, evaluator, profileDigest: PROFILE, read: reader(input.store), groupEvidence: input.groupEvidence?.evidence ?? null });
  return { status: v.status, outcome: v.outcome, details: v.checks.filter((x) => x.status !== 'pass').map((x) => x.detail) };
}

const member = inOrganization();
type Row = readonly [who: Who, known: boolean, key: string, value: string | string[] | null, possible: boolean, world?: Partial<WorldSpec>];
const rows: readonly Row[] = [
  // The unique id of a user; that of a role, and the name of the session.
  ['user', true, 'aws:userid', BOB_ID, true],
  ['user', true, 'aws:userid', OTHER_ID, false],
  ['user', true, 'aws:userid', null, false],
  ['user', false, 'aws:userid', BOB_ID, true],
  ['user', false, 'aws:userid', `${ROLE_ID}:worker`, false],
  ['user', false, 'aws:userid', null, false],
  ['session', true, 'aws:userid', `${ROLE_ID}:worker`, true],
  ['session', true, 'AWS:UserId', `${ROLE_ID}:other`, false],
  ['session', true, 'aws:userid', `${OTHER_ID}:worker`, false],
  ['session', true, 'aws:userid', ROLE_ID, false],
  ['session', true, 'aws:userid', null, false],
  ['session', false, 'aws:userid', `${ROLE_ID}:worker`, true],
  ['session', false, 'aws:userid', `${ROLE_ID}:other`, false],
  ['session', false, 'aws:userid', ':worker', false],
  ['session', false, 'aws:userid', null, false],
  ['role', true, 'aws:userid', `${ROLE_ID}:any`, true],
  ['role', true, 'aws:userid', `${OTHER_ID}:any`, false],
  ['role', true, 'aws:userid', `${ROLE_ID}:`, false],
  ['role', true, 'aws:userid', `${ROLE_ID}:a:b`, false],
  ['role', true, 'aws:userid', ROLE_ID, false],
  ['role', true, 'aws:userid', null, false],
  ['role', false, 'aws:userid', `${OTHER_ID}:any`, true],
  ['role', false, 'aws:userid', OTHER_ID, false],
  // A user name is that of a user.
  ['user', true, 'aws:username', 'bob', true],
  ['user', true, 'aws:username', 'alice', false],
  ['role', true, 'aws:username', 'app', false],
  ['session', true, 'aws:username', 'bob', false],
  ['session', true, 'aws:username', null, true],
  ['role', true, 'aws:PrincipalType', 'AssumedRole', true],
  ['role', true, 'aws:PrincipalType', 'User', false],
  ['role', true, 'aws:PrincipalServiceName', 'ec2.amazonaws.com', false],
  ['role', true, 'aws:PrincipalServiceName', null, true],
  ['session', true, 'aws:PrincipalServiceNamesList', ['ec2.amazonaws.com'], false],
  ['user', true, 'aws:AssumedRoot', 'true', false],
  // Credentials of a role are temporary; those of a user may be.
  ['role', true, 'aws:TokenIssueTime', null, false],
  ['session', true, 'aws:TokenIssueTime', null, false],
  ['session', true, 'aws:TokenIssueTime', '2026-11-30T00:00:00Z', true],
  ['user', true, 'aws:TokenIssueTime', null, true],
  // The organisation of the account.
  ['role', true, 'aws:PrincipalOrgPaths', [`${ORG}/r-1/`], false],
  ['role', true, 'aws:PrincipalOrgPaths', null, true],
  ['role', true, 'aws:ResourceOrgPaths', [`${ORG}/r-1/`], false],
  ['role', true, 'aws:PrincipalOrgPaths', [`${ORG}/r-1/ou-1/`], true, member],
  ['role', true, 'aws:PrincipalOrgPaths', ['o-bbbbbbbbbb/r-1/'], false, member],
  ['role', true, 'aws:PrincipalOrgPaths', [`${ORG}/r-1/`, 'o-bbbbbbbbbb/r-1/'], false, member],
  ['role', true, 'aws:PrincipalOrgPaths', [], false, member],
  ['role', true, 'aws:PrincipalOrgPaths', null, false, member],
  ['role', true, 'aws:ResourceOrgPaths', [`${ORG}/r-1/ou-1/`], true, member],
  ['role', true, 'aws:ResourceOrgPaths', null, false, member],
  // The request is declared to use no VPC endpoint.
  ...['aws:SourceVpc', 'aws:SourceVpce', 'aws:VpcSourceIp', 'aws:SourceVpcArn', 'aws:VpceAccount', 'aws:VpceOrgID', 'aws:VpceOrgPaths'].flatMap((key): Row[] => [['role', true, key, 'x', false], ['role', true, key, null, true]]),
  ['role', true, 'aws:SourceIp', '203.0.113.1', true],
  ['role', true, 'aws:SourceIp', null, false],
];

describe('a declared value', () => {
  it.each(rows.map((r) => [`${r[0]}${r[1] ? '' : ' of unknown id'}: ${r[2]} = ${JSON.stringify(r[3])} is ${r[4] ? 'possible' : 'not possible'}`, r] as const))('%s', async (_name, [who, known, key, value, possible, world]) => {
    const at = { who, known, ...(world === undefined ? {} : { world }) };
    const input = request({ ...at, declaredContext: [assumed(key, value)] });
    const claim = await engine(input);
    const v = await verifier(input, request(at));
    const codes = claim.reasons.map((r) => r.code);
    const contradicts = /the declaration of .* contradicts/u;
    if (who === 'user' && !known) {
      // Without its id the groups of the user are not known either, so nothing is established in any case.
      expect([codes.includes('context-inconsistent-with-evidence'), v.outcome]).toEqual([!possible, 'UNKNOWN']);
      return;
    }
    expect([claim.engineStatus, codes]).toEqual(possible ? ['allowed-in-every-region', []] : ['unknown', ['context-inconsistent-with-evidence']]);
    if (possible) expect(v).toEqual({ status: 'VERIFIED', outcome: 'VALIDATED', details: [] });
    else expect([v.status, v.outcome, v.details.join()]).toEqual(['INCONCLUSIVE', 'UNKNOWN', expect.stringMatching(contradicts)]);
  });

  it('an environmental variable is no claim about its value', async () => {
    const input = request({ who: 'role', known: true, declaredContext: [environment('aws:SourceIp', 'network'), environment('aws:TokenIssueTime')] });
    expect((await engine(input)).engineStatus).toBe('allowed-in-every-region');
    expect(await verifier(input, request({ who: 'role', known: true }))).toEqual({ status: 'VERIFIED', outcome: 'VALIDATED', details: [] });
  });
});

describe('a declared domain', () => {
  const domain = (key: string, values: string[], more: Partial<DeclaredKeyDomain> = {}): DeclaredKeyDomain => ({ key, valued: 'single', absent: false, empty: false, values, assumptionId: 'd', ...more });
  const cases: readonly [string, Who, boolean, DeclaredKeyDomain, string | null, Partial<WorldSpec>?][] = [
    ['one value for what is known', 'session', true, domain('aws:userid', [`${ROLE_ID}:worker`]), 'domain-for-determined-key'],
    ['a user name for a role', 'role', true, domain('aws:username', ['bob']), 'domain-for-determined-key'],
    ['no possible value', 'role', true, domain('aws:userid', [`${OTHER_ID}:x`]), 'domain-against-evidence'],
    ['absence only', 'role', true, domain('aws:userid', [], { absent: true }), 'domain-against-evidence'],
    ['absence and an impossible value', 'session', false, domain('aws:userid', [`${ROLE_ID}:x`], { absent: true }), 'domain-against-evidence'],
    ['a possible value', 'role', true, domain('aws:userid', [`${ROLE_ID}:x`, `${ROLE_ID}:y`]), null],
    ['a possible value beside another', 'role', true, domain('aws:userid', [`${ROLE_ID}:x`, `${OTHER_ID}:x`]), 'domain-against-evidence'],
    ['a possible value beside absence', 'role', true, domain('aws:userid', [`${ROLE_ID}:x`], { absent: true }), 'domain-against-evidence'],
    ['a source address or none', 'role', true, domain('aws:SourceIp', ['203.0.113.1'], { absent: true }), 'domain-against-evidence'],
    ['an issue time or none', 'session', true, domain('aws:TokenIssueTime', ['2026-11-30T00:00:00Z'], { absent: true }), 'domain-against-evidence'],
    ['paths or the empty set of them', 'role', true, domain('aws:PrincipalOrgPaths', [`${ORG}/r-ab12/`], { valued: 'multi', empty: true }), 'domain-against-evidence', member],
    ['an endpoint where there is none', 'role', true, domain('aws:SourceVpce', ['vpce-1']), 'domain-for-determined-key'],
    ['an endpoint or none', 'role', true, domain('aws:SourceVpce', ['vpce-1'], { absent: true }), 'domain-for-determined-key'],
    ['no source address', 'role', true, domain('aws:SourceIp', [], { absent: true }), 'domain-against-evidence'],
    ['only the empty set of paths', 'role', true, domain('aws:PrincipalOrgPaths', [], { valued: 'multi', empty: true }), 'domain-against-evidence', member],
  ];
  it.each(cases)('%s', async (_name, who, known, d, code, world) => {
    // Every state of the key is allowed, so the policies say nothing of whether the domain is right.
    const set = d.valued === 'multi' ? 'ForAnyValue:' : '';
    const inline = { a: doc(allow(), allow({ [`${set}StringLike`]: { [d.key]: 'zz' } })) };
    const at = { who, known, inline, ...(world === undefined ? {} : { world }) };
    const c = request({ ...at, domains: [d] });
    const claim = await engine(c);
    expect([claim.engineStatus, claim.reasons.map((r) => r.code)]).toEqual(code === null ? ['allowed-in-every-region', []] : ['unknown', [code]]);
    if (code === null) expect(await verifier(c, c)).toEqual({ status: 'VERIFIED', outcome: 'VALIDATED', details: [] });
    else {
      const v = await verifier(c, request(at));
      expect([v.status, v.outcome, v.details.join()]).toEqual(['INCONCLUSIVE', 'UNKNOWN', expect.stringMatching(code === 'domain-against-evidence' ? /the domain of .* contradicts the request/u : /a domain is declared for .* determined/u)]);
    }
  });
});

describe('a key that is said to vary', () => {
  type Said = Pick<Situation, 'declaredContext' | 'domains'>;
  const outcome = async (who: Who, condition: object, said: Said, world?: Partial<WorldSpec>): Promise<unknown[]> => {
    const r = await classifySuppliedRequest(request({ who, known: true, trust: doc(trusts(condition)), ...said, ...(world === undefined ? {} : { world }) }));
    if (!r.ok) throw new Error(r.issues.join('; '));
    return [r.value.outcome, r.value.dependsOn, r.value.verification.verificationStatus];
  };
  const varies = (key: string): Said => ({ declaredContext: [environment(key)] });
  const absentOr = (key: string, value: string): Said => ({ domains: [{ key, valued: 'single', absent: true, empty: false, values: [value], assumptionId: 'd' }] });

  // The grant is for a state that cannot occur: the outcome does not depend on the key.
  it.each([
    ['aws:SourceIp', '203.0.113.1', 'role'],
    ['aws:TokenIssueTime', '2026-11-30T00:00:00Z', 'role'],
    ['aws:TokenIssueTime', '2026-11-30T00:00:00Z', 'session'],
  ] as const)('%s is not taken as missing where it is always there', async (key, value, who) => {
    const missing = { Null: { [key]: 'true' } };
    expect((await outcome(who, missing, absentOr(key, value))).slice(0, 2)).toEqual(['UNKNOWN', null]);
    expect(await outcome(who, missing, varies(key))).toEqual(['REJECTED', null, 'VERIFIED']);
    expect(await outcome(who, { Null: { [key]: 'false' } }, varies(key))).toEqual(['VALIDATED', null, 'VERIFIED']);
  });

  it('a source address still decides by its value', async () => {
    const from = { IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } };
    expect(await outcome('role', from, varies('aws:SourceIp'))).toEqual(['CONDITIONAL', 'aws:sourceip', 'VERIFIED']);
    expect(await outcome('role', from, { domains: [{ key: 'aws:SourceIp', valued: 'single', absent: false, empty: false, values: ['203.0.113.1', '192.0.2.1'], assumptionId: 'd' }] })).toEqual(['CONDITIONAL', 'aws:sourceip', 'VERIFIED']);
  });

  it('a key of which a part is known, or that is not there, does not decide', async () => {
    const other = { StringEquals: { 'aws:userid': `${OTHER_ID}:x` } };
    // Engine and verifier each call it unknown: the claim is verified, and it does not say that the key decides.
    const open = ['UNKNOWN', null, 'VERIFIED'];
    expect(await outcome('role', other, varies('aws:userid'))).toEqual(open);
    // A request that goes through no endpoint never has the key of one, so the grant is never there.
    expect(await outcome('role', { StringEquals: { 'aws:SourceVpce': 'vpce-1' } }, varies('aws:SourceVpce'))).toEqual(['REJECTED', null, 'VERIFIED']);
    for (const key of ['aws:PrincipalOrgPaths', 'aws:ResourceOrgPaths']) expect([key, ...(await outcome('role', { 'ForAnyValue:StringLike': { [key]: 'o-other/*' } }, varies(key), member))]).toEqual([key, ...open]);
    expect((await outcome('role', other, { domains: [{ key: 'aws:userid', valued: 'single', absent: false, empty: false, values: [`${ROLE_ID}:good`, `${OTHER_ID}:x`], assumptionId: 'd' }] })).slice(0, 2)).toEqual(['UNKNOWN', null]);
    expect((await outcome('role', { StringEquals: { 'aws:SourceVpce': 'vpce-1' } }, absentOr('aws:SourceVpce', 'vpce-1'))).slice(0, 2)).toEqual(['UNKNOWN', null]);
  });
});

describe('a key that varies and is compared with what it never holds', () => {
  const outcome = async (condition: object, inline?: object, declared: Partial<Pick<Situation, 'who' | 'declaredContext' | 'domains'>> = {}): Promise<unknown[]> => {
    const keys = [...new Set(Object.values(condition).flatMap((c) => Object.keys(c as object)))];
    const r = await classifySuppliedRequest(request({ who: 'role', known: true, trust: doc(trusts(condition)), declaredContext: keys.map((k) => environment(k)), ...(inline === undefined ? {} : { inline: { a: inline } }), ...declared }));
    if (!r.ok) throw new Error(r.issues.join('; '));
    return [r.value.verification.verificationStatus, r.value.outcome, r.value.dependsOn];
  };
  const OPEN = ['VERIFIED', 'UNKNOWN', null];

  // The value of the policy is one that no request has: the grant is never given, and the key does not decide it.
  it.each<[string, string, string]>([
    ['StringEquals', 'aws:SourceIp', '203.0.113.0/24'],
    ['StringLike', 'aws:SourceIp', '10.*'],
    ['NumericEquals', 'aws:SourceIp', '7'],
    ['StringEquals', 'aws:SourceIp', 'true'],
    ['StringEquals', 'aws:TokenIssueTime', 'soon'],
    ['StringLike', 'aws:CurrentTime', '2026-*'],
    ['NumericLessThan', 'aws:CurrentTime', '7'],
    ['StringEquals', 'aws:EpochTime', 'soon'],
    ['StringEquals', 'aws:MultiFactorAuthAge', 'short'],
    ['Bool', 'aws:MultiFactorAuthAge', 'true'],
    ['StringEquals', 'sts:DurationSeconds', 'short'],
    ['StringEquals', 'aws:MultiFactorAuthPresent', 'yes'],
    ['StringEquals', 'aws:MultiFactorAuthPresent', 'True'],
    ['StringLike', 'aws:MultiFactorAuthPresent', 't*'],
    ['NumericEquals', 'AWS:MultiFactorAuthPresent', '1'],
    ['StringLike', 'aws:MultiFactorAuthPresent', 'true*'],
    ['StringEquals', 'aws:SecureTransport', 'yes'],
    ['StringEquals', 'aws:ViaAWSService', 'yes'],
    ['StringLike', 'aws:ViaAWSService', 'true*'],
    ['StringNotEquals', 'aws:SourceIp', '203.0.113.0/24'],
  ])('%s on %s with %s', async (operator, key, value) => {
    expect(await outcome({ [operator]: { [key]: value } })).toEqual(OPEN);
  });

  it.each<[string, string, string]>([
    ['IpAddress', 'aws:SourceIp', '203.0.113.0/24'],
    ['DateLessThan', 'aws:TokenIssueTime', '2026-11-30T00:00:00Z'],
    ['DateLessThan', 'aws:EpochTime', '2026-11-30T00:00:00Z'],
    ['NumericLessThan', 'aws:EpochTime', '1790000000'],
    ['Bool', 'aws:ViaAWSService', 'true'],
    ['StringEquals', 'aws:ViaAWSService', 'true'],
    ['StringLike', 'aws:ViaAWSService', 'true'],
    ['StringEqualsIfExists', 'aws:ViaAWSService', 'false'],
    ['StringNotEquals', 'aws:ViaAWSService', 'false'],
    ['StringEquals', 'aws:SourceVpc', 'vpc-1'],
  ])('%s on %s with %s is a condition it can meet', async (operator, key, value) => {
    const r = await outcome({ [operator]: { [key]: value } });
    expect(r).toEqual(key === 'aws:SourceVpc' ? ['VERIFIED', 'REJECTED', null] : ['VERIFIED', 'CONDITIONAL', key.toLowerCase()]);
  });

  it('a condition on whether the key is there reads no value, and a set of a key that is always there is not empty', async () => {
    // Only a user can have a second factor.
    expect(await outcome({ Null: { 'aws:MultiFactorAuthAge': 'false' }, NumericLessThan: { 'aws:MultiFactorAuthAge': '300' } }, undefined, { who: 'user' })).toEqual(['VERIFIED', 'CONDITIONAL', 'aws:multifactorauthage']);
    const { atoms } = extractAtoms(doc(allow({ Null: { 'aws:MultiFactorAuthAge': 'false' }, NumericLessThan: { 'aws:MultiFactorAuthAge': '300' } })));
    expect([atoms.length, readsAnotherForm('aws:multifactorauthage', atoms)]).toEqual([2, false]);
    // The address is one value, and a set operator is not read on it.
    for (const operator of ['ForAnyValue:IpAddress', 'ForAllValues:IpAddress']) expect(await outcome({ [operator]: { 'aws:SourceIp': '10.0.0.0/8' } }), operator).toEqual(OPEN);
  });

  it('also when two conditions together name both booleans, or read the key in two ways', async () => {
    const flag = 'aws:ViaAWSService';
    expect(await outcome({ StringEquals: { [flag]: ['true', 'false'] } })).toEqual(OPEN);
    expect(await outcome({ StringEquals: { [flag]: 'true' } }, doc(allow(), deny({ StringEquals: { [flag]: 'false' } })))).toEqual(OPEN);
    expect(await outcome({ StringEquals: { [flag]: 'true' } }, doc(allow(), deny({ StringNotEquals: { [flag]: 'true' } })))).toEqual(['VERIFIED', 'CONDITIONAL', flag.toLowerCase()]);
    expect(await outcome({ StringEquals: { [flag]: 'true' }, Bool: { [flag]: 'true' } })).toEqual(OPEN);
  });

  it('but a declared value and a declared domain are read as they are, and a sure outcome stands', async () => {
    const block = { StringEquals: { 'aws:SourceIp': '203.0.113.0/24' } };
    expect(await outcome(block, undefined, { declaredContext: [assumed('aws:SourceIp', '203.0.113.1')] })).toEqual(['VERIFIED', 'REJECTED', null]);
    expect(await outcome(block, undefined, { declaredContext: [], domains: [{ key: 'aws:SourceIp', valued: 'single', absent: false, empty: false, values: ['203.0.113.1', '203.0.113.2'], assumptionId: 'd' }] })).toEqual(['VERIFIED', 'REJECTED', null]);
    expect(await outcome(block, doc(deny()))).toEqual(['VERIFIED', 'REJECTED', null]);
  });
});

describe('what the evidence gives needs no declaration', () => {
  it('a condition on the unique id is decided for a session, and open for a role', async () => {
    const at = async (who: Who, userid: string): Promise<string> => {
      const r = await classifySuppliedRequest(request({ who, known: true, trust: doc(trusts({ StringEquals: { 'aws:userid': userid } })) }));
      return r.ok ? r.value.outcome : 'refused';
    };
    expect([await at('session', `${ROLE_ID}:worker`), await at('session', `${ROLE_ID}:other`), await at('role', `${ROLE_ID}:worker`), await at('user', BOB_ID), await at('user', OTHER_ID)]).toEqual(['VALIDATED', 'REJECTED', 'UNKNOWN', 'VALIDATED', 'REJECTED']);
  });

  it('a denial for whoever has no user name holds for a session', async () => {
    const r = await classifySuppliedRequest(request({ who: 'session', known: true, inline: { a: doc(allow(), deny({ Null: { 'aws:username': 'true' } })) } }));
    expect(r.ok && r.value.outcome).toBe('REJECTED');
  });
});

describe('a supplied path', () => {
  const classify = async (c: HistoryCase): Promise<{ readonly input: HistoryInput; readonly claim: HistoryClassification }> => {
    // The user has one group, which says nothing of what is asked.
    const input = historyCase({ groups: groupsOf({}, 'AIDAEXAMPLEEXAMPLE01'), ...c }, evaluator);
    const r = await classifyHistory(input);
    if (!r.ok) throw new Error(r.issues.join('; '));
    return { input, claim: r.value };
  };
  const verify = (claim: unknown, i: HistoryInput) =>
    verifyHistoryClassification({ ...i, classification: claim, profileDigest: PROFILE, read: reader(i.store) });
  const outcome = async (c: HistoryCase): Promise<unknown[]> => {
    const { input, claim } = await classify(c);
    const v = await verify(claim, input);
    return [v.status, v.outcome];
  };

  it('has the source identity that the step names, whatever the session has', async () => {
    const began = (sourceIdentity: string): HistoryCase => ({ begins: { origin: { kind: 'assume-role' }, sessionName: 'at-work', sourceIdentity: 'alice', transitiveTagKeys: [], sessionPolicy: false }, last: { sourceIdentity }, requests: { s2: { declaredContext: [assumed('sts:SourceIdentity', sourceIdentity)] } } });
    // No consistent record has the two apart: this one is written by hand.
    const { conclusion } = historyCase(began('alice'), evaluator);
    const r = await classifyHistory({ ...historyCase(began('bob'), evaluator), conclusion });
    expect(r.ok ? r.value.positions.map((p) => [p.stepId, p.reasons.map((x) => x.code)]) : r.issues).toEqual([['s2', []], ['s2.set-source-identity', ['no-request']]]);
  });

  it('fixes the unique id of the session it opened', async () => {
    const only = (userid: string): object => doc(trusts({ StringEquals: { 'aws:userid': userid } }));
    const says = (key: string, value: string | null, step = 's2'): NonNullable<HistoryCase['requests']> => ({ [step]: { declaredContext: [assumed(key, value)] } });
    expect(await outcome({ trust: only(`${ROLE_ID}:session-s1`) })).toEqual(['VERIFIED', 'VALIDATED']);
    expect(await outcome({ trust: only(`${OTHER_ID}:session-zz`) })).toEqual(['VERIFIED', 'REJECTED']);
    expect(await outcome({ trust: only(`${OTHER_ID}:session-zz`), requests: says('aws:userid', `${OTHER_ID}:session-zz`) })).toEqual(['VERIFIED', 'UNKNOWN']);
    expect(await outcome({ trust: only(`${ROLE_ID}:session-s1`), requests: says('aws:userid', null) })).toEqual(['VERIFIED', 'UNKNOWN']);
    expect(await outcome({ trust: doc(trusts({ StringEquals: { 'aws:username': 'bob' } })), requests: says('aws:username', 'bob') })).toEqual(['VERIFIED', 'UNKNOWN']);
    expect(await outcome({ requests: says('aws:userid', OTHER_ID, 's1') })).toEqual(['VERIFIED', 'UNKNOWN']);
  });

  it('has credentials of one issue, and remembers their last use', async () => {
    // The session of the first step makes two requests: a change, and then a role assumption.
    const two = (change: Values, next: Values): HistoryCase => ({ changes: [{ op: 'delete', name: 'none' }], requests: { o1: { declaredContext: says(change) }, s2: { declaredContext: says(next) } } });
    type Values = Readonly<Record<string, string>>;
    const says = (values: Values) => Object.entries(values).map(([key, value]) => assumed(key, value));
    const [NOW, ISSUED] = ['aws:CurrentTime', 'aws:TokenIssueTime'];
    const plain = (await classify(two({}, {}))).claim;
    const cases: readonly [Values, Values, string | null, string][] = [
      [{ [ISSUED]: '2026-12-01T10:00:00Z' }, { [ISSUED]: '2026-12-01T10:00:00Z' }, null, ''],
      [{ [ISSUED]: '2026-12-01T10:00:00Z' }, { [ISSUED]: '2026-12-01T10:00:01Z' }, 'aws:tokenissuetime is not declared as in another request of the session', 'the credentials are not issued when the step gives them'],
      [{ [NOW]: '2026-12-01T22:00:00Z' }, { [ISSUED]: '2026-12-01T10:00:00Z' }, null, ''],
      [{ [NOW]: '2026-12-01T22:00:01Z' }, { [ISSUED]: '2026-12-01T10:00:00Z' }, 'it is not established that the credentials are still valid at the time of a request that they make', 'the credentials of the request may have ended'],
    ];
    for (const [change, next, why, detail] of cases) {
      const { input, claim } = await classify(two(change, next));
      const reasons = claim.positions.find((p) => p.stepId === 's2')?.reasons.map((r) => r.source);
      expect(reasons, JSON.stringify([change, next])).toEqual(why === null ? [] : [why]);
      const f = await verify({ ...structuredClone(plain), binding: claim.binding }, input);
      const said = f.positions.find((p) => p.stepId === 's2')?.detail;
      if (why === null) expect(said).not.toMatch(/credentials/u);
      else expect(said).toBe(detail);
    }
  });

  it('begins with long-term credentials, which have no issue time', async () => {
    const says = (key: string, value: string | null, step: string): HistoryCase => ({ requests: { [step]: { declaredContext: [assumed(key, value)] } } });
    const domain = (key: string): DeclaredKeyDomain => ({ key, valued: 'single', absent: true, empty: false, values: ['true'], assumptionId: 'd' });
    const cases: readonly [HistoryCase, string, boolean][] = [
      [says('aws:TokenIssueTime', '2026-11-30T00:00:00Z', 's1'), 's1', false],
      [says('aws:TokenIssueTime', null, 's1'), 's1', true],
      [{ domains: { s1: [domain('aws:TokenIssueTime')] } }, 's1', false],
      // A role assumption can pass a code of its own.
      [says('aws:MultiFactorAuthPresent', 'true', 's1'), 's1', true],
      [{ domains: { s1: [domain('aws:MultiFactorAuthPresent')] } }, 's1', true],
      // That none was used is not in a request with these credentials.
      [says('aws:MultiFactorAuthPresent', 'false', 's1'), 's1', false],
      [{ domains: { s1: [{ ...domain('aws:MultiFactorAuthPresent'), values: ['true', 'false'] }] } }, 's1', false],
      [{ requests: { s1: { declaredContext: [environment('aws:MultiFactorAuthPresent')] } } }, 's1', false],
      [says('aws:MultiFactorAuthPresent', null, 's1'), 's1', true],
      [says('aws:MultiFactorAuthPresent', 'false', 's2'), 's2', true],
      [says('aws:TokenIssueTime', '2026-11-30T00:00:00Z', 's2'), 's2', true],
      // What is known does not vary.
      [{ requests: { s1: { declaredContext: [environment('aws:TokenIssueTime')] } } }, 's1', false],
      [{ requests: { s1: { declaredContext: [environment('sts:RoleSessionName')] } } }, 's1', false],
      [{ requests: { s1: { declaredContext: [environment('aws:RequestTag/team')] } } }, 's1', false],
      [{ requests: { s2: { declaredContext: [environment('aws:SourceIdentity')] } } }, 's2', false],
      // Credentials that a service or an identity provider gave are not those of a history.
      ...['aws:FederatedProvider', 'aws:Ec2InstanceSourceVpc', 'aws:Ec2InstanceSourcePrivateIPv4', 'ec2:SourceInstanceArn', 'lambda:SourceFunctionArn', 'ssm:SourceInstanceArn', 'codebuild:BuildArn', 'codebuild:ProjectArn'].flatMap((key): [HistoryCase, string, boolean][] => [
        [says(key, 'x', 's1'), 's1', false],
        [says(key, 'x', 's2'), 's2', false],
        [says(key, null, 's2'), 's2', true],
        [{ domains: { s2: [domain(key)] } }, 's2', false],
      ]),
    ];
    const plain = (await classify({})).claim;
    for (const [i, [c, step, act]] of cases.entries()) {
      const { input, claim } = await classify(c);
      const position = claim.positions.find((p) => p.stepId === step);
      expect([i, position?.reasons.map((r) => r.code)]).toEqual([i, act ? [] : ['request-mismatch']]);
      const v = await verify(claim, input);
      expect([i, v.status, v.outcome]).toEqual([i, 'VERIFIED', act ? 'VALIDATED' : 'UNKNOWN']);
      if (act) continue;
      // The Allow of the plain request, given to this one.
      const altered = { ...structuredClone(plain), binding: claim.binding };
      const f = await verify(altered, input);
      expect([i, f.status, f.outcome, f.positions.find((p) => p.stepId === step)?.detail]).toEqual([i, 'FAILED', 'UNKNOWN', 'the request is not the act of the step']);
    }
  });
});
