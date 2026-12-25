// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Requests that need more than their own action, and lists tested as single
 * values (M4c). Both once gave a permission that was not established, in the
 * engine and in the verifier alike, so every case is put to each of them
 * alone: what the engine says, and what the verifier answers to a claim
 * that says otherwise. The expected answers are written by hand from the
 * documentation of AWS.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { uncertaintyClass, type DeclaredKeyDomain, type HistoryClassification, type RequestSpec, type RequestClassification } from '../../src/domain/index.js';
import { MULTIVALUED_KEYS, classifyHistory, classifyRequest, evaluateRequest, extractAtoms, fragmentProfile, fragmentProfileDigest, notPrincipalOpen } from '../../src/validation/index.js';
import { holdsList, needsMore, readConditions, verifyHistoryClassification, verifyRequestClassification } from '../../src/verification/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import type { MemoryStore } from '../validation/memory-store.js';
import { MEMBER } from '../validation/world.js';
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
const ASSUMPTION = 'model-no-undeclared-session-elements';
const UNDECLARED = 'session tags, source identity and provided contexts that the request does not declare are neither passed nor inherited';
const PROVIDER = 'arn:aws:iam::aws:contextProvider/IdentityCenter';
const reader = (store: { read: MemoryStore['read'] }) => async (ref: Parameters<MemoryStore['read']>[0]) => {
  const r = await store.read(ref);
  return r.ok ? r.value : null;
};
async function run(c: Case) {
  const r = await classifySuppliedRequest(supplied(c, evaluator));
  if (!r.ok) throw new Error(r.issues.join('; '));
  return r.value;
}
const brief = async (c: Case): Promise<unknown[]> => {
  const e = await run(c);
  return [e.classification.engineStatus, e.verification.verificationStatus, e.outcome];
};
/** The conclusion about the concrete request, without regions. */
async function concrete(c: Case, by: Evaluator = evaluator): Promise<unknown> {
  const { snapshot, spec, store } = supplied(c, evaluator);
  const r = await evaluateRequest({ snapshot, spec, store, evaluator: by });
  return r.kind === 'concluded' && r.conclusion.result.kind === 'conclusion' ? [r.conclusion.result.conclusion, r.conclusion.blockers.map((b) => b.code)] : r.kind;
}
/** What the verifier answers to the claim the engine makes, changed. */
async function forged(c: Case, change: (claim: RequestClassification) => void) {
  const input = supplied(c, evaluator);
  const r = await classifyRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  const claim = structuredClone(r.value);
  change(claim);
  const v = await verifyRequestClassification({ classification: claim, spec: input.spec, domains: input.domains, snapshot: input.snapshot, evaluator, profileDigest: PROFILE, read: reader(input.store) });
  return { v, brief: [v.status, v.outcome, ...v.checks.filter((x) => x.status !== 'pass').map((x) => x.id)] };
}
/** The first cell, left unknown by the engine, turned into an Allow of the whole. */
const allowedNow = (claim: RequestClassification): void => {
  const [cell] = claim.cells;
  if (cell === undefined) throw new Error('no cell');
  Object.assign(cell, { decision: 'allow', basis: null, decisive: [{ policy: 0, statement: 0 }] });
  claim.engineStatus = 'allowed-in-every-region';
  claim.reasons = [];
  claim.assumptions.push({ assumptionId: ASSUMPTION, subject: UNDECLARED });
};
const declares = (...declaredContext: ReturnType<typeof assumed>[]): Case => ({ spec: { declaredContext } });

/** Every element that needs `sts:TagSession`, `sts:SetSourceIdentity` or `sts:SetContext`. Both policies allow `sts:AssumeRole` only. */
const CARRIED: Readonly<Record<string, Case>> = {
  'tag keys': declares(assumed('aws:TagKeys', ['team'])),
  'a tag, with the key in another case': declares(assumed('AWS:requestTAG/team', 'blue')),
  'transitive tag keys': declares(assumed('sts:TransitiveTagKeys', ['team'])),
  'a source identity': declares(assumed('sts:SourceIdentity', 'alice')),
  'the source identity of the calling session': asSession({ declaredContext: [assumed('aws:SourceIdentity', 'alice')] }),
  'a provided context': declares(assumed('sts:RequestContextProviders', [PROVIDER])),
  'a key of a provided context': declares(assumed('sts:RequestContext/identitycenter:UserId', 'u-1')),
  'an environmental source identity': { spec: { declaredContext: [{ key: 'sts:SourceIdentity', value: { state: 'present', value: 'alice' }, justification: { kind: 'environment', variable: 'who', scope: 'per-request' } }] } },
};

const may = (key: string, valued: 'single' | 'multi', values: string[], absent = false): DeclaredKeyDomain => ({ key, valued, absent, empty: false, values, assumptionId: 'may' });
/** The same elements, left open by the caller and named by no policy. */
const LEFT_OPEN: Readonly<Record<string, Case>> = {
  'tag keys by a domain': { domains: [may('aws:TagKeys', 'multi', ['team'])] },
  'tag keys by a domain that may be absent': { domains: [may('aws:TagKeys', 'multi', ['team'], true)] },
  'transitive tag keys by a domain': { domains: [may('sts:TransitiveTagKeys', 'multi', ['team'], true)] },
  'a tag by a domain, in another case': { domains: [may('AWS:requestTAG/team', 'single', ['blue'])] },
  'a source identity by a domain': { domains: [may('sts:SourceIdentity', 'single', ['alice'], true)] },
  'the source identity of the calling session by a domain': { ...asSession(), domains: [may('aws:SourceIdentity', 'single', ['alice'], true)] },
  'a provided context by a domain': { domains: [may('sts:RequestContextProviders', 'multi', [PROVIDER])] },
  'a key of a provided context by a domain': { domains: [may('sts:RequestContext/identitycenter:UserId', 'single', ['u-1'], true)] },
  'tag keys by the environment': declares(environment('aws:TagKeys', 'who')),
  'a source identity by the environment': declares(environment('sts:SourceIdentity', 'who')),
};

describe('an element the caller leaves open', () => {
  it.each(Object.entries(LEFT_OPEN))('%s: the request is not allowed by its action alone', async (_name, c) => {
    const e = await run(c);
    expect([e.classification.engineStatus, e.verification.verificationStatus, e.outcome]).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
    expect(e.classification.reasons.map((r) => r.code)).toEqual(['additional-permission-not-modelled']);
    if (c.domains === undefined) expect(await concrete(c)).toEqual(['UNKNOWN', ['additional-permission-not-modelled']]);
    expect(await brief({ ...c, inline: { a: doc(allow(), deny()) } })).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
  });

  it.each(Object.entries(LEFT_OPEN))('%s: the verifier does not confirm a claim that allows it', async (_name, c) => {
    expect((await forged(c, allowedNow)).brief).toEqual(['INCONCLUSIVE', 'UNKNOWN', 'cell:0']);
  });

  it('a condition on another key changes nothing', async () => {
    const inline = { a: doc(allow({ StringEquals: { 'aws:RequestedRegion': 'eu-west-1' } })) };
    const declared = [assumed('aws:RequestedRegion', 'eu-west-1')];
    expect(await brief({ inline, spec: { declaredContext: declared } })).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
    expect(await brief({ inline, spec: { declaredContext: declared }, domains: [may('aws:TagKeys', 'multi', ['team'], true)] })).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
  });

  it('a condition that tells the regions of the key apart leaves the one without it allowed', async () => {
    const inline = { a: doc(allow(), deny({ Null: { 'sts:SourceIdentity': 'false' } })) };
    expect(await brief({ inline, domains: [may('sts:SourceIdentity', 'single', ['alice'], true)] })).toEqual(['depends-on-context', 'VERIFIED', 'CONDITIONAL']);
  });

  it('a domain without a value, or of a key that needs nothing, leaves the Allow', async () => {
    for (const domains of [[{ ...may('aws:TagKeys', 'multi', [], true), empty: true }], [may('sts:SourceIdentity', 'single', [], true)], [may('aws:PrincipalTag/team', 'single', ['blue'], true)], [may('sts:ExternalId', 'single', ['x-1'])]]) {
      expect(await brief({ domains })).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
    }
  });
});

describe('an element that needs a permission of its own', () => {
  it.each(Object.entries(CARRIED))('%s: an allowed action is not an allowed request', async (_name, c) => {
    const e = await run(c);
    expect([e.classification.engineStatus, e.verification.verificationStatus, e.outcome]).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
    expect(e.classification.reasons.map((r) => r.code)).toEqual(['additional-permission-not-modelled']);
    expect(await concrete(c)).toEqual(['UNKNOWN', ['additional-permission-not-modelled']]);
  });

  it.each(Object.entries(CARRIED))('%s: the verifier does not confirm a claim that allows it', async (_name, c) => {
    const f = await forged(c, allowedNow);
    expect(f.brief).toEqual(['INCONCLUSIVE', 'UNKNOWN', 'cell:0']);
    expect(f.v.checks.find((x) => x.id === 'cell:0')?.detail).toBe('the call needs a permission beside sts:AssumeRole');
  });

  it('a policy that denies the other permission is no more than another reason', async () => {
    const c = declares(assumed('aws:TagKeys', ['team', 'env']));
    const no = doc({ Effect: 'Deny', Action: 'sts:TagSession', Resource: '*' });
    for (const denied of [{ inline: { a: doc(allow()), no } }, { trust: doc(trusts(), { Effect: 'Deny', Principal: '*', Action: 'sts:TagSession' }) }, { world: inOrganization({ 'p-notagging': no }) }]) expect(await brief({ ...c, ...denied })).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
  });

  it('a denial stands: another permission cannot undo it', async () => {
    for (const c of Object.values(CARRIED)) {
      expect(await brief({ ...c, inline: { a: doc(allow(), deny()) } })).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
      expect(await brief({ ...c, inline: {} })).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    }
  });

  it('what is declared absent or empty is not carried, and what looks similar is something else', async () => {
    const without = [assumed('aws:TagKeys', []), assumed('aws:RequestTag/team', null), assumed('sts:TransitiveTagKeys', []), assumed('sts:SourceIdentity', null), assumed('aws:SourceIdentity', null), assumed('sts:RequestContextProviders', null)];
    const other = [assumed('aws:PrincipalTag/team', 'blue'), assumed('sts:ExternalId', 'x-1'), assumed('sts:RoleSessionName', 'job'), assumed('aws:SourceIp', '203.0.113.1')];
    for (const c of [declares(...without), declares(...other)]) {
      const e = await run(c);
      expect([e.classification.engineStatus, e.verification.verificationStatus, e.outcome]).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
      expect(await concrete(c)).toEqual(['ALLOW', []]);
    }
  });

  it('a region in which the element is there is not allowed, the others are', async () => {
    const present = { Null: { 'sts:SourceIdentity': 'false' } };
    const absent = { Null: { 'sts:SourceIdentity': 'true' } };
    const e = await run({ inline: { a: doc(allow(present), allow(absent)) } });
    const presence = e.classification.regions?.keys.flatMap((k) => (k.status === 'split' ? k.regions.map((r) => r.presence) : []));
    expect(e.classification.cells.map((c) => [presence?.[c.regions[0] ?? -1], c.decision]).sort()).toEqual([['absent', 'allow'], ['present', 'unknown']]);
    expect(e.outcome).toBe('UNKNOWN');
    // Denied where it is there: the remaining regions carry nothing.
    const c: Case = { inline: { a: doc(allow(), deny(present)) }, spec: { declaredContext: [environment('sts:SourceIdentity', 'who')] } };
    expect(await brief(c)).toEqual(['depends-on-context', 'VERIFIED', 'CONDITIONAL']);
    expect(await brief({ ...c, inline: { a: doc(allow(), deny(absent)) } })).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
    const domain: DeclaredKeyDomain = { key: 'aws:TagKeys', valued: 'multi', absent: true, empty: true, values: ['team'], assumptionId: 'tags' };
    const inline = { a: doc(allow({ 'ForAllValues:StringEquals': { 'aws:TagKeys': ['team'] } })) };
    expect(await brief({ inline, domains: [domain] })).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
    expect(await brief({ inline, domains: [{ ...domain, values: [] }] })).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
  });

  it('a claim that allows such a region is not confirmed', async () => {
    const inline = { a: doc(allow({ Null: { 'sts:SourceIdentity': 'false' } }), allow({ Null: { 'sts:SourceIdentity': 'true' } })) };
    const f = await forged({ inline }, (claim) => {
      for (const c of claim.cells) if (c.decision === 'unknown') Object.assign(c, { decision: 'allow', basis: null, decisive: [{ policy: 0, statement: 0 }] });
      claim.engineStatus = 'allowed-in-every-region';
      claim.reasons = [];
    });
    expect([f.v.status, f.v.outcome, f.v.checks.filter((c) => c.status !== 'pass').length]).toEqual(['INCONCLUSIVE', 'UNKNOWN', 1]);
  });

  it('every Allow lists that nothing undeclared is passed, and a claim that hides it is refused', async () => {
    const e = await run({});
    expect(e.assumptions.map((a) => a.assumptionId)).toContain(ASSUMPTION);
    expect((await run({ inline: {} })).assumptions.map((a) => a.assumptionId)).not.toContain(ASSUMPTION);
    expect((await forged({}, (c) => { c.assumptions = c.assumptions.filter((a) => a.assumptionId !== ASSUMPTION); })).brief).toEqual(['FAILED', 'UNKNOWN', 'assumptions']);
    expect((await forged({ inline: {} }, (c) => { c.assumptions.push({ assumptionId: ASSUMPTION, subject: UNDECLARED }); })).brief).toEqual(['FAILED', 'UNKNOWN', 'assumptions']);
  });

  it('property: no combination of elements is ever allowed, and the engine and the verifier know the same ones', async () => {
    const element = fc.constantFrom(assumed('aws:TagKeys', ['a']), assumed('aws:RequestTag/a', 'x'), assumed('sts:TransitiveTagKeys', ['a']), assumed('sts:SourceIdentity', 'bob'), assumed('aws:SourceIdentity', 'bob'), assumed('sts:RequestContextProviders', [PROVIDER]));
    const harmless = fc.constantFrom(assumed('aws:PrincipalTag/a', 'x'), assumed('sts:ExternalId', 'e-1'), assumed('aws:SourceIp', '203.0.113.1'), assumed('aws:RequestTag/b', null));
    const some = <T extends { key: string }>(a: fc.Arbitrary<T>) => fc.uniqueArray(a, { selector: (d) => d.key, maxLength: 3 });
    await fc.assert(
      fc.asyncProperty(some(element), some(harmless), async (elements, rest) => {
        const e = await run(declares(...elements, ...rest));
        expect(e.outcome).toBe(elements.length === 0 ? 'VALIDATED' : 'UNKNOWN');
        expect(rest.some((d) => d.value.state === 'present' && needsMore(d.key))).toBe(false);
        expect(elements.every((d) => needsMore(d.key))).toBe(true);
      }),
      { numRuns: 30 },
    );
  });
});

describe('a key that holds a list, tested as if it held one value', () => {
  const both = (key: string) => doc(allow(), deny({ StringEquals: { [key]: 'a' }, StringLike: { [key]: 'b*' } }));

  it.each(['aws:TagKeys', 'aws:PrincipalOrgPaths', 'aws:CalledVia', 'AWS:tagkeys', 'sts:TransitiveTagKeys'])('%s: two values can satisfy two conditions that exclude each other for one', async (key) => {
    const e = await run({ inline: { a: both(key) } });
    expect([e.classification.engineStatus, e.verification.verificationStatus, e.outcome]).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
    expect(e.classification.reasons.map((r) => r.code)).toContain('condition-not-read');
  });

  it('also where the key is declared, with one value or a list, or has a domain of single values', async () => {
    const inline = { a: doc(allow(), deny({ StringEquals: { 'aws:CalledVia': 'athena.amazonaws.com' } })) };
    for (const value of ['glue.amazonaws.com', ['glue.amazonaws.com'], null]) {
      const c = { ...declares(assumed('aws:CalledVia', value)), inline };
      expect([value, await brief(c)]).toEqual([value, ['unknown', 'VERIFIED', 'UNKNOWN']]);
      expect(await concrete(c)).toEqual(['UNKNOWN', expect.arrayContaining(['set-operator-missing'])]);
    }
    const domain: DeclaredKeyDomain = { key: 'aws:CalledVia', valued: 'single', absent: true, empty: false, values: ['glue.amazonaws.com'], assumptionId: 'paths' };
    expect(await brief({ inline, domains: [domain] })).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
  });

  it('a Deny with such a condition decides nothing, and one without it still does', async () => {
    const loose = deny({ StringEquals: { 'aws:CalledVia': 'athena.amazonaws.com' } });
    const c = declares(assumed('aws:CalledVia', 'athena.amazonaws.com'));
    // The pinned evaluator does not apply such a Deny. An evaluator that did would change nothing.
    expect(await concrete({ ...c, inline: { a: doc(allow(), loose) } })).toEqual(['UNKNOWN', ['set-operator-missing']]);
    const applies: Evaluator = { evaluate: (call) => evaluator.evaluate(JSON.parse(JSON.stringify(call).replaceAll(JSON.stringify({ StringEquals: { 'aws:CalledVia': 'athena.amazonaws.com' } }), '{}')) as typeof call), dispose: async () => {} };
    expect(await concrete({ ...c, inline: { a: doc(allow(), loose) } }, applies)).toEqual(['UNKNOWN', ['deny-not-robust']]);
    expect(await concrete({ ...c, inline: { a: doc(allow(), loose, deny()) } }, applies)).toEqual(['DENY', []]);
    expect(await brief({ ...c, inline: { a: doc(allow(), loose) } })).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
    expect(await brief({ ...c, inline: { a: doc(allow(), loose, deny()) } })).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    expect(await brief({ inline: { a: doc(allow(), loose, deny()) } })).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
  });

  it('a claim that hides such a condition is refused, for a declared key too', async () => {
    const loose = deny({ StringEquals: { 'aws:CalledVia': 'athena.amazonaws.com' } });
    for (const c of [{}, declares(assumed('aws:CalledVia', 'athena.amazonaws.com'))]) {
      const at = { ...c, inline: { a: doc(allow(), loose, deny()) } };
      expect((await forged(at, () => undefined)).brief).toEqual(['VERIFIED', 'REJECTED']);
      expect((await forged(at, (claim) => { claim.reasons = []; })).brief).toEqual(['FAILED', 'UNKNOWN', 'reasons']);
      expect((await forged(at, (claim) => { claim.reasons = []; if (claim.regions !== null) claim.regions.unread = []; })).brief).toEqual(['FAILED', 'UNKNOWN', 'regions']);
    }
  });

  it('a set operator on a key with one value is not read, also where the value is known', async () => {
    const own = (operator: string, value: string) => ({ [operator]: { 'aws:PrincipalAccount': value } });
    for (const operator of ['ForAnyValue:StringEquals', 'ForAllValues:StringEquals']) {
      expect(await brief({ inline: { a: doc(allow(own(operator, MEMBER))) } })).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
      expect(await brief({ inline: { a: doc(allow(), deny(own(operator, '999999999999'))) } })).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
      const denied = { inline: { a: doc(allow(), deny(own(operator, '999999999999')), deny()) } };
      expect(await brief(denied)).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
      expect((await forged(denied, (claim) => { claim.reasons = []; })).brief).toEqual(['FAILED', 'UNKNOWN', 'reasons']);
    }
    // Beside such a condition the others on the key are not used either.
    expect(await brief({ inline: { a: doc(allow(own('ForAnyValue:StringEquals', MEMBER)), allow(own('StringEquals', MEMBER))) } })).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
    expect(await brief({ inline: { a: doc(allow(own('StringEquals', MEMBER))) } })).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
  });

  it('set operators and the presence test are read as before', async () => {
    const sets = { a: doc(allow(), deny({ 'ForAnyValue:StringEquals': { 'aws:CalledVia': 'athena.amazonaws.com' } })) };
    expect(await brief({ ...declares(assumed('aws:CalledVia', ['glue.amazonaws.com'])), inline: sets })).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
    expect(await brief({ ...declares(assumed('aws:CalledVia', ['glue.amazonaws.com', 'athena.amazonaws.com'])), inline: sets })).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    expect(await brief({ inline: { a: doc(allow(), deny({ Null: { 'aws:CalledVia': 'false' } })) }, spec: { declaredContext: [assumed('aws:CalledVia', null)] } })).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
  });

  it('the two lists of such keys, written apart, are the documented one', () => {
    const documented = [
      'aws:CalledVia', 'aws:PrincipalOrgPaths', 'aws:PrincipalServiceNamesList', 'aws:ResourceOrgPaths', 'aws:SourceOrgPaths', 'aws:TagKeys', 'aws:VpceOrgPaths',
      'kms:EncryptionContextKeys', 'kms:GrantOperations', 'kms:ResourceAliases', 'sts:IdentityTokenAudience', 'sts:IdentityTokenScope', 'sts:RequestContextProviders', 'sts:TransitiveTagKeys',
      'iam:AccountPropertyNamespaces', 'iam:RequestIdentityProviderIssuers', 'iam:ResourceIdentityProviderIssuers', 's3:InventoryAccessibleOptionalFields', 's3:RequestObjectTagKeys',
      'ec2:FisTargetArns', 'ec2:IKEVersions', 'ec2:ImageWatermarkKeys', 'ec2:VpcePrivateDnsSpecifiedDomains', 'ec2:Phase1DHGroup', 'ec2:Phase1EncryptionAlgorithms', 'ec2:Phase1IntegrityAlgorithms', 'ec2:Phase2DHGroup', 'ec2:Phase2EncryptionAlgorithms', 'ec2:Phase2IntegrityAlgorithms',
      'saml:cn', 'saml:eduorghomepageuri', 'saml:eduorgidentityauthnpolicyuri', 'saml:eduorglegalname', 'saml:eduorgsuperioruri', 'saml:eduorgwhitepagesuri',
      'saml:edupersonaffiliation', 'saml:edupersonassurance', 'saml:edupersonentitlement', 'saml:edupersonnickname', 'saml:edupersonorgunitdn', 'saml:edupersonscopedaffiliation', 'saml:edupersontargetedid',
    ];
    expect([...MULTIVALUED_KEYS].sort()).toEqual(documented.map((k) => k.toLowerCase()).sort());
    expect(documented.filter((k) => !holdsList(k) || !holdsList(k.toUpperCase()))).toEqual([]);
    for (const k of ['aws:PrincipalOrgID', 'aws:SourceIp', 'aws:RequestTag/TagKeys', 'saml:sub', 'TagKeys', 'x:TagKeys', 'constructor:name', 'aws:']) expect([k, holdsList(k), MULTIVALUED_KEYS.has(k.toLowerCase())]).toEqual([k, false, false]);
    for (const operator of ['StringEquals', 'StringNotLikeIfExists', 'ArnLike', 'NumericLessThan', 'NotIpAddressIfExists']) {
      const value = operator.startsWith('Num') ? '1' : operator.startsWith('Not') ? '10.0.0.1' : 'arn:aws:iam::1:role/x';
      const p = { Statement: { Effect: 'Deny', Condition: { [operator]: { 'aws:TagKeys': value } } } };
      expect(extractAtoms(p)).toMatchObject({ atoms: [], unsupported: [{ reason: 'set-operator-missing', key: 'aws:TagKeys' }] });
      expect(readConditions([p])).toMatchObject({ tests: [], unread: [{ key: 'aws:TagKeys', why: 'a key with a list of values and no set operator' }] });
    }
  });

  it('both new reasons are semantics that are not modelled', () => {
    expect(['additional-permission-not-modelled', 'set-operator-missing'].map(uncertaintyClass)).toEqual(['unsupported-semantics', 'unsupported-semantics']);
  });
});

describe('NotPrincipal', () => {
  const others = (...named: string[]) => doc(trusts(), { Effect: 'Deny', NotPrincipal: { AWS: named.length === 1 ? named[0] : named }, Action: 'sts:AssumeRole' });

  it('in a trust policy has no documented meaning: no conclusion, whoever it names', async () => {
    for (const trust of [others(CALLER), others(CALLER, `arn:aws:iam::${MEMBER}:root`), others(TARGET)]) {
      const e = await run({ trust });
      expect([e.classification.engineStatus, e.verification.verificationStatus, e.outcome]).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
      expect(e.classification.reasons.map((r) => r.code)).toEqual(['unsupported:notprincipal-trust']);
      expect((await run({ trust, ...asSession() })).outcome).toBe('UNKNOWN');
    }
  });

  it('the verifier reads that by itself, whatever the grammar of the evaluator lets through', async () => {
    const f = await forged({ trust: others(CALLER) }, allowedNow);
    expect([f.brief, f.v.checks.at(-1)?.detail, f.v.evaluatorCalls]).toEqual([['INCONCLUSIVE', 'UNKNOWN', 'policies'], 'the trust policy uses NotPrincipal', 0]);
  });

  it('in a resource policy leaves an Allow open unless it names the account of a caller without a boundary', () => {
    const at = (named: unknown, boundary = 'not-applicable', policyClass = 'resource') => {
      const resolved = { facts: { principal: { accountId: MEMBER } }, coverage: [{ policyClass: 'permissions-boundary', applicability: boundary }], policies: [{ entryId: 'queue', policyClass }] } as unknown as Parameters<typeof notPrincipalOpen>[0];
      return notPrincipalOpen(resolved, new Map([['queue', doc({ Effect: 'Allow', Principal: '*' }, ...(named === null ? [] : [{ Effect: 'Deny', NotPrincipal: named }]))]]));
    };
    expect(at({ AWS: CALLER })).toEqual(['queue']);
    expect(at({ AWS: [CALLER, `arn:aws:iam::${MEMBER}:root`] })).toEqual([]);
    expect(at({ AWS: [CALLER, MEMBER] })).toEqual([]);
    expect(at({ AWS: [CALLER, 'arn:aws:iam::999999999999:root'] })).toEqual(['queue']);
    expect(at({ Service: 'sns.amazonaws.com' })).toEqual(['queue']);
    expect(at({ AWS: [CALLER, MEMBER] }, 'applicable')).toEqual(['queue']);
    expect(at({ AWS: [CALLER, MEMBER] }, 'unknown')).toEqual(['queue']);
    expect(at({ AWS: CALLER }, 'not-applicable', 'vpc-endpoint')).toEqual(['queue']);
    expect([at(null), at({ AWS: CALLER }, 'not-applicable', 'identity')]).toEqual([[], []]);
  });
});

describe('a step of a history that carries tags or a source identity', () => {
  const verify = (classification: unknown, input: HistoryInput) => verifyHistoryClassification({ ...input, classification, profileDigest: PROFILE, read: reader(input.store) });
  async function classify(c: HistoryCase): Promise<{ input: HistoryInput; claim: HistoryClassification }> {
    const input = historyCase(c, evaluator);
    const r = await classifyHistory(input);
    if (!r.ok) throw new Error(r.issues.join('; '));
    return { input, claim: r.value };
  }
  const at = (claim: HistoryClassification, stepId: string) => claim.positions.find((p) => p.stepId === stepId);
  const steps: Readonly<Record<string, HistoryCase>> = {
    'passes a source identity': { last: { sourceIdentity: 'alice' } },
    'passes tags': { last: { sessionTags: ['team'] } },
    'passes a transitive tag': { last: { sessionTags: ['team'], transitiveTagKeys: ['team'] } },
    'inherits a source identity': { first: { sourceIdentity: 'alice' } },
    'inherits a transitive tag': { first: { sessionTags: ['team'], transitiveTagKeys: ['team'] } },
  };

  it.each(Object.entries(steps))('%s: the position is unknown, also when its request says nothing of it', async (_name, c) => {
    const { input, claim } = await classify(c);
    expect(input.conclusion.outcome).toBe('consistent');
    const part = Object.keys(c.last ?? {}).includes('sourceIdentity') || c.first?.sourceIdentity !== undefined ? 's2.set-source-identity' : 's2.tag-session';
    expect([at(claim, 's2')?.classification?.engineStatus, claim.engineStatus]).toEqual(['allowed-in-every-region', 'unknown']);
    expect(at(claim, part)).toMatchObject({ kind: 'part', classification: null, reasons: [{ code: 'no-request', stage: 'input' }] });
    const honest = await verify(claim, input);
    expect([honest.status, honest.outcome, honest.positions.map((p) => p.stepId).at(-1)]).toEqual(['VERIFIED', 'UNKNOWN', part]);
    // Without the permission the claim is true of its positions and false of the step.
    const altered = { ...structuredClone(claim), positions: claim.positions.filter((p) => p.kind !== 'part'), engineStatus: 'allowed-at-every-position', reasons: [] };
    const v = await verify(altered, input);
    expect([v.status, v.outcome, v.checks.find((x) => x.status === 'fail')?.id]).toEqual(['FAILED', 'UNKNOWN', 'positions']);
  });

  it('a denial of the step stands', async () => {
    for (const c of Object.values(steps)) {
      const { input, claim } = await classify({ ...c, inline: { a: doc(allow(), deny()) } });
      expect([claim.engineStatus, claim.decidedBy]).toEqual(['denied-at-a-position', 's2']);
      const v = await verify(claim, input);
      expect([v.status, v.outcome]).toEqual(['VERIFIED', 'REJECTED']);
    }
  });

  it('a change of policies by a session with a source identity needs nothing more', async () => {
    const { claim } = await classify({ first: { sourceIdentity: 'alice' }, changes: [{ op: 'delete', name: 'ask' }], last: null });
    expect(at(claim, 'o1')?.reasons.map((r) => r.code)).not.toContain('additional-permission-not-modelled');
  });

  it('hands its source identity on, and a request that leaves it out is not its act', async () => {
    const unnamed = { inline: { a: doc(allow(), deny({ Null: { 'sts:SourceIdentity': 'true' } })) } };
    const says = (...declaredContext: RequestSpec['declaredContext']): Pick<HistoryCase, 'requests'> => ({ requests: { s2: { declaredContext } } });
    const chained = { ...unnamed, first: { sourceIdentity: 'alice' } };
    const cases: readonly [string, HistoryCase, string | null, string][] = [
      ['left out', { ...chained, ...says(assumed('sts:SourceIdentity', null)) }, 'request-mismatch', 'UNKNOWN'],
      ['another', { ...chained, ...says(assumed('sts:SourceIdentity', 'carol')) }, 'request-mismatch', 'UNKNOWN'],
      ['its own', { ...chained, ...says(assumed('sts:SourceIdentity', 'alice')) }, null, 'UNKNOWN'],
      ['its own, denied', { ...chained, inline: { a: doc(allow(), deny({ StringEquals: { 'sts:SourceIdentity': 'alice' } })) }, ...says(assumed('sts:SourceIdentity', 'alice')) }, null, 'REJECTED'],
      ['none to hand on', { ...unnamed, ...says(assumed('sts:SourceIdentity', null)) }, null, 'REJECTED'],
      ['the tag keys of the step alone', { ...unnamed, first: { sessionTags: ['team'], transitiveTagKeys: ['team'] }, ...says(assumed('aws:TagKeys', [])) }, 'request-mismatch', 'UNKNOWN'],
      ['no transitive tag keys', { ...unnamed, first: { sessionTags: ['team'], transitiveTagKeys: ['team'] }, ...says(assumed('sts:TransitiveTagKeys', null)) }, 'request-mismatch', 'UNKNOWN'],
      ['no tag that is handed on', { ...unnamed, first: { sessionTags: ['Team'], transitiveTagKeys: ['Team'] }, ...says(assumed('aws:RequestTag/team', null)) }, 'request-mismatch', 'UNKNOWN'],
      ['no other tag', { inline: { a: doc(deny()) }, first: { sessionTags: ['team'], transitiveTagKeys: ['team'] }, ...says(assumed('aws:RequestTag/other', null)) }, null, 'REJECTED'],
      ['no tag that is not handed on', { inline: { a: doc(deny()) }, first: { sessionTags: ['team'] }, ...says(assumed('aws:TagKeys', []), assumed('aws:RequestTag/team', null)) }, null, 'REJECTED'],
    ];
    for (const [name, c, code, outcome] of cases) {
      const { input, claim } = await classify(c);
      expect([name, at(claim, 's2')?.reasons.map((r) => r.code).includes('request-mismatch')]).toEqual([name, code !== null]);
      const v = await verify(claim, input);
      expect([name, v.status, v.outcome]).toEqual([name, 'VERIFIED', outcome]);
      if (code === null) continue;
      // What the engine would say of the same request if it took it for the act.
      const denied = await classify({ ...c, first: {} });
      const other = at(denied.claim, 's2')?.classification ?? null;
      const altered = structuredClone(claim);
      const p = at(altered, 's2');
      if (p === undefined) throw new Error('no position');
      Object.assign(p, { classification: other ?? (await classify({ inline: { a: doc(deny()) } })).claim.positions.find((x) => x.stepId === 's2')?.classification, reasons: [] });
      altered.cells = altered.positions.reduce((n, x) => n + (x.classification?.cells.length ?? 0), 0);
      expect([name, (await verify(altered, input)).positions.find((x) => x.stepId === 's2')?.detail]).toEqual([name, 'the request is not the act of the step']);
    }
  });

  it('a request that says something else of a tag than its step, or gives a domain to what the step fixes, is not its act', async () => {
    const domain = (key: string): DeclaredKeyDomain => ({ key, valued: 'single', absent: true, empty: false, values: [], assumptionId: 'd' });
    const tagged = { sessionTags: ['Team'] };
    const cases: readonly [HistoryCase, boolean][] = [
      [{ last: tagged, requests: { s2: { declaredContext: [assumed('aws:RequestTag/team', null)] } } }, false],
      [{ requests: { s2: { declaredContext: [assumed('aws:RequestTag/team', 'x')] } } }, false],
      [{ last: tagged, requests: { s2: { declaredContext: [assumed('aws:RequestTag/TEAM', 'x')] } } }, true],
      [{ last: tagged, requests: { s2: { declaredContext: [assumed('aws:RequestTag/other', null)] } } }, true],
      ...['sts:SourceIdentity', 'STS:RoleSessionName', 'aws:SourceIdentity', 'aws:RequestTag/x'].map((k): [HistoryCase, boolean] => [{ domains: { s2: [domain(k)] } }, false]),
      [{ domains: { s2: [domain('aws:SourceIp')] } }, true],
    ];
    for (const [i, [c, act]] of cases.entries()) {
      const { input, claim } = await classify({ inline: { a: doc(deny()) }, ...c });
      expect([i, at(claim, 's2')?.reasons[0]?.code ?? null]).toEqual([i, act ? null : 'request-mismatch']);
      const v = await verify(claim, input);
      expect([i, v.status, v.outcome]).toEqual([i, 'VERIFIED', act ? 'REJECTED' : 'UNKNOWN']);
      if (act) continue;
      // The denial of the plain request, given to this one.
      const denied = at((await classify({ inline: { a: doc(deny()) } })).claim, 's2');
      const altered = structuredClone(claim);
      Object.assign(at(altered, 's2') ?? {}, { classification: denied?.classification, reasons: [] });
      altered.cells += denied?.classification?.cells.length ?? 0;
      Object.assign(altered, { engineStatus: 'denied-at-a-position', decidedBy: 's2', reasons: [] });
      const f = await verify(altered, input);
      expect([i, f.status, f.outcome, f.positions.find((x) => x.stepId === 's2')?.detail]).toEqual([i, 'FAILED', 'UNKNOWN', 'the request is not the act of the step']);
    }
  });
});
