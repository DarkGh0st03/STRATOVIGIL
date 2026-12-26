// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The verifier of request classifications (M4c, MC4): the negative corpus,
 * an evaluator that lies, and an oracle that shares neither the regions nor
 * the cells: it evaluates concrete requests, one for each state of a small
 * universe, and compares them with the outcome.
 */
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import type { SuppliedRequestInput } from '../../src/application/request-exposure.js';
import type { EvaluatorObservation, EvaluatorRun, ExposedOutcome, RequestClassification, RequestSpec } from '../../src/domain/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { classifyRequest, evaluateRequest, fragmentProfile, fragmentProfileDigest } from '../../src/validation/index.js';
import { verifyRequestClassification, type RequestVerification } from '../../src/verification/index.js';
import { MEMBER, MGMT, OUTSIDE, standardAttachments, standardOrg } from '../validation/world.js';
import { CALLER, TARGET, allow, asSession, assumed, deny, doc, environment, inOrganization, supplied, trusts, type Case } from './request-world.js';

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

const PROFILE = fragmentProfileDigest(fragmentProfile());
const verify = (classification: unknown, input: SuppliedRequestInput, over: Partial<Parameters<typeof verifyRequestClassification>[0]> = {}): Promise<RequestVerification> =>
  verifyRequestClassification({
    classification,
    spec: input.spec,
    domains: input.domains,
    snapshot: input.snapshot,
    profileDigest: PROFILE,
    read: async (ref) => {
      const r = await input.store.read(ref);
      return r.ok ? r.value : null;
    },
    evaluator: input.evaluator,
    ...over,
  });
async function classify(c: Case): Promise<{ input: SuppliedRequestInput; claim: RequestClassification }> {
  const input = supplied(c, evaluator);
  const r = await classifyRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return { input, claim: r.value };
}
const failing = (v: RequestVerification): string[] => [v.status, v.outcome, ...v.checks.filter((c) => c.status !== 'pass').map((c) => c.id)];

/** One environmental key decides; another one, with a denial of its own, never does. */
const CASE: Case = {
  trust: doc(trusts({ IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } })),
  inline: { a: doc(allow({ Null: { 'aws:PrincipalTag/team': 'true' } }), allow({ Null: { 'aws:PrincipalTag/team': 'false' } })), b: doc(deny({ StringEquals: { 'aws:PrincipalAccount': OUTSIDE } })) },
  spec: { declaredContext: [environment('aws:SourceIp', 'network')] },
};

/** The real evaluator, with its observations changed. */
const lying = (change: (o: Extract<EvaluatorObservation, { kind: 'evaluated' }>) => EvaluatorObservation): Evaluator => ({
  dispose: () => Promise.resolve(),
  evaluate: async (call: Parameters<Evaluator['evaluate']>[0]): Promise<EvaluatorRun> => {
    const run = await evaluator.evaluate(call);
    return run.observation.kind === 'evaluated' ? { ...run, observation: change(run.observation) } : run;
  },
});

describe('a Deny that applies and that the evaluator does not name', () => {
  const ELSEWHERE = { StringNotEqualsIgnoreCase: { 'aws:PrincipalTag/site': 'here' } };
  const root = { AWS: `arn:aws:iam::${MEMBER}:root` };
  const at: Case = {
    inline: { no: doc(deny()), ask: doc(allow()) },
    trust: doc(deny(ELSEWHERE, { Principal: '*', Resource: undefined }), trusts(), deny(undefined, { Principal: root, Resource: undefined })),
    spec: { declaredContext: [environment('aws:PrincipalTag/site', 'site')] },
  };
  it('is not confirmed, and the claim that names it is not called false', async () => {
    const { input, claim } = await classify(at);
    expect(claim.engineStatus).toBe('denied-in-every-region');
    const v = await verify(claim, input);
    expect([v.status, v.outcome, ...new Set(v.checks.filter((x) => x.status !== 'pass').map((x) => x.detail))]).toEqual(['INCONCLUSIVE', 'UNKNOWN', 'the claim names a Deny that applies here and that the evaluator does not name']);
    // Neither the statement that allows, nor the Deny whose condition is not read, is one that decides.
    const cell = claim.cells.find((c) => c.decisive.length > 0);
    const policy = claim.policies.findIndex((p) => p.policyClass === 'trust');
    for (const statement of [1, 0]) {
      if (cell !== undefined) cell.decisive = [{ policy, statement }];
      expect((await verify(claim, input)).status).toBe('FAILED');
    }
  });
});

/** A denial by the known policies, while nothing says of the SCPs and of the network. */
describe('a denial with a class of limits that is not known', () => {
  const at: Case = { inline: { ask: doc(allow()), no: doc(deny({ StringEquals: { 'aws:PrincipalAccount': MEMBER } }), deny({ StringEqualsIgnoreCase: { 'aws:PrincipalTag/site': 'x' } })) }, world: { ...inOrganization(), org: standardOrg({ scp: 'unknown' }) }, spec: { network: { state: 'unknown' } } };
  const POLICIES = ['INCONCLUSIVE', 'UNKNOWN', 'policies'];
  const REASONS = ['FAILED', 'UNKNOWN', 'reasons'];

  it('is confirmed only for a claim that knows no more of that class', async () => {
    const { input, claim } = await classify(at);
    expect(claim.reasons.map((r) => [r.stage, r.subject])).toEqual([['sources', 'scp'], ['sources', 'vpc-endpoint'], ['regions', '/Statement/1/Condition/StringEqualsIgnoreCase']]);
    expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'REJECTED']);
    for (const policyClass of ['scp', 'vpc-endpoint']) {
      for (const applicability of ['applicable', 'not-applicable', 'unknown']) {
        for (const completeness of ['complete', 'incomplete', 'unknown', 'not-applicable']) {
          // What a reader of the evidence can say of a source that it could not establish.
          const open = ['unknown/unknown', 'applicable/unknown', 'applicable/incomplete'].includes(`${applicability}/${completeness}`);
          const coverage = claim.coverage.map((c) => (c.policyClass === policyClass ? { ...c, applicability, completeness } : c));
          expect(failing(await verify({ ...claim, coverage }, input)), `${policyClass} ${applicability}/${completeness}`).toEqual(open ? ['VERIFIED', 'REJECTED'] : POLICIES);
        }
      }
      expect(failing(await verify({ ...claim, policies: [...claim.policies, { ...claim.policies[0], policyClass }] }, input)), policyClass).toEqual(POLICIES);
    }
  });

  it('is confirmed only for a claim that lists the class, and nothing that is not so', async () => {
    const { input, claim } = await classify(at);
    const [scp, endpoint, unread] = claim.reasons;
    if (scp === undefined || endpoint === undefined || unread === undefined) throw new Error('unreachable');
    for (const reasons of [
      [scp, unread],
      [scp, endpoint, endpoint, unread],
      [scp, endpoint, { ...endpoint, subject: 'rcp' }, unread],
      [scp, { ...endpoint, code: 'budget-exceeded' }, unread],
      [scp, endpoint, { ...unread, stage: 'evaluation' }],
    ]) expect(failing(await verify({ ...claim, reasons }, input))).toEqual(REASONS);
  });

  it('is not confirmed when the evaluator says that the unknown class denies', async () => {
    const { input, claim } = await classify({ ...at, inline: {} });
    expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'REJECTED']);
    for (const implicitDenials of [['identity', 'scp'], ['vpc-endpoint', 'identity']]) {
      expect(failing(await verify(claim, input, { evaluator: lying((o) => ({ ...o, implicitDenials })) }))).toEqual(['INCONCLUSIVE', 'UNKNOWN', 'cell:0']);
    }
  });
});

describe('a key that only a condition that is not read names', () => {
  it('is one of the claim, with the state or the declaration it has', async () => {
    const said = { StringNotEqualsIgnoreCase: { 'aws:PrincipalAccount': MEMBER, 'aws:PrincipalTag/site': 'here' } };
    const { input, claim } = await classify({ inline: { ask: doc(allow(), allow(said)), no: doc(deny()) }, trust: doc(trusts()), spec: { declaredContext: [environment('aws:PrincipalTag/site', 'site')] } });
    expect([claim.fixed.map((x) => x.key), claim.assumptions.map((x) => x.subject)]).toEqual([['aws:principalaccount'], ['policy class vpc-endpoint', 'context key aws:PrincipalTag/site']]);
    const v = await verify(claim, input);
    expect([v.status, v.outcome]).toEqual(['VERIFIED', 'REJECTED']);
  });
});

describe('a Deny asked about alone, when the evaluator gives no decision', () => {
  it('is not refuted by that, and what is no Deny that holds is', async () => {
    const root = { AWS: `arn:aws:iam::${MEMBER}:root` };
    const { input, claim } = await classify({
      inline: { no: doc(deny()), ask: doc(allow()) },
      trust: doc(deny({ NotIpAddress: { 'aws:SourceIp': '203.0.113.0/24' } }, { Principal: '*', Resource: undefined }), trusts(), deny(undefined, { Principal: root, Resource: undefined })),
      spec: { declaredContext: [environment('aws:SourceIp', 'network')] },
    });
    const policy = claim.policies.findIndex((p) => p.policyClass === 'trust');
    // The first question of a cell is answered; the one about a single Deny leaves out the identity policy that denies.
    const silent: Evaluator = {
      dispose: () => Promise.resolve(),
      evaluate: async (call) => {
        const run = await evaluator.evaluate(call);
        return JSON.stringify(call.policies.identity).includes('"Action":"sts:AssumeRole","Effect":"Deny"') ? run : { ...run, observation: { kind: 'operational-error', code: 'timeout', message: 'no decision' } };
      },
    };
    const status = async (statement: number): Promise<string> => {
      const said = structuredClone(claim);
      for (const cell of said.cells) cell.decisive = [{ policy, statement }];
      return (await verify(said, input, { evaluator: silent })).status;
    };
    expect([await status(2), await status(1), await status(0)]).toEqual(['INCONCLUSIVE', 'FAILED', 'FAILED']);
  });
});

describe('a Deny whose condition holds and that is not about the request', () => {
  const root = { AWS: `arn:aws:iam::${MEMBER}:root` };
  it('is a false claim, however many statements deny', async () => {
    const at: Case = {
      inline: { no: doc(deny(), deny(undefined, { Action: 's3:*' }), deny(undefined, { Resource: `${TARGET}2` })), ask: doc(allow()) },
      trust: doc(trusts(), deny(undefined, { Principal: { AWS: `arn:aws:iam::${MEMBER}:role/else` }, Resource: undefined }), deny(undefined, { Principal: root, Resource: undefined })),
    };
    const { input, claim } = await classify(at);
    const place = (policyClass: string): number => claim.policies.findIndex((p, i) => p.policyClass === policyClass && (policyClass === 'trust' || i === claim.cells[0]?.decisive.find((d) => claim.policies[d.policy]?.policyClass === 'identity')?.policy));
    const [identity, trust] = [place('identity'), place('trust')];
    const cell = claim.cells[0];
    if (cell === undefined || identity < 0 || trust < 0) throw new Error('no cell');
    const said = async (decisive: { policy: number; statement: number }[]): Promise<unknown> => {
      cell.decisive = decisive;
      return (await verify(claim, input)).status;
    };
    expect(await said([{ policy: identity, statement: 0 }])).toBe('VERIFIED');
    for (const [policy, statement] of [[identity, 1], [identity, 2], [trust, 1]] as const) {
      expect(await said([{ policy, statement }])).toBe('FAILED');
      expect(await said([{ policy: identity, statement: 0 }, { policy, statement }])).toBe('FAILED');
      // One that is false is not hidden by one that applies.
      expect(await said([{ policy: trust, statement: 2 }, { policy, statement }])).toBe('FAILED');
      expect(await said([{ policy, statement }, { policy: trust, statement: 2 }])).toBe('FAILED');
    }
    expect(await said([{ policy: trust, statement: 2 }])).toBe('INCONCLUSIVE');
  });
});

describe('an altered classification is never VERIFIED', () => {
  type Change = (c: RequestClassification) => void;
  const flip = (d: string): 'allow' | 'deny' => (d === 'allow' ? 'deny' : 'allow');
  const corpus: Readonly<Record<string, readonly [Change, readonly string[]]>> = {
    'an omitted cell': [(c) => c.cells.pop(), ['structure']],
    'an omitted cell with a lower count': [(c) => { c.cells.pop(); c.cellCount = c.cells.length; }, ['cells']],
    'a repeated cell in place of another': [(c) => (c.cells[1] = c.cells[0] as never), ['cells']],
    'cells in another order': [(c) => c.cells.reverse(), ['cells']],
    'a hidden bound': [(c) => (c.limits.maxCells = 2), ['cells']],
    'one changed decision': [(c) => { const x = c.cells[0]; if (x !== undefined) { x.decision = flip(x.decision); x.basis = x.decision === 'deny' ? 'complete-grant-sources' : null; } }, ['cell:0']],
    'a decision withdrawn': [(c) => { const x = c.cells[0]; if (x !== undefined) x.decision = 'unknown'; }, ['cell:0']],
    'a denial said to be explicit': [(c) => { const x = c.cells.find((y) => y.decision === 'deny'); if (x !== undefined) x.basis = 'explicit-deny'; }, ['cell:1']],
    'another deciding statement': [(c) => { const x = c.cells.find((y) => y.decision === 'allow'); if (x !== undefined) x.decisive = [{ policy: 0, statement: 7 }]; }, ['cell:0']],
    'no deciding statement': [(c) => { const x = c.cells.find((y) => y.decision === 'allow'); if (x !== undefined) x.decisive = []; }, ['cell:0']],
    'a stronger status': [(c) => (c.engineStatus = 'allowed-in-every-region'), ['status']],
    'an omitted region': [(c) => { const k = c.regions?.keys.find((x) => x.key === 'aws:sourceip'); if (k?.status === 'split') k.regions.pop(); }, ['regions']],
    'a changed witness': [(c) => { const k = c.regions?.keys.find((x) => x.key === 'aws:sourceip'); if (k?.status === 'split') for (const r of k.regions) if (r.witness.kind === 'value') r.witness = { kind: 'value', value: '192.0.2.1' }; }, ['regions']],
    'states of a key made narrower': [(c) => { const k = c.regions?.keys.find((x) => x.states.classification === 'U'); if (k !== undefined) k.states.absent = false; }, ['regions']],
    'an unknown key said to be environmental': [(c) => { const k = c.keys.find((x) => x.classification === 'U'); if (k !== undefined) k.classification = 'V'; }, ['keys']],
    'another value of a fixed key': [(c) => { const f = c.fixed[0]; if (f !== undefined) f.states.values = [OUTSIDE]; }, ['fixed']],
    'a fixed key left out': [(c) => c.fixed.pop(), ['fixed']],
    'an assumption left out': [(c) => (c.assumptions = c.assumptions.filter((a) => a.assumptionId !== 'network')), ['assumptions']],
    'an invented assumption': [(c) => c.assumptions.push({ assumptionId: 'extra', subject: 'x' }), ['assumptions']],
    'a policy left out': [(c) => c.policies.pop(), ['policies']],
    'a substituted document': [(c) => { const p = c.policies[0]; if (p !== undefined) p.sha256 = 'a'.repeat(64); }, ['policies']],
    'a policy of another class': [(c) => { const p = c.policies[0]; if (p !== undefined) p.policyClass = 'scp'; }, ['policies']],
    'another profile': [(c) => (c.binding.profileDigest = 'b'.repeat(64)), ['binding:profile']],
    'another request': [(c) => (c.binding.specDigest = 'b'.repeat(64)), ['binding:request']],
    'another snapshot': [(c) => (c.binding.snapshotDigest = 'b'.repeat(64)), ['binding:snapshot']],
    'another configuration': [(c) => (c.binding.semanticConfigDigest = 'b'.repeat(64)), ['binding:snapshot']],
    'other domains': [(c) => (c.binding.domainsDigest = 'b'.repeat(64)), ['binding:domains']],
    'no regions': [(c) => (c.regions = null), ['regions']],
    'an incomplete source said to be there': [(c) => { const x = c.coverage.find((y) => y.policyClass === 'trust'); if (x !== undefined) x.completeness = 'unknown'; }, ['coverage']],
    'a source said not to apply': [(c) => { const x = c.coverage.find((y) => y.policyClass === 'identity'); if (x !== undefined) Object.assign(x, { applicability: 'not-applicable', completeness: 'not-applicable' }); }, ['coverage']],
    'a source left out': [(c) => c.coverage.pop(), ['coverage']],
    'another reason for a denial': [(c) => { const x = c.cells.find((y) => y.decision === 'deny'); if (x !== undefined) x.basis = 'complete-filter'; }, ['cell:1']],
    'an invented reason': [(c) => c.reasons.push({ code: 'condition-not-read', subject: '/Statement/0', source: 'x', stage: 'regions' }), ['reasons']],
    'another evaluator': [(c) => (c.versions.evaluator = '@actsecurity/iam-simulate@0.0.0 stratovigil-iam-adapter@0.0.0'), ['evaluator']],
    'no evaluator': [(c) => (c.versions.evaluator = null), ['evaluator']],
    'an authorization': [(c) => (c.authorization = 'established' as never), ['structure']],
    'an unknown field': [(c) => Object.assign(c, { note: 'verified' }), ['structure']],
  };

  it('every entry of the corpus is FAILED, by the check that is about it', async () => {
    const { input, claim } = await classify(CASE);
    expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'CONDITIONAL']);
    expect(claim.cells.map((c) => c.decision)).toEqual(['allow', 'deny', 'allow', 'deny']);
    for (const [name, [change, ids]] of Object.entries(corpus)) {
      const copy = structuredClone(claim);
      change(copy);
      expect(copy, name).not.toEqual(claim);
      expect(failing(await verify(copy, input)), name).toEqual(['FAILED', 'UNKNOWN', ...ids]);
    }
  });

  it('what a denial leaves open cannot be hidden: a condition that was not read, a key that was not split', async () => {
    const team = 'aws:PrincipalTag/team';
    const { input, claim } = await classify({ inline: { a: doc(allow({ StringEqualsIgnoreCase: { [team]: 'x' } }), allow({ StringEquals: { 'aws:PrincipalTag/n': '1' }, NumericEquals: { 'aws:PrincipalTag/n': '1' } }), deny()) } });
    expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'REJECTED']);
    expect(claim.reasons.map((r) => [r.code, r.subject])).toEqual([['condition-not-read', '/Statement/0/Condition/StringEqualsIgnoreCase'], ['key-not-split', 'aws:principaltag/n']]);
    for (const change of [
      (c: RequestClassification) => c.reasons.pop(),
      (c: RequestClassification) => c.reasons.shift(),
      (c: RequestClassification) => (c.reasons = []),
      (c: RequestClassification) => { const x = c.reasons[0]; if (x !== undefined) x.subject = '/Statement/2'; },
      (c: RequestClassification) => { const x = c.reasons[1]; if (x !== undefined) x.code = 'other'; },
      (c: RequestClassification) => { const x = c.reasons[0]; if (x !== undefined) x.source = 'another policy'; },
    ]) {
      const copy = structuredClone(claim);
      change(copy);
      expect(failing(await verify(copy, input))).toEqual(['FAILED', 'UNKNOWN', 'reasons']);
    }
  });

  it('the reason for a missing grant is rebuilt: a filter, the trust policy, or all sources', async () => {
    const nothing = doc(allow(undefined, { Resource: CALLER }));
    const filter = inOrganization({ 'p-filterfilter': doc({ Effect: 'Allow', Action: 's3:*', Resource: '*' }) });
    for (const [basis, c] of [
      ['complete-filter', { world: { ...filter, attachments: standardAttachments([MEMBER, MGMT]).map((x) => (x.target === MEMBER && x.kind === 'scp' ? { ...x, policies: ['p-filterfilter'] } : x)) } }],
      ['required-resource-grant', { trust: doc({ ...trusts(), Principal: { AWS: `arn:aws:iam::${OUTSIDE}:root` } }) }],
      ['complete-grant-sources', { inline: { a: nothing } }],
    ] as [string, Case][]) {
      const { input, claim } = await classify(c);
      expect([basis, claim.cells.map((x) => x.basis), ...failing(await verify(claim, input))]).toEqual([basis, [basis], 'VERIFIED', 'REJECTED']);
      for (const other of ['explicit-deny', 'complete-filter', 'required-resource-grant', 'complete-grant-sources'] as const) {
        if (other === basis) continue;
        const copy = structuredClone(claim);
        for (const x of copy.cells) x.basis = other;
        expect([basis, other, ...failing(await verify(copy, input))]).toEqual([basis, other, 'FAILED', 'UNKNOWN', 'cell:0']);
      }
    }
  });

  it('what the evaluator says of a missing grant is read against the sources, not repeated', async () => {
    const org = inOrganization({ 'p-filterfilter': doc({ Effect: 'Allow', Action: 's3:*', Resource: '*' }) });
    const filtered: Case = { world: { ...org, attachments: standardAttachments([MEMBER, MGMT]).map((x) => (x.target === MEMBER && x.kind === 'scp' ? { ...x, policies: ['p-filterfilter'] } : x)) } };
    const alone: Case = { inline: { a: doc(allow(undefined, { Resource: CALLER })) } };
    for (const [c, implicitDenials, ...expected] of [
      [filtered, ['rcp'], 'VERIFIED', 'REJECTED'],
      [filtered, ['scp:no-policy'], 'INCONCLUSIVE', 'UNKNOWN', 'cell:0'],
      [filtered, ['scp', 'identity:no-policy'], 'INCONCLUSIVE', 'UNKNOWN', 'cell:0'],
      [alone, ['identity', 'scp', 'rcp:no-policy'], 'VERIFIED', 'REJECTED'],
      [alone, ['identity', 'scp:other'], 'INCONCLUSIVE', 'UNKNOWN', 'cell:0'],
      [alone, ['trust'], 'FAILED', 'UNKNOWN', 'cell:0'],
    ] satisfies [Case, string[], string, string, string?][]) {
      const { input, claim } = await classify(c);
      expect([implicitDenials, ...failing(await verify(claim, input, { evaluator: lying((o) => ({ ...o, implicitDenials })) }))]).toEqual([implicitDenials, ...expected]);
    }
  });

  it('a condition on a key with one state leaves nothing open, also when it was not read or not split', async () => {
    const team = 'aws:PrincipalTag/team';
    for (const condition of [{ NumericEquals: { [team]: 'x' } }, { StringEquals: { [team]: '1' }, NumericEquals: { [team]: '1' } }]) {
      const { input, claim } = await classify({ inline: { a: doc(allow(condition), deny({ StringEquals: { [team]: '1' } })) }, spec: { declaredContext: [assumed(team, '1')] } });
      expect([claim.engineStatus, claim.reasons, claim.fixed.map((f) => f.key), (claim.regions?.unread.length ?? 0) + (claim.regions?.keys.filter((k) => k.status === 'unsplit').length ?? 0)]).toEqual(['denied-in-every-region', [], ['aws:principaltag/team'], 1]);
      expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'REJECTED']);
    }
  });

  it('a policy under another name, whatever its class', async () => {
    const [limit, own] = [`arn:aws:iam::${MEMBER}:policy/limit`, `arn:aws:iam::${MEMBER}:policy/own`];
    const all = doc({ Effect: 'Allow', Action: '*', Resource: '*' });
    const organization = inOrganization({ 'p-extraextra': all }, { 'p-rcpextra00': doc({ Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: '*' }) });
    const { input, claim } = await classify({
      world: {
        ...organization,
        principals: [
          { arn: CALLER, type: 'role', trust: doc(trusts()), inline: { ask: doc(allow()), again: doc(allow()) }, managed: [own], boundary: limit },
          { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null },
        ],
        managedPolicies: [{ arn: limit, doc: all }, { arn: own, doc: doc(allow(undefined, { Action: 's3:GetObject' })) }],
      },
    });
    expect(claim.policies.map((p) => p.entryId).sort()).toEqual([`boundary:${limit}`, 'identity:inline:again', 'identity:inline:ask', `identity:managed:${own}`, 'rcp:1:p-rcpextra00', 'scp:0:p-FullAWSAccess', 'scp:1:p-FullAWSAccess', 'scp:1:p-extraextra', 'trust'].sort());
    expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'VALIDATED']);
    for (const [i, { entryId }] of claim.policies.entries()) {
      for (const name of ['reviewed-and-approved', `${entryId}x`, claim.policies[i === 0 ? 1 : 0]?.entryId ?? '']) {
        const copy = structuredClone(claim);
        (copy.policies[i] as { entryId: string }).entryId = name;
        expect(failing(await verify(copy, input)), `${entryId} as ${name}`).toEqual(['FAILED', 'UNKNOWN', 'policies']);
      }
    }
  });

  it('rules this verifier does not rebuild are INCONCLUSIVE', async () => {
    const { input, claim } = await classify(CASE);
    for (const field of ['classifier', 'catalog', 'registry', 'keyApplicability', 'evaluationContract', 'resolver', 'contextBuilder', 'conclusionRules'] as const) {
      const copy = structuredClone(claim);
      copy.versions[field] = '9.9.9';
      expect(failing(await verify(copy, input)), field).toEqual(['INCONCLUSIVE', 'UNKNOWN', 'versions']);
    }
  });

  it('a claim is not reused for another request, snapshot, domain or profile', async () => {
    const { input, claim } = await classify(CASE);
    const other = supplied({ ...CASE, trust: doc(trusts()) }, evaluator);
    expect(failing(await verify(claim, input, { snapshot: other.snapshot }))).toEqual(['FAILED', 'UNKNOWN', 'binding:snapshot']);
    expect(failing(await verify(claim, input, { spec: { ...(input.spec as RequestSpec), requestId: 'req-2' } }))).toEqual(['FAILED', 'UNKNOWN', 'binding:request']);
    expect(failing(await verify(claim, input, { domains: [{ key: 'aws:SourceIp', valued: 'single', absent: true, empty: false, values: [], assumptionId: 'x' }] }))).toEqual(['FAILED', 'UNKNOWN', 'binding:domains']);
    expect(failing(await verify(claim, input, { profileDigest: 'c'.repeat(64) }))).toEqual(['FAILED', 'UNKNOWN', 'binding:profile']);
    expect(failing(await verify(claim, input, { spec: {} }))).toEqual(['INCONCLUSIVE', 'UNKNOWN', 'request']);
    expect(failing(await verify(claim, input, { read: () => Promise.resolve(null) }))).toEqual(['INCONCLUSIVE', 'UNKNOWN', 'policies']);
  });

  it('an unknown said to be a conclusion, and a conclusion under a condition that was not read', async () => {
    const { input, claim } = await classify({ inline: { a: doc(allow(), allow({ StringEqualsIgnoreCase: { 'aws:PrincipalTag/team': 'blue' } })) } });
    expect(claim.engineStatus).toBe('unknown');
    expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'UNKNOWN']);
    const copy = structuredClone(claim);
    copy.engineStatus = 'allowed-in-every-region';
    for (const c of copy.cells) c.decision = 'allow';
    expect((await verify(copy, input)).status).toBe('INCONCLUSIVE');
  });

  it('a conclusion over a key that was not split, or a fixed value that is not of the type of its condition', async () => {
    const team = 'aws:PrincipalTag/team';
    // The engine leaves the second to the evaluator, for which such a value does not match; the verifier does not decide it.
    for (const [status, c] of [
      ['unknown', { inline: { a: doc(allow(), deny({ StringEquals: { [team]: '1' }, NumericEquals: { [team]: '1' } })) } }],
      ['allowed-in-every-region', { inline: { a: doc(allow(), deny({ NumericEquals: { [team]: '1' } })) }, spec: { declaredContext: [assumed(team, 'one')] } }],
    ] satisfies [string, Case][]) {
      const { input, claim } = await classify(c);
      expect(claim.engineStatus).toBe(status);
      const copy: RequestClassification = { ...structuredClone(claim), engineStatus: 'allowed-in-every-region' };
      for (const x of copy.cells) Object.assign(x, { decision: 'allow', basis: null, decisive: [{ policy: 0, statement: 0 }] });
      const v = await verify(copy, input);
      expect([v.status, v.outcome, v.checks.find((x) => x.id === 'cell:0')?.detail]).toEqual(['INCONCLUSIVE', 'UNKNOWN', 'a statement was not read']);
    }
  });

  it('regions the verifier cannot rebuild are INCONCLUSIVE, not wrong', async () => {
    const { input, claim } = await classify({ inline: { a: doc(allow({ ArnLike: { 'aws:PrincipalTag/arn': 'a:b:c:d:e:*' } })) } });
    const copy = structuredClone(claim);
    const k = copy.regions?.keys[0];
    if (copy.regions === null || k === undefined) throw new Error('no key');
    copy.regions.keys[0] = { key: k.key, states: k.states, atoms: k.atoms, status: 'split', regions: [{ presence: 'absent', truths: [false], witness: { kind: 'absent' } }] };
    copy.engineStatus = 'allowed-in-every-region';
    for (const x of copy.cells) Object.assign(x, { decision: 'allow', basis: null, decisive: [{ policy: 0, statement: 0 }] });
    expect(failing(await verify(copy, input))).toEqual(['INCONCLUSIVE', 'UNKNOWN', 'regions']);
  });

  it('a condition that was not read blocks a conclusion although the evaluator answers it', async () => {
    // Its key is split by another condition, so the evaluator gets a value, and reads the malformed number as no match.
    const team = 'aws:PrincipalTag/team';
    const split = allow({ StringEquals: { [team]: '1' } });
    for (const second of [deny({ NumericEquals: { [team]: 'x' } }), deny({ NumericNotEquals: { [team]: 'x' } })]) {
      const { input, claim } = await classify({ inline: { a: doc(split, second) } });
      expect([claim.engineStatus, claim.reasons.map((r) => r.code).includes('condition-not-read')]).toEqual(['unknown', true]);
      for (const c of claim.cells) expect([c.decision, c.decisive]).toEqual(['unknown', []]);
      expect(failing(await verify(claim, input))).toEqual(['VERIFIED', 'UNKNOWN']);
    }
  });

  it('a denial by a statement that was not read decides nothing, whatever the evaluator names', async () => {
    const team = 'aws:PrincipalTag/team';
    for (const [code, condition] of [
      ['condition-not-read', { StringEqualsIgnoreCase: { [team]: 'red' } }],
      ['key-not-split', { StringEquals: { [team]: '1' }, NumericEquals: { [team]: '1' } }],
    ] as const) {
      const input = supplied({ inline: { a: doc(allow(), deny(condition)) } }, evaluator);
      const named = await classifyRequest({ ...input, evaluator: lying((o) => ({ ...o, decision: 'ExplicitlyDenied', grants: [], residualConditions: false, explicitDenials: [{ policyClass: 'identity', policyName: input.snapshot.policySlots.find((s) => s.slotClass === 'identity-inline')?.slotId ?? '', level: null, statementId: null, statementIndex: 1 }] })) });
      if (!named.ok) throw new Error(named.issues.join());
      expect([named.value.engineStatus, named.value.reasons.map((r) => r.code)]).toEqual(['unknown', [code, 'deny-not-robust']]);
    }
  });
});

describe('the evaluator is asked again, and is not believed alone', () => {
  it('a statement that does not apply on the cell, a wrong effect or an open condition decide nothing', async () => {
    const { input, claim } = await classify({ inline: { a: doc(allow(), deny({ StringEquals: { 'aws:PrincipalTag/team': 'red' } })) } });
    const named = { policyClass: 'identity', policyName: 'p0', level: null, statementId: null } as const;
    const allowed = claim.cells.findIndex((c) => c.decision === 'allow');
    for (const change of [
      (o) => (o.decision === 'Allowed' ? { ...o, decision: 'ExplicitlyDenied', grants: [], explicitDenials: [{ ...named, statementIndex: 1 }] } : o),
      (o) => (o.decision === 'Allowed' ? { ...o, grants: [{ ...named, statementIndex: 1 }] } : o),
      (o) => (o.decision === 'Allowed' ? { ...o, grants: [] } : o),
      (o) => (o.decision === 'Allowed' ? { ...o, grants: [...o.grants, { ...named, statementIndex: 1 }] } : o),
      (o) => (o.decision === 'Allowed' ? { ...o, grants: [{ ...named, policyName: 'q0', statementIndex: 0 }] } : o),
      (o) => (o.decision === 'Allowed' ? { ...o, residualConditions: true } : o),
      (o) => (o.decision === 'Allowed' ? { ...o, ignoredConditions: true } : o),
      (o) => (o.decision === 'Allowed' ? { ...o, ignoredRoleSessionName: true } : o),
      (o) => (o.decision === 'Allowed' ? { kind: 'evaluator-error', message: 'x' } : o),
    ] satisfies ((o: Extract<EvaluatorObservation, { kind: 'evaluated' }>) => EvaluatorObservation)[]) {
      const v = await verify(claim, input, { evaluator: lying(change) });
      expect([v.status, v.outcome, v.checks.find((c) => c.id === `cell:${String(allowed)}`)?.status], String(change)).toEqual(['INCONCLUSIVE', 'UNKNOWN', 'inconclusive']);
    }
    const v = await verify(claim, input, { evaluator: lying((o) => (o.decision === 'Allowed' ? { ...o, decision: 'ImplicitlyDenied', grants: [], implicitDenials: ['identity'] } : o)) });
    expect([v.status, v.checks.find((c) => c.id === `cell:${String(allowed)}`)?.status]).toEqual(['FAILED', 'fail']);
  });
});

describe('the fragment of the verifier', () => {
  it('stops where the sources, the actors or the declarations are not established', async () => {
    const why = async (c: Case): Promise<unknown> => {
      const { input, claim } = await classify(c);
      // The same claim as if the engine had concluded: the verifier must stop before the cells.
      const forced: RequestClassification = { ...claim, engineStatus: 'denied-in-every-region', cellCount: 1, cells: [{ regions: claim.keys.map(() => 0), decision: 'deny', basis: 'complete-grant-sources', decisive: [] }] };
      const v = await verify(forced, input);
      const c0 = v.checks.find((x) => x.status !== 'pass');
      return [v.outcome, c0?.id, c0?.status];
    };
    const named = (value: string, kind: 'attacker-choice' | 'environment' = 'attacker-choice') => ({ key: 'sts:RoleSessionName', value: { state: 'present', value }, justification: kind === 'environment' ? { kind, variable: 'n', scope: 'per-request' } : { kind, variable: 'n' } }) as RequestSpec['declaredContext'][number];
    const conditioned = { inline: { a: doc(allow({ StringEquals: { 'aws:PrincipalAccount': MEMBER, 'sts:RoleSessionName': 'job', 's3:prefix': 'x' } })) } };
    // A class that never grants leaves an Allow open: the cell is not the denial that is claimed.
    expect(await why({ spec: { network: { state: 'unknown' } } })).toEqual(['UNKNOWN', 'cell:0', 'inconclusive']);
    const session = asSession({ sessionPolicy: { state: 'unknown' } });
    expect(await why(session)).toEqual(['UNKNOWN', 'cell:0', 'inconclusive']);
    expect(await why({ ...session, spec: { ...session.spec, sessionPolicy: { state: 'none', assumptionId: 'n' } }, world: {} })).toEqual(['UNKNOWN', 'fragment', 'inconclusive']);
    expect(await why({ spec: { principalArn: `arn:aws:iam::${MEMBER}:role/nobody` } })).toEqual(['UNKNOWN', 'fragment', 'inconclusive']);
    expect(await why({ spec: { resourceAccountId: OUTSIDE } })).toEqual(['UNKNOWN', 'fragment', 'inconclusive']);
    // A boundary whose policy is not in the evidence is not left out: with it unknown, nothing is allowed.
    const bounded = supplied({}, evaluator);
    expect(bounded.snapshot.policySlots.some((s) => s.slotClass === 'permissions-boundary' && s.status === 'known-absent')).toBe(true);
    expect(await why({ world: { principals: [{ arn: CALLER, type: 'role', inline: { a: doc(allow()) }, boundary: `arn:aws:iam::${MEMBER}:policy/limit` }, { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null }] } })).toEqual(['UNKNOWN', 'cell:0', 'inconclusive']);
    expect(await why({ world: { accounts: [{ id: MEMBER, membership: 'unknown' }] } })).toEqual(['UNKNOWN', 'cell:0', 'inconclusive']);
    expect(await why({ ...conditioned, spec: { declaredContext: [assumed('aws:PrincipalAccount', OUTSIDE)] } })).toEqual(['UNKNOWN', 'states', 'inconclusive']);
    expect(await why({ ...conditioned, spec: { declaredContext: [named('not a session name')] } })).toEqual(['UNKNOWN', 'states', 'inconclusive']);
    expect(await why({ ...conditioned, spec: { declaredContext: [named('job'), named('job', 'environment')] } })).toEqual(['UNKNOWN', 'states', 'inconclusive']);
    expect(await why({ ...conditioned, domains: [{ key: 'aws:PrincipalAccount', valued: 'single', absent: false, empty: false, values: [OUTSIDE], assumptionId: 'x' }] })).toEqual(['UNKNOWN', 'states', 'inconclusive']);
  });

  it('imports nothing of the engine', () => {
    const source = readFileSync(new URL('../../src/verification/request-verifier.ts', import.meta.url), 'utf8');
    expect([...source.matchAll(/from '([^']+)'/gu)].map((m) => m[1]).filter((m) => /validation|graph|application/u.test(m ?? ''))).toEqual([]);
  });
});

describe('concrete requests agree with the outcome', () => {
  // Every state of three small keys, written out; values the conditions name, near misses and absence.
  const universe = { 'aws:PrincipalTag/address': [null, '10.0.0.1', '10.200.0.1', '11.0.0.0', '192.0.2.7', '::1'], 'aws:PrincipalTag/team': [null, 'blue', 'bluer', 'red', '', 'blue*', 'r?d', '*'], 'aws:PrincipalTag/tls': [null, 'true', 'false'] } as const;
  type Key = keyof typeof universe;
  const condition = fc.oneof(
    fc.tuple(fc.constantFrom('IpAddress', 'NotIpAddress', 'NotIpAddressIfExists', 'IpAddressIfExists'), fc.constant<Key>('aws:PrincipalTag/address'), fc.constantFrom('10.0.0.0/8', '10.0.0.0/9', '::/0', '0.0.0.0/1')),
    fc.tuple(fc.constantFrom('StringEquals', 'StringNotEquals', 'StringLike', 'StringNotLike', 'StringEqualsIfExists'), fc.constant<Key>('aws:PrincipalTag/team'), fc.constantFrom('blue', 'blue*', 'r?d', '*')),
    fc.tuple(fc.constantFrom('Bool', 'BoolIfExists'), fc.constant<Key>('aws:PrincipalTag/tls'), fc.constantFrom('true', 'false')),
    fc.tuple(fc.constant('Null'), fc.constantFrom(...(Object.keys(universe) as Key[])), fc.constantFrom('true', 'false')),
  );
  const statement = fc.record({ effect: fc.constantFrom('Allow', 'Deny'), conditions: fc.array(condition, { minLength: 0, maxLength: 2 }), other: fc.boolean() });
  const written = (s: { effect: string; conditions: readonly (readonly [string, Key, string])[]; other: boolean }): object => {
    const Condition: Record<string, Record<string, string>> = {};
    for (const [op, key, v] of s.conditions) Condition[op] = { ...Condition[op], [key]: v };
    return { Effect: s.effect, Action: s.other ? 'sts:TagSession' : 'sts:AssumeRole', Resource: s.effect === 'Deny' ? '*' : TARGET, ...(s.conditions.length === 0 ? {} : { Condition }) };
  };

  type Example = [{ effect: string; conditions: [string, Key, string][]; other: boolean }[], { effect: string; conditions: [string, Key, string][]; other: boolean } | null];
  const always = (effect: 'Allow' | 'Deny'): Example => [[{ effect, conditions: [], other: false }], null];
  // Allowed for an IPv4 address outside 0.0.0.0/1 and for nothing else.
  const upperHalf: Example = [
    [{ effect: 'Deny', conditions: [['IpAddress', 'aws:PrincipalTag/address', '::/0']], other: false }, { effect: 'Allow', conditions: [], other: false }],
    { effect: 'Deny', conditions: [['IpAddressIfExists', 'aws:PrincipalTag/address', '0.0.0.0/1']], other: false },
  ];
  const EXAMPLES: Example[] = [always('Allow'), always('Deny'), upperHalf];

  // Four parts, so that each has the time limit of one test.
  it.each([1, 2, 3, 4])('for random policies in an organisation: every state of the universe (part %i of 4)', async () => {
    const seen = new Set<ExposedOutcome>();
    await fc.assert(
      fc.asyncProperty(fc.array(statement, { minLength: 1, maxLength: 4 }), fc.option(statement, { nil: null }), async (identity, scp) => {
        const c: Case = { inline: { a: doc(...identity.map(written)) }, world: inOrganization(scp === null ? {} : { 'p-extraextra': doc(written({ ...scp, effect: 'Deny' })) }), spec: { declaredContext: (Object.keys(universe) as Key[]).map((k) => environment(k)) } };
        const { input, claim } = await classify(c);
        const v = await verify(claim, input);
        expect(v.status, JSON.stringify([identity, scp, v.checks.filter((x) => x.status !== 'pass')])).toBe('VERIFIED');
        seen.add(v.outcome);
        const used = (Object.keys(universe) as Key[]).filter((k) => JSON.stringify([identity, scp]).includes(k));
        let states: Partial<Record<Key, string | null>>[] = [{}];
        for (const k of used) states = states.flatMap((s) => universe[k].map((x) => ({ ...s, [k]: x })));
        const decisions = new Set<string>();
        for (const s of states) {
          const concrete = await evaluateRequest({ snapshot: input.snapshot, store: input.store, evaluator, spec: { ...(input.spec as RequestSpec), declaredContext: Object.entries(s).map(([k, x]) => assumed(k, x)) } });
          const r = concrete.kind === 'concluded' ? concrete.conclusion.result : null;
          decisions.add(r?.kind === 'conclusion' ? r.conclusion : 'ERROR');
        }
        const expected = { 'allowed-in-every-region': ['ALLOW'], 'denied-in-every-region': ['DENY'], 'depends-on-context': ['ALLOW', 'DENY'], unknown: [] }[claim.engineStatus];
        // Both decisions of a dependent request occur in the universe: its values reach every region of these conditions.
        expect([...decisions].sort(), JSON.stringify([identity, scp, claim.engineStatus])).toEqual(expected);
      }),
      // The examples are run first, so that more than one outcome occurs whatever is drawn.
      { numRuns: 15 + EXAMPLES.length, examples: EXAMPLES },
    );
    expect(seen.size).toBeGreaterThan(1);
  });
});
