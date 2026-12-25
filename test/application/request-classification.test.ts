// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Classification of a supplied request over every state of its context
 * (M4c): what the engine claims, what the verifier rebuilds with the real
 * evaluator, and what is exposed. The expected decisions are written by hand
 * from the policies of each case.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import type { ExposedClassification } from '../../src/application/request-exposure.js';
import { MEMBER, OUTSIDE } from '../validation/world.js';
import { SESSION, TARGET, allow, asSession, assumed, deny, doc, environment, inOrganization, supplied, trusts, type Case } from '../verification/request-world.js';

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

async function run(c: Case): Promise<ExposedClassification> {
  const r = await classifySuppliedRequest(supplied(c, evaluator));
  if (!r.ok) throw new Error(r.issues.join('; '));
  return r.value;
}
const brief = (e: ExposedClassification): unknown[] => [e.classification.engineStatus, e.verification.verificationStatus, e.outcome];
const cells = (e: ExposedClassification): string[] => e.classification.cells.map((c) => c.decision);
const codes = (e: ExposedClassification): string[] => [...new Set(e.reasons.map((r) => r.code))].sort();
const ip = (block: string) => ({ IpAddress: { 'aws:SourceIp': block } });

describe('a decision on every region', () => {
  it('without conditions there is one cell', async () => {
    const e = await run({});
    expect(brief(e)).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
    expect([cells(e), e.reasons, e.classification.keys]).toEqual([['allow'], [], []]);
    expect(e.assumptions.map((a) => a.assumptionId)).toEqual(['no-endpoint', 'model-no-undeclared-session-elements']);
    expect([e.classification.authorization, e.verification.authorization]).toEqual(['not-established', 'not-established']);
    const none = await run({ inline: {} });
    expect(brief(none)).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    expect(none.classification.cells[0]?.basis).not.toBe('explicit-deny');
  });

  it('an unknown key does not matter when every one of its regions has the same decision', async () => {
    // Two statements that together cover every state of the key: absent, equal, different.
    const covered = await run({ inline: { a: doc(allow({ StringEquals: { 'aws:PrincipalTag/team': 'blue' } }), allow({ StringNotEquals: { 'aws:PrincipalTag/team': 'blue' } })) } });
    expect(brief(covered)).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
    expect([covered.classification.cellCount, cells(covered)]).toEqual([3, ['allow', 'allow', 'allow']]);
    const denied = await run({ inline: { a: doc(allow(), deny({ Bool: { 'aws:MultiFactorAuthPresent': 'true' } }), deny({ BoolIfExists: { 'aws:MultiFactorAuthPresent': 'false' } })) } });
    expect(brief(denied)).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    expect(denied.classification.cells.every((c) => c.basis === 'explicit-deny')).toBe(true);
  });

  it('one representative would mislead: the decision of the witness is not that of the key', async () => {
    // Absent and other values are allowed; only one value is denied.
    const e = await run({ inline: { a: doc(allow(), deny({ StringEquals: { 'aws:PrincipalTag/team': 'red' } })) } });
    expect([...new Set(cells(e))].sort()).toEqual(['allow', 'deny']);
    expect(brief(e)).toEqual(['depends-on-context', 'VERIFIED', 'UNKNOWN']);
    expect(codes(e)).toEqual(['condition-not-attributable']);
  });

  it('keys the evidence fixes have one state, also through a service control policy', async () => {
    const org = await run({ inline: { a: doc(allow({ StringEquals: { 'aws:PrincipalOrgID': 'o-aaaaaaaaaa' } })) }, world: inOrganization() });
    expect(brief(org)).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
    expect(org.classification.fixed.map((f) => [f.key, f.states.values])).toEqual([['aws:principalorgid', ['o-aaaaaaaaaa']]]);
    const scp = await run({ world: inOrganization({ 'p-denydeny': doc(deny({ StringEquals: { 'aws:PrincipalAccount': MEMBER } })) }) });
    expect(brief(scp)).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    const filtered = await run({ world: inOrganization({ 'p-denydeny': doc(deny({ StringEquals: { 'aws:PrincipalAccount': OUTSIDE } })) }) });
    expect(brief(filtered)).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
  });

  it('every level of an organisation filters by itself, and a resource control policy denies', async () => {
    // The account keeps only a policy that allows another action: what the root allows does not help it.
    const base = inOrganization({ 'p-otherother': doc(allow(undefined, { Action: 's3:GetObject', Resource: '*' })) });
    const narrow = await run({ world: { ...base, attachments: (base.attachments ?? []).map((a) => (a.target === MEMBER && a.kind === 'scp' ? { ...a, policies: ['p-otherother'] } : a)) } });
    expect([...brief(narrow), narrow.classification.cells[0]?.basis]).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED', 'complete-filter']);
    const rcp = { ...deny(), Principal: '*' };
    const denied = await run({ world: inOrganization({}, { 'p-rcprcprcp': doc(rcp) }) });
    expect([...brief(denied), denied.classification.cells[0]?.basis]).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED', 'explicit-deny']);
  });

  it('a statement about every other action stays out when its condition does not hold', async () => {
    const e = await run({ inline: { a: doc(allow(), { Effect: 'Deny', NotAction: 's3:*', Resource: '*', Condition: { StringEquals: { 'aws:PrincipalTag/team': 'red' } } }) }, spec: { declaredContext: [assumed('aws:PrincipalTag/team', 'blue')] } });
    expect(brief(e)).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
  });

  it('a role session is evaluated with its role and its declared session name', async () => {
    const named = (value: string) => ({ key: 'sts:RoleSessionName', value: { state: 'present', value }, justification: { kind: 'attacker-choice', variable: 'name' } }) as const;
    const trust = doc({ Effect: 'Allow', Principal: { AWS: SESSION }, Action: 'sts:AssumeRole', Condition: { StringEquals: { 'sts:RoleSessionName': 'job' } } });
    const e = await run({ trust, ...asSession({ declaredContext: [named('job')] }) });
    expect(brief(e)).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
    expect(e.assumptions.map((a) => a.assumptionId).sort()).toEqual(['model-no-undeclared-session-elements', 'name', 'no-endpoint', 'no-session-policy']);
    expect(brief(await run({ trust, ...asSession({ declaredContext: [named('other')] }) }))).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
  });
});

describe('a decision that depends on the context', () => {
  const trust = doc(trusts(ip('203.0.113.0/24')));

  it('is CONDITIONAL when one environmental key decides', async () => {
    const e = await run({ trust, spec: { declaredContext: [environment('aws:SourceIp', 'network')] } });
    expect(brief(e)).toEqual(['depends-on-context', 'VERIFIED', 'CONDITIONAL']);
    expect(e.dependsOn).toBe('aws:sourceip');
    expect(e.assumptions.map((a) => a.assumptionId).sort()).toEqual(['model-no-undeclared-session-elements', 'model-typed-values', 'network', 'no-endpoint']);
  });

  it('is UNKNOWN when the key is unknown, and when two keys decide together', async () => {
    expect(brief(await run({ trust }))).toEqual(['depends-on-context', 'VERIFIED', 'UNKNOWN']);
    const two = await run({ trust, inline: { a: doc(allow({ StringEquals: { 'aws:PrincipalTag/team': 'blue' } })) }, spec: { declaredContext: [environment('aws:SourceIp'), environment('aws:PrincipalTag/team')] } });
    expect(brief(two)).toEqual(['depends-on-context', 'VERIFIED', 'UNKNOWN']);
    expect([two.classification.cellCount, two.dependsOn, codes(two)]).toEqual([6, null, ['condition-not-attributable']]);
  });

  it('a second key that never changes the decision does not hide the one that does', async () => {
    const e = await run({ trust, inline: { a: doc(allow({ Null: { 'aws:PrincipalTag/team': 'true' } }), allow({ Null: { 'aws:PrincipalTag/team': 'false' } })) }, spec: { declaredContext: [environment('aws:SourceIp')] } });
    expect([...brief(e), e.dependsOn, e.classification.cellCount]).toEqual(['depends-on-context', 'VERIFIED', 'CONDITIONAL', 'aws:sourceip', 4]);
  });

  it('a declared domain narrows the states, under its assumption', async () => {
    const domain = (values: string[], absent = false) => ({ key: 'aws:SourceIp', valued: 'single', absent, empty: false, values, assumptionId: 'office' }) as const;
    const inside = await run({ trust, domains: [domain(['203.0.113.3', '203.0.113.9'])] });
    expect(brief(inside)).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
    expect(inside.assumptions).toContainEqual({ assumptionId: 'office', subject: 'values of context key aws:SourceIp' });
    expect(brief(await run({ trust, domains: [domain(['198.51.100.1'])] }))).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    // A request that uses no VPC endpoint has a source address.
    expect(brief(await run({ trust, domains: [domain(['198.51.100.1'], true)] }))).toEqual(['unknown', 'VERIFIED', 'UNKNOWN']);
    expect(brief(await run({ trust, domains: [domain(['198.51.100.1', '203.0.113.1'])] }))).toEqual(['depends-on-context', 'VERIFIED', 'CONDITIONAL']);
  });
});

describe('what cannot be established is UNKNOWN, with a reason', () => {
  it('more cells than the bound: nothing is evaluated, and a lower bound never gives a conclusion', async () => {
    const c: Case = { inline: { a: doc(allow({ StringEquals: { 'aws:PrincipalTag/team': 'blue' } }), allow({ StringNotEquals: { 'aws:PrincipalTag/team': 'blue' } })) } };
    for (const maxCells of [1, 2, 3, 256]) {
      const e = await run({ ...c, maxCells });
      expect([maxCells, ...brief(e), cells(e).length]).toEqual(maxCells < 3 ? [maxCells, 'unknown', 'VERIFIED', 'UNKNOWN', 0] : [maxCells, 'allowed-in-every-region', 'VERIFIED', 'VALIDATED', 3]);
      if (maxCells < 3) expect(e.reasons).toEqual([{ code: 'cell-budget', subject: '3 cells', source: `limit ${String(maxCells)}`, stage: 'budget' }]);
    }
  });

  it('a condition outside the fragment blocks an Allow, and does not remove an explicit Deny', async () => {
    const odd = allow({ StringEqualsIgnoreCase: { 'aws:PrincipalTag/team': 'blue' } });
    const open = await run({ inline: { a: doc(allow(), odd) } });
    expect([open.outcome, open.classification.engineStatus]).toEqual(['UNKNOWN', 'unknown']);
    expect(codes(open)).toContain('condition-not-read');
    const denied = await run({ inline: { a: doc(allow(), odd, deny()) } });
    expect(brief(denied)).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    expect(codes(denied)).toEqual(['condition-not-read']);
  });

  it('an environmental key in a condition that was not read is not taken as absent', async () => {
    const declaredContext = [environment('aws:SourceIp', 'network')];
    for (const extra of [deny({ StringEqualsIgnoreCase: { 'aws:SourceIp': '10.0.0.1' } }), deny({ StringLike: { 'aws:SourceIp': '10.*' }, NumericEquals: { 'aws:SourceIp': '7' } })]) {
      const r = await run({ inline: { a: doc(allow(), extra) }, spec: { declaredContext } });
      expect(cells(r)).toEqual(['unknown']);
    }
  });

  it('a statement that was not all read leaves every cell unknown, also where the conditions that were read exclude it', async () => {
    const other = { StringEquals: { 'aws:PrincipalTag/u': 'x' } };
    const unread = await run({ inline: { a: doc(allow(), allow({ ...other, StringEqualsIgnoreCase: { 'aws:PrincipalTag/team': 'blue' } })) } });
    expect(cells(unread)).toEqual(['unknown', 'unknown', 'unknown']);
    const unsplit = await run({ inline: { a: doc(allow(), allow({ ...other, StringLike: { 'aws:PrincipalTag/n': '1' }, NumericEquals: { 'aws:PrincipalTag/n': '1' } })) } });
    expect(cells(unsplit)).toEqual(['unknown', 'unknown', 'unknown']);
  });

  it('a key two types of operators test is not split', async () => {
    const e = await run({ inline: { a: doc(allow({ StringEquals: { 'aws:PrincipalTag/n': '1' }, NumericEquals: { 'aws:PrincipalTag/n': '1' } })) } });
    expect([e.classification.engineStatus, e.outcome]).toEqual(['unknown', 'UNKNOWN']);
    expect(e.reasons).toContainEqual({ code: 'key-not-split', subject: 'aws:principaltag/n', source: 'family-mismatch', stage: 'regions' });
  });

  it('a comparison the evaluator decides otherwise than IAM is UNKNOWN, whatever its witness gives', async () => {
    // The evaluator reads the block of every address as one address, and the witness of the region is that address.
    const e = await run({ trust: doc(trusts(ip('0.0.0.0/0'))), spec: { declaredContext: [environment('aws:SourceIp')] } });
    expect([e.classification.engineStatus, e.outcome]).toEqual(['unknown', 'UNKNOWN']);
    expect(codes(e)).toContain('unsupported:evaluator-condition');
  });

  it('an incomplete source: a denial may stand in the engine and is not exposed, since the verifier needs every source', async () => {
    const e = await run({ inline: { a: doc(allow(), deny()) }, spec: { network: { state: 'unknown' } } });
    expect(brief(e)).toEqual(['denied-in-every-region', 'INCONCLUSIVE', 'UNKNOWN']);
    expect(codes(e)).toEqual(['source-not-complete', 'verification-inconclusive']);
    expect((await run({ spec: { network: { state: 'unknown' } } })).classification.engineStatus).toBe('unknown');
  });

  it('a request outside the fragment of the verifier is never exposed', async () => {
    const user = `arn:aws:iam::${MEMBER}:user/alice`;
    const e = await run({
      spec: { principalArn: user },
      world: { principals: [{ arn: user, type: 'user', inline: { a: doc(allow(), deny()) }, boundary: null }, { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null }] },
    });
    expect(brief(e)).toEqual(['denied-in-every-region', 'INCONCLUSIVE', 'UNKNOWN']);
    expect(e.reasons.map((r) => r.subject)).toContain('identity-group');
  });

  it('a contradictory declaration, a domain for a determined key, and a malformed input', async () => {
    const contradicted = await run({ inline: { a: doc(allow({ StringEquals: { 'aws:PrincipalAccount': MEMBER } })) }, spec: { declaredContext: [assumed('aws:PrincipalAccount', OUTSIDE)] } });
    expect([contradicted.classification.engineStatus, contradicted.outcome]).toEqual(['unknown', 'UNKNOWN']);
    const determined = await run({ inline: { a: doc(allow({ StringEquals: { 'aws:PrincipalAccount': MEMBER } })) }, domains: [{ key: 'aws:PrincipalAccount', valued: 'single', absent: false, empty: false, values: [OUTSIDE], assumptionId: 'other' }] });
    expect(codes(determined)).toEqual(['domain-for-determined-key']);
    const input = supplied({}, evaluator);
    const d = { key: 'aws:SourceIp', valued: 'single', absent: true, empty: false, values: [], assumptionId: 'x' };
    for (const bad of [{ spec: {} }, { domains: [d, { ...d, key: 'AWS:SOURCEIP' }] }, { domains: [{ ...d, empty: true }] }, { domains: [{ ...d, absent: false }] }, { limits: { maxCells: 0 } }, { limits: { maxCells: 257 } }]) expect((await classifySuppliedRequest({ ...input, ...bad })).ok, JSON.stringify(bad)).toBe(false);
  });

  it('a document that is not in the store', async () => {
    const input = supplied({}, evaluator);
    const store = { ...input.store, read: () => Promise.resolve({ ok: false, error: { code: 'missing', message: 'gone' } }) } as unknown as typeof input.store;
    const r = await classifySuppliedRequest({ ...input, store });
    if (!r.ok) throw new Error('refused');
    expect([r.value.classification.engineStatus, r.value.outcome, codes(r.value)]).toEqual(['unknown', 'UNKNOWN', ['input:document-unavailable']]);
  });
});

describe('multivalued keys', () => {
  it('are split over sets, also when the set is empty', async () => {
    const e = await run({ inline: { a: doc(allow({ 'ForAllValues:StringEquals': { 'aws:CalledVia': ['athena.amazonaws.com'] } }), allow({ 'ForAnyValue:StringNotEquals': { 'aws:CalledVia': ['athena.amazonaws.com'] } })) } });
    expect(brief(e)).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED']);
    expect(e.classification.keys.map((k) => [k.key, k.classification])).toEqual([['aws:calledvia', 'U']]);
  });

  it('a known set is one state', async () => {
    const inline = { a: doc(allow({ 'ForAllValues:StringEquals': { 'aws:TagKeys': ['team', 'cost'] } })) };
    // The policies allow the action, and passing a tag needs another permission: see added-permissions.test.ts.
    const tagged = await run({ inline, spec: { declaredContext: [assumed('aws:TagKeys', ['team'])] } });
    expect([...brief(tagged), codes(tagged), tagged.classification.fixed[0]?.states.values]).toEqual(['unknown', 'VERIFIED', 'UNKNOWN', ['additional-permission-not-modelled'], ['team']]);
    expect(brief(await run({ inline, spec: { declaredContext: [assumed('aws:TagKeys', ['team', 'other'])] } }))).toEqual(['denied-in-every-region', 'VERIFIED', 'REJECTED']);
    const none = await run({ inline, spec: { declaredContext: [assumed('aws:TagKeys', [])] } });
    expect([...brief(none), none.classification.fixed[0]?.states.empty]).toEqual(['allowed-in-every-region', 'VERIFIED', 'VALIDATED', true]);
  });
});
