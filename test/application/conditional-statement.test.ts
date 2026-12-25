// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Conditional statements (M4c; FR17, FR18, MC1): made only from a verified
 * dependence on one environmental key, and silent about every value. The
 * oracle evaluates concrete requests, one for each state of a small universe,
 * and uses neither regions nor cells. Synthetic requests only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { conditionalStatement } from '../../src/application/conditional-statement.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification, type ExposedClassification, type SuppliedRequestInput } from '../../src/application/request-exposure.js';
import { ConditionalStatement, type RequestClassification, type RequestSpec } from '../../src/domain/index.js';
import { evaluateRequest } from '../../src/validation/index.js';
import { suppliedByUser } from '../verification/group-request-world.js';
import { allow, assumed, deny, doc, environment, supplied, trusts, type Case } from '../verification/request-world.js';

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

const IP = 'aws:SourceIp';
const [REGION, FLAG] = ['aws:RequestedRegion', 'aws:PrincipalTag/tls'] as const;
const TEAM = 'aws:PrincipalTag/team';
const office = { IpAddress: { [IP]: '203.0.113.0/24' } };
const inRegion = { StringEquals: { [REGION]: 'eu-south-1' } };
const both = { declaredContext: [environment(IP, 'network'), environment(REGION, 'region')] };
const DEPENDS: Case = { trust: doc(trusts(office)), spec: { declaredContext: [environment(IP, 'network')] } };

async function run(c: Case): Promise<{ input: SuppliedRequestInput; exposed: ExposedClassification }> {
  const input = supplied(c, evaluator);
  const r = await classifySuppliedRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return { input, exposed: r.value };
}

describe('a conditional statement', () => {
  it('names the key, the inputs, the assumptions and its limits', async () => {
    const { exposed } = await run(DEPENDS);
    expect(conditionalStatement(exposed)).toEqual({
      schema: 'stratovigil.conditional-statement/v0.2',
      scope: 'request',
      binding: exposed.classification.binding,
      classificationDigest: exposed.verification.classificationDigest,
      dependsOn: 'aws:sourceip',
      assumptions: exposed.assumptions,
      limitations: ['model-only', 'supplied-request-only', 'no-state-given', 'reachability-not-established', 'success-not-established'],
      authorization: 'not-established',
    });
    expect(exposed.assumptions.map((a) => a.assumptionId)).toEqual(expect.arrayContaining(['network', 'no-endpoint']));
  });

  it('of a user names the evidence about its groups', async () => {
    const r = await classifySuppliedRequest(suppliedByUser({ ops: { ask: doc(allow(office)) }, spec: { declaredContext: [environment(IP, 'network')] } }, evaluator));
    if (!r.ok) throw new Error(r.issues.join('; '));
    const statement = conditionalStatement(r.value);
    expect([statement?.dependsOn, statement?.binding.groupEvidenceDigest]).toEqual(['aws:sourceip', r.value.classification.binding.groupEvidenceDigest]);
    expect(statement?.binding.groupEvidenceDigest).toMatch(/^[0-9a-f]{64}$/u);
    expect(JSON.stringify(statement)).not.toContain('group:');
  });

  it('tells no value: neither one of the policies nor a witness', async () => {
    const { exposed } = await run({ ...DEPENDS, inline: { zebra: doc(allow({ StringLike: { [TEAM]: ['blue*', '*'] } }), allow({ Null: { [TEAM]: 'true' } })) } });
    const text = JSON.stringify(conditionalStatement(exposed));
    const witnesses = (exposed.classification.regions?.keys ?? []).flatMap((k) => (k.status === 'split' ? k.regions.flatMap((r) => (r.witness.kind === 'value' ? [r.witness.value] : [])) : [])).filter((w) => w !== '');
    expect(witnesses.length).toBeGreaterThan(2);
    for (const word of [...witnesses, '203.0.113.0', 'blue', 'zebra', 'principaltag', 'witness', 'allow', 'cells', 'decisive']) expect([word, text.toLowerCase().includes(word.toLowerCase())]).toEqual([word, false]);
  });

  it('is not made for another outcome', async () => {
    const cases: Readonly<Record<string, readonly [string, Case]>> = {
      'allowed in every state': ['VALIDATED', {}],
      'denied in every state': ['REJECTED', { inline: { a: doc(allow(), deny()) } }],
      'a key nobody declared': ['UNKNOWN', { trust: doc(trusts(office)) }],
      'a key with one state': ['VALIDATED', { trust: doc(trusts(office)), spec: { declaredContext: [assumed(IP, '203.0.113.1')] } }],
      'two environmental keys, both needed': ['UNKNOWN', { trust: doc(trusts({ ...office, ...inRegion })), spec: both }],
      'two environmental keys, one is enough': ['UNKNOWN', { inline: { a: doc(allow(office), allow(inRegion)) }, spec: both }],
      'an environmental and an unknown key': ['UNKNOWN', { trust: doc(trusts(office)), inline: { a: doc(allow({ StringEquals: { [TEAM]: 'blue' } })) }, spec: { declaredContext: [environment(IP, 'network')] } }],
    };
    for (const [name, [outcome, c]] of Object.entries(cases)) {
      const { exposed } = await run(c);
      expect([name, exposed.outcome, conditionalStatement(exposed)]).toEqual([name, outcome, null]);
    }
  });

  it('is not made from an altered claim or record', async () => {
    const { input, exposed } = await run(DEPENDS);
    const change = async (alter: (c: RequestClassification) => void): Promise<unknown> => {
      const claim = structuredClone(exposed.classification);
      alter(claim);
      const r = await exposeClassification(claim, input);
      return r.ok ? [r.value.outcome, conditionalStatement(r.value)] : 'refused';
    };
    expect(await change((c) => c.assumptions.pop())).toEqual(['UNKNOWN', null]);
    expect(await change((c) => c.cells.reverse())).toEqual(['UNKNOWN', null]);
    // Parts of two results put together by the caller.
    const other = (await run({ ...DEPENDS, trust: doc(trusts(inRegion)), spec: { declaredContext: [environment(REGION, 'region')] } })).exposed;
    const allowed = (await run({})).exposed;
    for (const mixed of [
      { ...exposed, classification: other.classification },
      { ...exposed, dependsOn: other.dependsOn },
      { ...exposed, dependsOn: null },
      { ...exposed, verification: other.verification },
      { ...allowed, outcome: 'CONDITIONAL', dependsOn: 'aws:sourceip' },
      { ...exposed, outcome: 'UNKNOWN' },
      { ...exposed, verification: { ...exposed.verification, verificationStatus: 'INCONCLUSIVE' } },
      { ...exposed, verification: { ...exposed.verification, outcome: 'UNKNOWN' } },
    ] satisfies ExposedClassification[]) expect(conditionalStatement(mixed)).toBeNull();
    expect(conditionalStatement(exposed)).not.toBeNull();
  });

  it('has a contract without room for a value, another limit or an authorization', async () => {
    const statement = conditionalStatement((await run(DEPENDS)).exposed);
    if (statement === null) throw new Error('no statement');
    expect(ConditionalStatement.safeParse(statement).success).toBe(true);
    for (const change of [{ states: ['10.0.0.1'] }, { scope: 'history' }, { authorization: 'established' }, { limitations: statement.limitations.slice(1) }, { limitations: [...statement.limitations].reverse() }, { assumptions: [] }, { dependsOn: '' }]) expect([change, ConditionalStatement.safeParse({ ...statement, ...change }).success]).toEqual([change, false]);
  });
});

describe('the dependence, against concrete requests', () => {
  // A request without a VPC endpoint always has a source address; this one may be absent.
  const ADDRESS = 'aws:PrincipalTag/address';
  const universe = { [ADDRESS]: [null, '10.1.2.3', '192.0.2.7'], [FLAG]: [null, 'true', 'false'], [TEAM]: [null, 'blue', 'red'] } as const;
  type Key = keyof typeof universe;
  const KEYS = Object.keys(universe) as Key[];
  const condition = fc.oneof(
    fc.tuple(fc.constantFrom('IpAddress', 'NotIpAddress', 'IpAddressIfExists'), fc.constant<Key>(ADDRESS), fc.constant('10.0.0.0/8')),
    fc.tuple(fc.constantFrom('Bool', 'BoolIfExists'), fc.constant<Key>(FLAG), fc.constantFrom('true', 'false')),
    fc.tuple(fc.constantFrom('StringEquals', 'StringNotEquals'), fc.constant<Key>(TEAM), fc.constantFrom('blue', 'red')),
  );
  const statement = fc.record({ effect: fc.constantFrom('Allow', 'Deny'), condition: fc.option(condition, { nil: null }) });
  type Statement = { readonly effect: string; readonly condition: readonly [string, Key, string] | null };
  const written = ({ effect, condition: c }: Statement): object => (effect === 'Allow' ? allow : deny)(c === null ? undefined : { [c[0]]: { [c[1]]: c[2] } });

  // Every policy begins with a conditional Allow: without one, few requests depend on anything.
  const policies = fc.tuple(condition, fc.array(statement, { maxLength: 2 })).map(([c, rest]): readonly Statement[] => [{ effect: 'Allow', condition: c }, ...rest]);

  it('a statement is made exactly when one declared key changes the decision and no other key does', async () => {
    let made = 0;
    let unread = 0;
    let all = 0;
    await fc.assert(
      fc.asyncProperty(policies, fc.constantFrom<readonly Key[]>(KEYS, [ADDRESS], [FLAG, TEAM]), async (statements, declared) => {
        const { input, exposed } = await run({ inline: { a: doc(...statements.map(written)) }, spec: { declaredContext: declared.map((k) => environment(k)) } });
        const used = KEYS.filter((k) => statements.some((s) => s.condition?.[1] === k));
        let states: Partial<Record<Key, string | null>>[] = [{}];
        for (const k of used) states = states.flatMap((s) => universe[k].map((x) => ({ ...s, [k]: x })));
        const decision = new Map<string, string>();
        const name = (s: Partial<Record<Key, string | null>>): string => used.map((k) => String(s[k])).join('|');
        for (const s of states) {
          const r = await evaluateRequest({ snapshot: input.snapshot, store: input.store, evaluator, spec: { ...(input.spec as RequestSpec), declaredContext: Object.entries(s).map(([k, x]) => assumed(k, x)) } });
          decision.set(name(s), r.kind === 'concluded' && r.conclusion.result.kind === 'conclusion' ? r.conclusion.result.conclusion : 'ERROR');
        }
        const changes = used.filter((k) => states.some((s) => universe[k].some((x) => decision.get(name(s)) !== decision.get(name({ ...s, [k]: x })))));
        const [only] = changes;
        const expected = changes.length === 1 && only !== undefined && declared.includes(only) ? only.toLowerCase() : null;
        const found = conditionalStatement(exposed);
        if (found !== null) made += 1;
        // A condition that was not read (NotIpAddress on a key that may be absent) may only take a statement away.
        const partly = found === null && (exposed.classification.regions?.unread.length ?? 0) > 0;
        if (partly) unread += 1;
        all += 1;
        expect([found?.dependsOn ?? null, [...decision.values()].includes('ERROR')], JSON.stringify([statements, declared])).toEqual([partly ? null : expected, false]);
      }),
      { numRuns: 60 },
    );
    expect([made > 2, unread * 3 < all * 2]).toEqual([true, true]);
  });
});
