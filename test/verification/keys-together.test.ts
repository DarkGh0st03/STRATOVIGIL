// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a request says under two keys about one thing: the time, a tag of a
 * role, the services that call, a second factor. A request that says it in two ways does not
 * exist, and nothing is concluded about it. The engine and the verifier are
 * asked alone. Synthetic evidence only.
 */
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification } from '../../src/application/request-exposure.js';
import type { SuppliedRequestInput } from '../../src/application/request-exposure.js';
import type { DeclaredKeyDomain, RequestSpec } from '../../src/domain/index.js';
import { suppliedByUser } from './group-request-world.js';
import { allow, asSession, assumed, doc, environment, supplied } from './request-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(() => evaluator.dispose());

type Context = RequestSpec['declaredContext'];
interface Said {
  readonly said?: Context;
  readonly domains?: DeclaredKeyDomain[];
}
type Asked = (Condition: object, s: Said) => SuppliedRequestInput;
const byRole: Asked = (Condition, s) => supplied({ inline: { ask: doc(allow(Condition)) }, spec: { declaredContext: s.said ?? [] }, domains: s.domains ?? [] }, evaluator);
/** Only a user can say that a second factor was used. */
const byUser: Asked = (Condition, s) => suppliedByUser({ inline: { ask: doc(allow(Condition)) }, spec: { declaredContext: s.said ?? [] }, domains: s.domains ?? [] }, evaluator);
const asking = (asked: Asked) => {
  const classified = async (Condition: object, s: Said) => {
    const input = asked(Condition, s);
    const r = await classifySuppliedRequest(input);
    if (!r.ok) throw new Error(r.issues.join('; '));
    return { input, ...r.value };
  };
  const outcome = async (Condition: object, s: Said): Promise<string> => (await classified(Condition, s)).outcome;
  /** Neither the engine nor the verifier concludes, also from a claim about a request that says one thing. */
  const refused = async (Condition: object, s: Said, one: Said): Promise<void> => {
    const { input, outcome: own, verification, classification } = await classified(Condition, s);
    const why = JSON.stringify(s);
    expect([own, verification.verificationStatus, classification.reasons.map((r) => r.code)], why).toEqual(['UNKNOWN', 'VERIFIED', expect.arrayContaining([expect.stringMatching(/^(?:domain-against-evidence|context-inconsistent-with-evidence)$/u)])]);
    const good = await classified(Condition, one);
    expect(good.outcome, why).not.toBe('UNKNOWN');
    const e = await exposeClassification({ ...good.classification, binding: classification.binding }, input);
    expect(e.ok ? [e.value.outcome, JSON.stringify(e.value.verification.checks)] : [], why).toEqual(['UNKNOWN', expect.stringMatching(/contradicts the request/u)]);
  };
  /** A key that the request fixes under another name decides nothing, also in the claim about a request that leaves it open. */
  const decidesNothing = async (Condition: object, key: string, other: Context[number]): Promise<void> => {
    const free = await classified(Condition, { said: [environment(key)] });
    expect([free.outcome, free.dependsOn]).toEqual(['CONDITIONAL', key.toLowerCase()]);
    const { input, outcome: own, verification, classification } = await classified(Condition, { said: [environment(key), other] });
    expect([own, verification.verificationStatus]).toEqual(['UNKNOWN', 'VERIFIED']);
    const e = await exposeClassification({ ...free.classification, binding: classification.binding }, input);
    expect(e.ok && e.value.outcome).toBe('UNKNOWN');
  };
  return { classified, outcome, refused, decidesNothing };
};
const { outcome, refused, decidesNothing } = asking(byRole);
const among = (key: string, values: string[], over: Partial<DeclaredKeyDomain> = {}): DeclaredKeyDomain => ({ key, valued: 'single', values, absent: false, empty: false, assumptionId: 'one-of-these', ...over });
/** A key that varies, with a value that somebody saw. */
const varying = (key: string, value: string | string[]): Context[number] => ({ ...assumed(key, value), justification: environment(key).justification });

const [TAG, SAME_TAG] = ['aws:ResourceTag/env', 'iam:ResourceTag/env'];
const [DATE, EPOCH] = ['aws:CurrentTime', 'aws:EpochTime'];
const [EARLY, LATE] = ['2026-01-10T00:00:00Z', '2026-12-10T00:00:00Z'];
const seconds = (iso: string): string => String(Date.parse(iso) / 1000);

describe('a tag of a role under its two names', () => {
  const both = { StringEquals: { [TAG]: 'a', [SAME_TAG]: 'b' } };
  const one: Said = { said: [assumed(TAG, 'a'), assumed(SAME_TAG, 'a')] };
  const onlyA = { StringEquals: { [TAG]: 'a' }, StringEqualsIfExists: { [SAME_TAG]: 'a' } };

  it('has one value, or is absent under both', async () => {
    const red = (a: string, b: string): object => ({ StringEquals: { [a]: 'a' }, StringEqualsIfExists: { [b]: ['a', 'b'] } });
    for (const [a, b] of [[TAG, SAME_TAG], [SAME_TAG, TAG]] as const) {
      expect(await outcome(red(a, b), one)).toBe('VALIDATED');
      for (const other of ['b', null]) await refused(red(a, b), { said: [assumed(a, 'a'), assumed(b, other)] }, one);
      for (const d of [among(b, ['b']), among(b, ['a', 'b']), among(b, ['a'], { absent: true }), among(b, [], { absent: true })]) await refused(red(a, b), { said: [assumed(a, 'a')], domains: [d] }, one);
      await refused({ Null: { [a]: 'true' }, StringEqualsIfExists: { [b]: 'a' } }, { said: [assumed(a, null)], domains: [among(b, ['a'])] }, one);
      await decidesNothing({ StringEquals: { [a]: 'a' } }, a, assumed(b, 'a'));
      // One that varies says nothing certain of the other.
      expect(await outcome({ StringEquals: { [a]: 'a' } }, { said: [assumed(a, 'a'), varying(b, 'b')] })).toBe('VALIDATED');
    }
    // A list is no value of a tag.
    await refused(red(TAG, SAME_TAG), { said: [assumed(TAG, 'a'), assumed(SAME_TAG, ['a', 'b'])] }, one);
    for (const [a, b] of [[TAG, SAME_TAG], [SAME_TAG, TAG]] as const) await refused({ StringEquals: { [a]: 'a' } }, { said: [assumed(b, ['a', 'b'])], domains: [among(a, ['a'])] }, one);
    // The tag of another name.
    expect(await outcome({ StringEquals: { [TAG]: 'a' } }, { said: [assumed(TAG, 'a'), assumed(`${SAME_TAG}/x`, 'b')] })).toBe('VALIDATED');
  });

  it('cannot go through two domains', async () => {
    await refused(both, { domains: [among(TAG, ['a']), among(SAME_TAG, ['b'])] }, one);
    await refused(both, { domains: [among(TAG, ['a', 'c']), among(SAME_TAG, ['b', 'd'])] }, one);
    // A state that no request has would make the outcome seem to depend on one name.
    await refused({ StringEquals: { [TAG]: 'a' }, StringNotEquals: { [SAME_TAG]: 'a' } }, { domains: [among(TAG, ['a']), among(SAME_TAG, ['a', 'b'])] }, one);
    await refused(both, { domains: [among(SAME_TAG, ['b'])], said: [varying(TAG, 'a')] }, one);
    await refused(both, { domains: [among(TAG, ['a'])], said: [environment(SAME_TAG)] }, one);
  });

  it('can have a domain under one of them, or where only one is read', async () => {
    expect(await outcome(onlyA, { domains: [among(TAG, ['a'])], said: [assumed(SAME_TAG, 'a')] })).toBe('VALIDATED');
    expect(await outcome({ StringEquals: { [TAG]: 'a' } }, { domains: [among(TAG, ['a']), among(SAME_TAG, ['a'])] })).toBe('VALIDATED');
    expect(await outcome({ StringEquals: { [TAG]: 'a', 'aws:ResourceTag/other': 'b' } }, { domains: [among(TAG, ['a']), among('aws:ResourceTag/other', ['b'])] })).toBe('VALIDATED');
  });
});

describe('the time under its two names', () => {
  const window = { DateGreaterThan: { [DATE]: '2026-06-01T00:00:00Z' }, NumericLessThan: { [EPOCH]: seconds('2026-06-01T00:00:00Z') } };
  const one: Said = { said: [assumed(DATE, LATE), assumed(EPOCH, seconds(LATE))] };

  it('is one', async () => {
    const wants = { DateGreaterThan: { [DATE]: '2026-06-01T00:00:00Z' }, NumericGreaterThan: { [EPOCH]: seconds('2026-06-01T00:00:00Z') } };
    expect(await outcome(wants, one)).toBe('VALIDATED');
    // The seconds are whole in one of them.
    expect(await outcome(wants, { said: [assumed(DATE, '2026-12-10T00:00:00.500Z'), assumed(EPOCH, seconds(LATE))] })).toBe('VALIDATED');
    expect(await outcome(window, one)).toBe('REJECTED');
    for (const said of [[assumed(DATE, LATE), assumed(EPOCH, seconds(EARLY))], [assumed(EPOCH, seconds(EARLY)), assumed(DATE, LATE)], [assumed(DATE, LATE), assumed(EPOCH, null)], [assumed(DATE, null), assumed(EPOCH, seconds(LATE))], [assumed(DATE, 'later'), assumed(EPOCH, 'later')], [assumed(DATE, LATE.slice(0, -1)), assumed(EPOCH, seconds(LATE))]]) await refused(window, { said }, one);
  });

  it('and cannot go through a domain beside another one', async () => {
    await refused(window, { domains: [among(DATE, [LATE]), among(EPOCH, [seconds(EARLY)])] }, one);
    await refused(window, { said: [assumed(DATE, LATE)], domains: [among(EPOCH, [seconds(EARLY)])] }, one);
    await refused(window, { said: [assumed(DATE, null)], domains: [among(EPOCH, [seconds(EARLY)])] }, one);
    await refused(window, { said: [assumed(DATE, LATE)], domains: [among(EPOCH, [seconds(LATE)], { absent: true })] }, one);
    await refused(window, { said: [environment(DATE)], domains: [among(EPOCH, [seconds(EARLY)])] }, one);
    const later = { DateGreaterThan: { [DATE]: '2026-06-01T00:00:00Z' } };
    await decidesNothing(later, DATE, assumed(EPOCH, seconds(LATE)));
    expect(await outcome(later, { said: [assumed(DATE, LATE), varying(EPOCH, seconds(EARLY))] })).toBe('VALIDATED');
  });
});

describe('the services that call', () => {
  const [ALL, FIRST, LAST] = ['aws:CalledVia', 'aws:CalledViaFirst', 'aws:CalledViaLast'];
  const [a, b] = ['athena.amazonaws.com', 'glue.amazonaws.com'];
  const wants = { StringEquals: { [FIRST]: a, [LAST]: b }, 'ForAnyValue:StringEquals': { [ALL]: a } };
  const one: Said = { said: [assumed(ALL, [a, b]), assumed(FIRST, a), assumed(LAST, b)] };

  it('begin and end the list of them', async () => {
    expect(await outcome(wants, one)).toBe('VALIDATED');
    expect(await outcome({ Null: { [FIRST]: 'true', [LAST]: 'true' } }, { said: [assumed(FIRST, null), assumed(LAST, null)] })).toBe('VALIDATED');
    for (const said of [
      [assumed(ALL, [a, b]), assumed(FIRST, b), assumed(LAST, b)],
      [assumed(ALL, [a, b]), assumed(FIRST, a), assumed(LAST, a)],
      [assumed(ALL, []), assumed(FIRST, a), assumed(LAST, b)],
      [assumed(ALL, [a, b]), assumed(FIRST, a), assumed(LAST, null)],
      [assumed(FIRST, null), assumed(LAST, b)],
    ]) await refused(wants, { said }, one);
  });

  it('cannot go through a domain beside another key about them', async () => {
    await refused(wants, { said: [assumed(FIRST, a), assumed(LAST, b)], domains: [among(ALL, [a], { valued: 'multi' })] }, one);
    await refused(wants, { said: [assumed(ALL, [a, b])], domains: [among(FIRST, [b]), among(LAST, [b])] }, one);
    await refused(wants, { said: [assumed(ALL, [a, b])], domains: [among(FIRST, [a]), among(LAST, [b])] }, one);
    await refused(wants, { said: [assumed(FIRST, null)], domains: [among(LAST, [b])] }, one);
    await refused(wants, { said: [assumed(FIRST, a)], domains: [among(LAST, [b], { absent: true })] }, one);
    expect(await outcome({ StringEquals: { [FIRST]: a } }, { said: [assumed(ALL, [a, b])], domains: [among(FIRST, [a])] })).toBe('VALIDATED');
    await decidesNothing({ 'ForAnyValue:StringEquals': { [ALL]: a } }, ALL, assumed(FIRST, a));
  });
});

describe('a key that is there only when another one is true', () => {
  const [VIA, FIRST, ALL] = ['aws:ViaAWSService', 'aws:CalledViaFirst', 'aws:CalledVia'];
  const [MFA, AGE] = ['aws:MultiFactorAuthPresent', 'aws:MultiFactorAuthAge'];
  const service = 'athena.amazonaws.com';
  it.each<[string, string, string | string[], object]>([
    [VIA, FIRST, service, { StringEquals: { [FIRST]: service } }],
    [VIA, ALL, [service], { 'ForAnyValue:StringEquals': { [ALL]: service } }],
    [MFA, AGE, '10', { NumericLessThan: { [AGE]: '3600' } }],
  ])('%s and %s', async (flag, key, value, has) => {
    const { classified, outcome, refused, decidesNothing } = asking(flag === MFA ? byUser : byRole);
    const one: Said = { said: [assumed(flag, 'true'), assumed(key, value)] };
    const not = { ...has, BoolIfExists: { [flag]: 'true' } };
    const [single] = [value].flat() as [string];
    const of: Partial<DeclaredKeyDomain> = { valued: Array.isArray(value) ? 'multi' : 'single' };
    expect(await outcome(not, one)).toBe('VALIDATED');
    // Its text does not count here, where no condition reads it.
    expect(await outcome(has, { said: [assumed(flag, 'true'), assumed(key, value)] })).toBe('VALIDATED');
    for (const other of ['false', null]) {
      await refused(not, { said: [assumed(flag, other), assumed(key, value)] }, one);
      await refused(not, { said: [assumed(flag, other)], domains: [among(key, [single], of)] }, one);
      // Without the one there is not the other. That a service calls or not is in every request.
      expect(await outcome({ Null: { [key]: 'true' }, BoolIfExists: { [flag]: 'false' } }, { said: [assumed(flag, other), assumed(key, null)] })).toBe(flag === VIA && other === null ? 'UNKNOWN' : 'VALIDATED');
    }
    // AWS does not say that the key is always there with it.
    expect(await outcome({ Null: { [key]: 'true' }, Bool: { [flag]: 'true' } }, { said: [assumed(flag, 'true'), assumed(key, null)] })).toBe('VALIDATED');
    await refused(not, { said: [assumed(key, value)], domains: [among(flag, ['true', 'false'])] }, one);
    await refused(not, { said: [assumed(key, value)], domains: [among(flag, ['true'], { absent: true })] }, one);
    await refused(not, { domains: [among(key, [single], of), among(flag, ['false'])] }, one);
    await refused(not, { said: [environment(key)], domains: [among(flag, ['false'])] }, one);
    await refused(not, { said: [environment(flag)], domains: [among(key, [single], of)] }, one);
    expect(await outcome(has, { said: [assumed(flag, 'true')], domains: [among(key, [single], of)] })).toBe('VALIDATED');
    await decidesNothing({ Bool: { [flag]: 'true' } }, flag, assumed(key, value));
    await decidesNothing(has, key, assumed(flag, 'false'));
    const free = await classified(has, { said: [environment(key), assumed(flag, 'true')] });
    expect([free.outcome, free.dependsOn]).toEqual(['CONDITIONAL', key.toLowerCase()]);
    expect(await outcome({ Bool: { [flag]: 'false' } }, { said: [assumed(flag, 'false'), varying(key, value)] })).toBe('VALIDATED');
  });
});

// AWS puts nothing about a second factor in what AWS STS gives for a role (the page about MFA-protected API access, and the two keys in the list of global keys).
describe('a second factor in the request of a role', () => {
  const [MFA, AGE] = ['aws:MultiFactorAuthPresent', 'aws:MultiFactorAuthAge'];
  const bySession: Asked = (Condition, s) => supplied({ ...asSession({ declaredContext: s.said ?? [] }), inline: { ask: doc(allow(Condition)) }, domains: s.domains ?? [] }, evaluator);
  it.each([['a role', byRole], ['a session of a role', bySession]] as const)('is not there: %s', async (_name, by) => {
    const { outcome, refused, classified } = asking(by);
    const needed = { Bool: { [MFA]: 'true' } };
    const lenient = { BoolIfExists: { [MFA]: ['true', 'false'] }, NumericLessThanIfExists: { [AGE]: '3600' } };
    const without: Said = { said: [assumed(MFA, null), assumed(AGE, null)] };
    // What it can say decides as before.
    expect(await outcome(lenient, without)).toBe('VALIDATED');
    expect(await outcome(needed, { said: [assumed(MFA, 'false')] })).toBe('REJECTED');
    expect(await outcome(needed, { said: [assumed(MFA, null)] })).toBe('REJECTED');
    expect(await outcome({ BoolIfExists: { [MFA]: 'false' } }, { domains: [among(MFA, ['false'], { absent: true })] })).toBe('VALIDATED');
    for (const said of [[assumed(MFA, 'true')], [assumed(MFA, 'True')], [assumed(MFA, 'true'), assumed(AGE, '10')], [assumed(AGE, '10')], [assumed(AGE, 'false')], [assumed(MFA, ['false', 'true'])]]) await refused(lenient, { said }, without);
    await refused(needed, { said: [assumed(MFA, 'true')] }, { said: [assumed(MFA, 'false')] });
    for (const d of [among(MFA, ['true']), among(MFA, ['true', 'false']), among(MFA, ['true'], { absent: true }), among(AGE, ['10']), among(AGE, ['10'], { absent: true })]) await refused(lenient, { domains: [d] }, without);
    // Said to vary, it would take states that no role has.
    for (const [key, Condition] of [[MFA, needed], [AGE, { NumericLessThan: { [AGE]: '3600' } }]] as const) {
      const r = await classified(Condition, { said: [environment(key)] });
      expect([r.outcome, r.dependsOn, r.verification.verificationStatus]).toEqual(['UNKNOWN', null, 'VERIFIED']);
      const free = await asking(byUser).classified(Condition, { said: [environment(key)] });
      expect([free.outcome, free.dependsOn]).toEqual(['CONDITIONAL', key.toLowerCase()]);
    }
  });
});
