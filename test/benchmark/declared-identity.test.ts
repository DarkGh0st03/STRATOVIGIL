// SPDX-License-Identifier: AGPL-3.0-or-later
/** What `check` tells the author of a scenario about a declaration that the path rules out (M7b). Invented paths. */
import { describe, expect, it } from 'vitest';
import { contradictedDeclarations } from '../../src/benchmark/index.js';
import { LAUNCHED_SESSION_NAME, PathSpec } from '../../src/domain/index.js';
import { MEMBER } from '../validation/world.js';
import { BOB } from '../verification/group-request-world.js';
import { chain, launches, sessionIn, type Assumption } from './path-world.js';

const [ONE, TWO, THREE] = ['team/one', 'two', 'three'].map((n) => `arn:aws:iam::${MEMBER}:role/${n}`) as [string, string, string];
const says = (key: string, value: string | readonly string[] | null): Partial<Assumption> => ({ context: [{ key, value: value === null ? { state: 'known-absent' } : { state: 'present', value }, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } }] });
const varies = (key: string): Partial<Assumption> => ({ domains: [{ key, valued: 'single', absent: true, empty: false, values: ['a', 'b'], assumptionId: 'no-endpoint' }] });
const environment = (key: string): Partial<Assumption> => ({ context: [{ key, value: { state: 'known-absent' }, justification: { kind: 'environment', variable: 'v', scope: 'per-request' } }] });
const steps = (first: Partial<Assumption>, second: Partial<Assumption> = {}, third: Partial<Assumption> = {}): string[] =>
  contradictedDeclarations(PathSpec.parse(chain(BOB, [{ id: 's1', from: BOB, to: ONE, ...first }, { id: 's2', from: ONE, to: TWO, session: sessionIn(ONE, 's1'), ...second }, { id: 's3', from: TWO, to: THREE, session: sessionIn(TWO, 's2'), ...third }]))).map((n) => `${n.stepId} ${n.key}`);
const ALICE = { sourceIdentity: 'alice' };

describe('a declared source identity', () => {
  it('is no contradiction when the steps give it', () => {
    expect(steps({})).toEqual([]);
    expect(steps({ ...ALICE, ...says('sts:SourceIdentity', 'alice') }, says('sts:SourceIdentity', 'alice'), says('aws:SourceIdentity', 'alice'))).toEqual([]);
    expect(steps(ALICE, says('sts:SourceIdentity', ['alice']), says('sts:SourceIdentity', 'alice'))).toEqual([]);
    expect(steps(says('aws:SourceIdentity', null), says('sts:SourceIdentity', null), says('aws:SourceIdentity', null))).toEqual([]);
    expect(steps({}, { sourceIdentity: 'bob', ...says('sts:SourceIdentity', 'bob') }, says('aws:SourceIdentity', 'bob'))).toEqual([]);
  });

  it('is one when it is another, or absent, or said to vary', () => {
    expect(steps(ALICE, says('sts:SourceIdentity', 'mallory'), says('AWS:sourceidentity', 'mallory'))).toEqual(['s2 sts:SourceIdentity', 's3 AWS:sourceidentity']);
    expect(steps(ALICE, says('sts:SourceIdentity', null), says('aws:SourceIdentity', null))).toEqual(['s2 sts:SourceIdentity', 's3 aws:SourceIdentity']);
    expect(steps(ALICE, says('sts:SourceIdentity', ['alice', 'bob']))).toEqual(['s2 sts:SourceIdentity']);
    // Before the call that passes it, a user has none.
    expect(steps({ ...ALICE, ...says('aws:SourceIdentity', 'alice') })).toEqual(['s1 aws:SourceIdentity']);
    expect(steps({}, { sourceIdentity: 'bob', ...says('aws:SourceIdentity', 'bob') })).toEqual(['s2 aws:SourceIdentity']);
    expect(steps({}, says('sts:SourceIdentity', 'alice'))).toEqual(['s2 sts:SourceIdentity']);
    expect(steps(varies('sts:SourceIdentity'), varies('aws:SourceIdentity'), varies('aws:PrincipalTag/team'))).toEqual(['s1 sts:SourceIdentity', 's2 aws:SourceIdentity']);
  });

  it('is one when it is said to be a variable of the environment, also where nobody has one', () => {
    expect(steps(environment('aws:SourceIdentity'), environment('sts:SourceIdentity'), environment('aws:PrincipalTag/team'))).toEqual(['s1 aws:SourceIdentity', 's2 sts:SourceIdentity']);
    expect(steps(ALICE, { session: sessionIn(ONE, 'elsewhere'), ...environment('aws:SourceIdentity') })).toEqual([]);
  });

  it('is not judged when the path does not say who asks', () => {
    const unknown = { session: sessionIn(ONE, 'elsewhere') };
    expect(steps(ALICE, { ...unknown, ...says('sts:SourceIdentity', 'mallory') }, says('aws:SourceIdentity', 'mallory'))).toEqual([]);
    expect(steps(ALICE, { ...unknown, sourceIdentity: 'bob' }, says('aws:SourceIdentity', 'alice'))).toEqual(['s3 aws:SourceIdentity']);
    expect(steps(ALICE, says('aws:PrincipalTag/team', 'x'))).toEqual([]);
  });

  it('comes with the keys that no credentials of the path carry', () => {
    const [federated, delivery, instance] = ['aws:FederatedProvider', 'ec2:RoleDelivery', 'ec2:SourceInstanceARN'];
    expect(steps(says(federated, 'x'), says(federated, 'x'), varies(delivery))).toEqual([`s1 ${federated}`, `s2 ${federated}`, `s3 ${delivery}`]);
    expect(steps(says(federated, null), says(delivery, null), { session: sessionIn(TWO, 'elsewhere'), ...says(federated, 'x') })).toEqual([]);
    // Amazon EC2 gives an instance credentials that say where they are used; an identity provider had no part in them.
    const id = 'i-0123456789abcdef0';
    const start = (origin: object, sessionName: string) => (key: string): string[] => {
      const spec = chain(ONE, [{ id: 's1', from: ONE, to: TWO, session: sessionIn(ONE, 's1').replace('session-s1', sessionName), ...says(key, '1.0') }]);
      return contradictedDeclarations(PathSpec.parse({ ...spec, startSession: { origin, sessionName, sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false } })).map((n) => n.key);
    };
    const [onInstance, assumed] = [start({ kind: 'ec2-instance', instanceArn: `arn:aws:ec2:eu-west-1:${MEMBER}:instance/${id}` }, id), start({ kind: 'assume-role' }, 'session-s0')];
    // The instance is another one than the one the path says.
    expect([federated, delivery, instance].map((key) => [onInstance(key), assumed(key)])).toEqual([[[federated], [federated]], [[], [delivery]], [[instance], [instance]]]);
  });

  it('comes with what the credentials of an instance cannot have, where the path says the instance and where a step launches it', () => {
    const [delivery, vpc, instance, factor, age] = ['ec2:RoleDelivery', 'aws:Ec2InstanceSourceVpc', 'ec2:SourceInstanceARN', 'aws:MultiFactorAuthPresent', 'aws:MultiFactorAuthAge'];
    const id = 'i-0123456789abcdef0';
    const arn = `arn:aws:ec2:eu-west-1:${MEMBER}:instance/${id}`;
    const domain = (key: string, values: readonly string[], absent = false): Partial<Assumption> => ({ domains: [{ key, valued: 'single', absent, empty: false, values, assumptionId: 'no-endpoint' }] });
    const begins = (over: Partial<Assumption>): string[] => {
      const spec = chain(ONE, [{ id: 's1', from: ONE, to: TWO, session: sessionIn(ONE, 's1').replace('session-s1', id), ...over }]);
      return contradictedDeclarations(PathSpec.parse({ ...spec, startSession: { origin: { kind: 'ec2-instance', instanceArn: arn }, sessionName: id, sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false } })).map((n) => n.key);
    };
    const launched = (over: Partial<Assumption>): string[] => {
      const spec = launches(ONE, TWO, THREE);
      const [last] = chain(TWO, [{ id: 's2', from: TWO, to: THREE, session: sessionIn(TWO, 's1').replace('session-s1', LAUNCHED_SESSION_NAME), ...over }])['requests'] as object[];
      return contradictedDeclarations(PathSpec.parse({ ...spec, requests: [...(spec['requests'] as object[]).slice(0, -1), last] })).map((n) => n.key);
    };
    for (const of of [begins, launched]) {
      const right: readonly Partial<Assumption>[] = [{}, says(delivery, '2.0'), says(vpc, 'vpc-1'), says(factor, 'false'), says(factor, null), says(age, null), environment('aws:SourceIp'), domain(delivery, ['1.0', '2.0']), domain(vpc, ['vpc-1', 'vpc-2'])];
      for (const over of right) expect([over, of(over)]).toEqual([over, []]);
      const wrong: readonly (readonly [string, Partial<Assumption>])[] = [[delivery, says(delivery, '3.0')], [delivery, says(delivery, null)], [delivery, environment(delivery)], [vpc, environment(vpc)], [vpc, says(vpc, null)], [factor, says(factor, 'true')], [age, says(age, '10')], [instance, says(instance, `${arn}0`)], [instance, says(instance, null)], [instance, environment(instance)], [instance, domain(instance, [arn])], [delivery, domain(delivery, ['1.0', '3.0'])], [vpc, domain(vpc, ['vpc-1'], true)]];
      for (const [key, over] of wrong) expect([over, of(over)]).toEqual([over, [key]]);
    }
    expect([begins(says(instance, arn)), launched(says(instance, arn))]).toEqual([[], [instance]]);
    // Nothing says whose credentials these are.
    expect(steps({}, { session: sessionIn(ONE, 'elsewhere'), ...environment(instance) }, { session: sessionIn(TWO, 'elsewhere'), ...domain(instance, [arn]) })).toEqual([]);
    // Said to vary, it is wrong also with the right value.
    expect(begins({ context: [{ key: instance, value: { state: 'present', value: arn }, justification: { kind: 'environment', variable: 'v', scope: 'per-request' } }] })).toEqual([instance]);
  });

  it('comes with what no call of a user or of a session has', () => {
    const absent = ['aws:SourceArn', 'aws:SourceAccount', 'aws:SourceOrgID', 'aws:SourceOrgPaths', 'saml:sub', 'aws:OriginIdentity/x', 'accounts.google.com:aud', 'aws:ChatbotSourceArn', 'glue:RoleAssumedBy'];
    const calling = ['aws:ViaAWSService', 'aws:CalledVia', 'aws:CalledViaFirst', 'aws:CalledViaLast'];
    for (const key of [...absent, ...calling]) {
      expect([key, steps(says(key, 'true'), varies(key), environment(key))]).toEqual([key, [`s1 ${key}`, `s2 ${key}`, `s3 ${key}`]]);
      expect([key, steps(says(key, null), says(key, null))]).toEqual([key, []]);
      expect([key, steps({}, { session: sessionIn(ONE, 'elsewhere'), ...says(key, 'true') })]).toEqual([key, []]);
    }
    expect([steps(says('aws:ViaAWSService', 'false')), steps(says('aws:SourceAccount', 'false')), steps(says('aws:CalledVia', 'false'))]).toEqual([[], ['s1 aws:SourceAccount'], ['s1 aws:CalledVia']]);
    // Another call can be made through a service, and not for a resource.
    const change = (key: string): string[] => {
      const spec = chain(ONE, [{ id: 's1', from: ONE, to: TWO, ...says(key, 'true') }]);
      const step = { kind: 'operation', stepId: 's1', operation: 'iam:DeleteRolePolicy', targetArn: TWO, parameters: { policyName: 'p' } };
      return contradictedDeclarations(PathSpec.parse({ ...spec, startSession: { origin: { kind: 'assume-role' }, sessionName: 'session-s0', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false }, steps: [step], requests: [{ ...(spec['requests'] as object[])[0], spec: { ...((spec['requests'] as { spec: object }[])[0]?.spec), principalArn: sessionIn(ONE, 's0') } }] })).map((n) => n.key);
    };
    expect([change('aws:ViaAWSService'), change('aws:SourceArn')]).toEqual([[], ['aws:SourceArn']]);
  });

  it('comes with a second factor or an issue time that the credentials do not hold', () => {
    const [factor, age, issued] = ['aws:MultiFactorAuthPresent', 'aws:MultiFactorAuthAge', 'aws:TokenIssueTime'];
    // A user can pass a code when it assumes a role; the credentials that it gets do not say so.
    for (const over of [says(factor, 'true'), says(factor, null), varies(factor), says(age, '10'), varies(age)]) expect([over, steps(over)]).toEqual([over, []]);
    // That it passes none, no request with long-term credentials says.
    const open: Partial<Assumption> = { domains: [{ key: factor, valued: 'single', absent: true, empty: false, values: ['true', 'false'], assumptionId: 'no-endpoint' }] };
    for (const over of [says(factor, 'false'), environment(factor), open]) expect([over, steps(over)]).toEqual([over, [`s1 ${factor}`]]);
    expect(steps(says(factor, 'true'), says(factor, 'true'), says(age, '10'))).toEqual([`s2 ${factor}`, `s3 ${age}`]);
    expect(steps({}, varies(factor), environment(age))).toEqual([`s2 ${factor}`, `s3 ${age}`]);
    expect([steps({}, says(factor, 'false'), says(factor, null)), steps({}, says(age, null))]).toEqual([[], []]);
    expect(steps({}, says(age, 'false'))).toEqual([`s2 ${age}`]);
    // Long-term credentials have no issue time.
    expect([steps(says(issued, '2026-11-30T00:00:00Z')), steps(varies(issued)), steps(says(issued, null)), steps({}, says(issued, '2026-11-30T00:00:00Z'))]).toEqual([[`s1 ${issued}`], [`s1 ${issued}`], [], []]);
    const change = (over: Partial<Assumption>): string[] => {
      const spec = chain(BOB, [{ id: 's1', from: BOB, to: ONE, ...over }]);
      return contradictedDeclarations(PathSpec.parse({ ...spec, steps: [{ kind: 'operation', stepId: 's1', operation: 'iam:DeleteRolePolicy', targetArn: ONE, parameters: { policyName: 'p' } }] })).map((n) => n.key);
    };
    expect([change(says(factor, 'true')), change(says(factor, 'false')), change(says(age, '10')), change(says(factor, null))]).toEqual([[factor], [factor], [age], []]);
  });

  it('comes with a time that is before what an earlier step says, and has a code for each kind', () => {
    const [now, epoch, issued] = ['aws:CurrentTime', 'aws:EpochTime', 'aws:TokenIssueTime'];
    const [early, late] = ['2026-11-30T10:00:00Z', '2026-11-30T11:00:00Z'];
    expect([steps(says(now, early), says(now, late), says(now, late)), steps(says(now, early), says(issued, early))]).toEqual([[], []]);
    expect(steps(says(now, late), says(now, early))).toEqual([`s2 ${now}`]);
    expect(steps(says(now, late), {}, says(epoch, String(Date.parse(early) / 1000)))).toEqual([`s3 ${epoch}`]);
    // Issued before the step that gives them, or after a request that they make.
    expect(steps(says(now, late), says(issued, early))).toEqual([`s2 ${issued}`]);
    expect(steps({}, { context: [...(says(now, early).context ?? []), ...(says(issued, late).context ?? [])] })).toEqual([`s2 ${issued}`]);
    // Two requests of one call can say one each: the notice is where the second is, and only there.
    const beside = (first: Partial<Assumption>, part: Partial<Assumption>): string[] => {
      const spec = chain(BOB, [{ id: 's1', from: BOB, to: ONE }, { id: 's2', from: ONE, to: TWO, session: sessionIn(ONE, 's1'), sourceIdentity: 'bob', beside: true }]);
      const said = [undefined, first, part].map((x) => x?.context);
      return contradictedDeclarations(PathSpec.parse({ ...spec, requests: (spec['requests'] as { spec: object }[]).map((r, i) => (said[i] === undefined ? { ...r, spec: { ...r.spec, declaredContext: [] } } : { ...r, spec: { ...r.spec, declaredContext: said[i] } })) })).map((n) => `${n.stepId} ${n.key}`);
    };
    expect([beside(says(now, early), says(issued, late)), beside(says(issued, late), says(now, early)), beside(says(issued, early), says(now, late))]).toEqual([[`s2.set-source-identity ${issued}`], [`s2.set-source-identity ${now}`], []]);
    expect(beside({ context: [...(says(now, early).context ?? []), ...(says(issued, late).context ?? [])] }, says('aws:SourceIp', '203.0.113.7'))).toEqual([`s2 ${issued}`]);
    // The credentials of the next step are others, issued when it is made.
    expect([steps({}, says(now, early), says(issued, early)), steps({}, says(now, early), says(issued, late))]).toEqual([[], [`s3 ${issued}`]]);
    // They end: those of a role after 12 hours, those that a role asked for after one, those of a user never here.
    const at = (hours: number, seconds = 0): string => new Date(Date.parse(early) + (hours * 3600 + seconds) * 1000).toISOString().replace('.000Z', 'Z');
    expect([steps(says(now, early), says(now, at(12))), steps(says(now, early), says(now, at(12, 1)))]).toEqual([[], [`s2 ${now}`]]);
    expect([steps({}, says(now, early), says(now, at(1))), steps({}, says(now, early), says(now, at(1, 1)))]).toEqual([[], [`s3 ${now}`]]);
    expect(steps({}, { context: [...(says(now, at(13)).context ?? []), ...(says(issued, early).context ?? [])] })).toEqual([`s2 ${issued}`]);
    expect(steps({}, says(now, 'soon'))).toEqual([`s2 ${now}`]);
    expect(steps(says(now, late), { session: sessionIn(ONE, 'elsewhere'), ...says(now, early) })).toEqual([]);
    const spec = chain(BOB, [{ id: 's1', from: BOB, to: ONE, ...says(now, late) }, { id: 's2', from: ONE, to: TWO, session: sessionIn(ONE, 's1'), context: [says(now, early), says('aws:SourceIdentity', 'x'), says('aws:SourceArn', 'x')].flatMap((x) => x.context ?? []) }]);
    expect(contradictedDeclarations(PathSpec.parse(spec)).map((n) => [n.code, n.stepId, n.key])).toEqual([['contradicted-source-identity', 's2', 'aws:SourceIdentity'], ['contradicted-credentials', 's2', 'aws:SourceArn'], ['contradicted-time', 's2', now]]);
    // A step that gives none leaves those of its caller as they were issued.
    const three = chain(BOB, [{ id: 's1', from: BOB, to: ONE }, { id: 's2', from: ONE, to: TWO, session: sessionIn(ONE, 's1'), ...says(now, late) }, { id: 's3', from: ONE, to: THREE, session: sessionIn(ONE, 's1'), ...says(issued, early) }]);
    const [opens, , last3] = three['steps'] as [object, object, object];
    const change = { kind: 'operation', stepId: 's2', operation: 'iam:DeleteRolePolicy', targetArn: TWO, parameters: { policyName: 'p' } };
    expect(contradictedDeclarations(PathSpec.parse({ ...three, steps: [opens, change, last3] }))).toEqual([]);
    // One session cannot act twice with more time between than its credentials last, whoever opened it. An instance gets new ones.
    const apart = (startSession: object | null, later: string, key = now): string[] => {
      const said = [undefined, early, later].map((v) => (v === undefined ? [] : says(key, v).context));
      const all = (three['requests'] as { spec: object }[]).map((r, i) => ({ ...r, spec: { ...r.spec, declaredContext: said[i], ...(i === 0 || startSession === null ? {} : { principalArn: sessionIn(ONE, 'x').replace('session-x', (startSession as { sessionName: string }).sessionName) }) } }));
      return contradictedDeclarations(PathSpec.parse(startSession === null ? { ...three, steps: [opens, change, last3], requests: all } : { ...three, start: ONE, startSession: { sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false, ...startSession }, steps: [change, last3], requests: all.slice(1) })).map((n) => `${n.stepId} ${n.key}`);
    };
    const id = 'i-0123456789abcdef0';
    const [held, onInstance] = [{ origin: { kind: 'assume-role' }, sessionName: 'session-s0' }, { origin: { kind: 'ec2-instance', instanceArn: `arn:aws:ec2:eu-west-1:${MEMBER}:instance/${id}` }, sessionName: id }];
    for (const begins of [null, held]) expect([apart(begins, at(12)), apart(begins, at(12, 1))]).toEqual([[], [`s3 ${now}`]]);
    expect([apart(onInstance, at(2400)), apart(onInstance, at(1), issued), apart(held, at(1), issued)]).toEqual([[], [], [`s3 ${issued}`]]);
    // The step that launches an instance gives credentials too.
    const launch = launches(ONE, TWO, THREE);
    const [last] = chain(TWO, [{ id: 's2', from: TWO, to: THREE, session: sessionIn(TWO, 's1').replace('session-s1', LAUNCHED_SESSION_NAME), ...says(issued, early) }])['requests'] as object[];
    const [first, ...rest] = launch['requests'] as [{ spec: object }, ...object[]];
    const launched = (value: string): string[] => contradictedDeclarations(PathSpec.parse({ ...launch, requests: [{ ...first, spec: { ...first.spec, declaredContext: says(now, value).context } }, ...rest.slice(0, -1), last] })).map((n) => n.key);
    expect([launched(late), launched(early)]).toEqual([[issued], []]);
  });

  it('comes with what two requests of one session say otherwise of its credentials, and names it once', () => {
    const [factor, issued] = ['aws:MultiFactorAuthPresent', 'aws:TokenIssueTime'];
    const [early, late] = ['2026-11-30T10:00:00Z', '2026-11-30T11:00:00Z'];
    /** The session of s1 makes s2 and s3, and `opens` is what s2 is. */
    const twice = (first: Partial<Assumption>, then: Partial<Assumption>, name = 'session-s1', opens = TWO): string[][] => {
      const spec = chain(BOB, [{ id: 's1', from: BOB, to: ONE }, { id: 's2', from: ONE, to: opens, session: sessionIn(ONE, 's1'), ...first }, { id: 's3', from: ONE, to: THREE, session: sessionIn(ONE, 's1'), ...then }]);
      const [s1, s2, s3] = spec['steps'] as [object, object, object];
      return contradictedDeclarations(PathSpec.parse({ ...spec, steps: [s1, { ...s2, sessionName: name }, s3] })).map((n) => [n.code, n.stepId, n.key]);
    };
    const wrong = (key: string): string[][] => [['contradicted-credentials', 's3', key]];
    expect([twice(says(issued, early), says(issued, late)), twice(says(issued, early), says(issued.toUpperCase(), late))]).toEqual([wrong(issued), wrong(issued.toUpperCase())]);
    expect([twice(says(factor, 'false'), says(factor, null)), twice(says(factor, null), says(factor, 'false'))]).toEqual([wrong(factor), wrong(factor)]);
    for (const [a, b] of [[says(issued, early), says(issued, early)], [says(issued, early), {}], [says(factor, 'false'), says(factor, 'false')], [says('aws:SourceIp', '203.0.113.7'), says('aws:SourceIp', '203.0.113.8')]] as const) expect([a, b, twice(a, b)]).toEqual([a, b, []]);
    // Said by a domain, or wrong by itself, it is named once.
    const domain = (values: readonly string[]): Partial<Assumption> => ({ domains: [{ key: factor, valued: 'single', absent: false, empty: false, values, assumptionId: 'no-endpoint' }] });
    expect(twice(says(factor, 'false'), says(factor, 'true'))).toEqual(wrong(factor));
    expect(twice(says(factor, 'false'), domain(['false']))).toEqual(wrong(factor));
    const issues: Partial<Assumption> = { domains: [{ key: issued, valued: 'single', absent: false, empty: false, values: [early, late], assumptionId: 'no-endpoint' }] };
    expect(twice(says(issued, early), issues)).toEqual(wrong(issued));
    // Of two contradictions both are named.
    const both = (time: string, value: string | null): Partial<Assumption> => ({ context: [...(says(issued, time).context ?? []), ...(says(factor, value).context ?? [])] });
    expect(twice(both(early, 'false'), both(late, null))).toEqual([...wrong(issued), ...wrong(factor)]);
    // One that is wrong by itself is compared too.
    expect(twice(says(factor, 'true'), says(factor, null))).toEqual([['contradicted-credentials', 's2', factor], ...wrong(factor)]);
    // Opened again under the same name, it is another session.
    expect(twice(says(factor, 'false'), says(factor, null), 'session-s1', ONE)).toEqual([]);
    // Those of two sessions may differ, and so may those that the path does not know.
    expect(steps({}, says(factor, 'false'), says(factor, null))).toEqual([]);
    const elsewhere = { session: sessionIn(ONE, 'elsewhere') };
    expect(twice({ ...elsewhere, ...says(issued, early) }, { ...elsewhere, ...says(issued, late) })).toEqual([]);
  });

  it('comes with a session policy that is not that of the session', () => {
    const [none, declared, unknown] = [{ state: 'none', assumptionId: 'no-session-policy' }, { state: 'declared', document: { raw: { kind: 'raw', sha256: 'e'.repeat(64), size: 2 }, canonical: { kind: 'canonical', sha256: 'e'.repeat(64), size: 2 } }, assumptionId: 'no-session-policy' }, { state: 'unknown' }];
    const spec = chain(BOB, [{ id: 's1', from: BOB, to: ONE }, { id: 's2', from: ONE, to: TWO, session: sessionIn(ONE, 's1') }]);
    const [[s1, s2], [r1, r2]] = [spec['steps'] as [object, object], spec['requests'] as [object, { spec: object }]];
    const said = (sessionPolicy: object): object => ({ ...r2, spec: { ...r2.spec, sessionPolicy } });
    const notices = (over: object): string[][] => contradictedDeclarations(PathSpec.parse({ ...spec, ...over })).map((n) => [n.code, n.stepId, n.key]);
    const wrong = [['contradicted-credentials', 's2', 'sessionPolicy']];
    const opens = (policy: boolean) => (x: object): string[][] => notices({ steps: [{ ...s1, sessionPolicy: policy }, s2], requests: [r1, said(x)] });
    const begins = (policy: boolean) => (x: object): string[][] => notices({ start: ONE, startSession: { origin: { kind: 'assume-role' }, sessionName: 'session-s1', sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: policy }, steps: [s2], requests: [said(x)] });
    for (const of of [opens, begins]) {
      expect([none, declared, unknown].map(of(true))).toEqual([wrong, [], []]);
      expect([none, declared, unknown].map(of(false))).toEqual([[], wrong, []]);
    }
    // Whether it goes on to the session that this one opens, AWS does not say; one of its own is known.
    const chained = (policies: readonly [boolean, boolean], x: object, by = sessionIn(ONE, 's1')): string[] => {
      const three = chain(BOB, [{ id: 's1', from: BOB, to: ONE }, { id: 's2', from: ONE, to: TWO, session: by }, { id: 's3', from: TWO, to: THREE, session: sessionIn(TWO, 's2') }]);
      const [requests, [a, b, c]] = [three['requests'] as { spec: object }[], three['steps'] as [object, object, object]];
      return contradictedDeclarations(PathSpec.parse({ ...three, steps: [{ ...a, sessionPolicy: policies[0] }, { ...b, sessionPolicy: policies[1] }, c], requests: requests.map((r, i) => ({ ...r, spec: { ...r.spec, ...(i === 0 ? {} : { sessionPolicy: i === 1 ? unknown : x }) } })) })).map((n) => `${n.stepId} ${n.key}`);
    };
    const third = ['s3 sessionPolicy'];
    expect([chained([true, false], none), chained([true, false], declared), chained([true, true], none), chained([false, false], declared), chained([false, true], declared)]).toEqual([[], [], third, third, []]);
    expect([chained([false, false], declared, sessionIn(ONE, 'elsewhere')), chained([false, true], none, sessionIn(ONE, 'elsewhere'))]).toEqual([[], third]);
    // An instance has none.
    const launch = launches(ONE, TWO, THREE);
    const [last] = chain(TWO, [{ id: 's2', from: TWO, to: THREE, session: sessionIn(TWO, 's1').replace('session-s1', LAUNCHED_SESSION_NAME) }])['requests'] as [{ spec: object }];
    const launched = (sessionPolicy: object): string[] => contradictedDeclarations(PathSpec.parse({ ...launch, requests: [...(launch['requests'] as object[]).slice(0, -1), { ...last, spec: { ...last.spec, sessionPolicy } }] })).map((n) => n.key);
    expect([launched(none), launched(declared)]).toEqual([[], ['sessionPolicy']]);
  });

  it('comes with a region that the candidate does not name', () => {
    const key = 'aws:RequestedRegion';
    const domain = (values: readonly string[]): Partial<Assumption> => ({ domains: [{ key, valued: 'single', absent: false, empty: false, values, assumptionId: 'no-endpoint' }] });
    const named = (over: Partial<Assumption>): string[][] => {
      const spec = chain(BOB, [{ id: 's1', from: BOB, to: ONE, ...over }]);
      const candidate = spec['candidate'] as { domain: object };
      return contradictedDeclarations(PathSpec.parse({ ...spec, candidate: { ...candidate, domain: { ...candidate.domain, regions: ['eu-west-1', 'us-east-1'] } } })).map((n) => [n.code, n.stepId, n.key]);
    };
    for (const right of [says(key, 'eu-west-1'), says(key, null), domain(['eu-west-1', 'us-east-1']), says('aws:SourceIp', 'sa-east-1')]) expect([right, named(right)]).toEqual([right, []]);
    for (const wrong of [says(key, 'sa-east-1'), says(key, ['eu-west-1', 'sa-east-1']), domain(['eu-west-1', 'sa-east-1'])]) expect([wrong, named(wrong)]).toEqual([wrong, [['contradicted-region', 's1', key]]]);
    expect(named(says('AWS:requestedregion', 'sa-east-1'))).toEqual([['contradicted-region', 's1', 'AWS:requestedregion']]);
  });

  it('does not need every request, nor one that can be read', () => {
    const spec = chain(BOB, [{ id: 's1', from: BOB, to: ONE, ...ALICE }, { id: 's2', from: ONE, to: TWO, session: sessionIn(ONE, 's1'), ...says('sts:SourceIdentity', 'mallory') }]);
    const [first, second] = spec['requests'] as [object, object];
    const of = (requests: readonly object[]): number => contradictedDeclarations(PathSpec.parse({ ...spec, requests })).length;
    expect([of([first, second]), of([second]), of([first]), of([{ ...first, spec: {} }, second])]).toEqual([1, 1, 0, 1]);
  });

  it('is read in what a step asks beside its action, and in the session that a path begins in or an instance has', () => {
    const [profile, launched] = [`arn:aws:iam::${MEMBER}:instance-profile/one`, sessionIn(ONE, 's1').replace('session-s1', LAUNCHED_SESSION_NAME)];
    const spec = chain(BOB, [{ id: 's1', from: BOB, to: ONE, ...ALICE, beside: true, ...says('sts:SourceIdentity', 'mallory') }, { id: 's2', from: ONE, to: TWO, session: launched, ...says('aws:SourceIdentity', 'alice') }]);
    const notices = (over: object): string[] => contradictedDeclarations(PathSpec.parse({ ...spec, ...over })).map((n) => `${n.stepId} ${n.key}`);
    expect(notices({})).toEqual(['s1 sts:SourceIdentity', 's1.set-source-identity sts:SourceIdentity']);
    const resources = ['image/ami-1', 'instance/*', 'volume/*', 'subnet/subnet-1', 'security-group/sg-1', 'network-interface/*'].map((r) => `arn:aws:ec2:eu-west-1:${r.startsWith('image/') ? '' : MEMBER}:${r}`);
    const [, second] = spec['steps'] as [object, object];
    const launch = { kind: 'launch-instance', stepId: 's1', roleArn: ONE, instanceProfile: { arn: profile, assumptionId: 'holds' }, resources };
    expect(notices({ steps: [launch, second] })).toEqual(['s2 aws:SourceIdentity']);
    const delivered = (key: string): object => ({ steps: [launch, second], requests: chain(BOB, [{ id: 's1', from: BOB, to: ONE }, { id: 's2', from: ONE, to: TWO, session: launched, ...says(key, '2.0') }])['requests'] });
    expect([notices(delivered('ec2:RoleDelivery')), notices(delivered('aws:FederatedProvider'))]).toEqual([[], ['s2 aws:FederatedProvider']]);
    // The instance does not get the source identity of the session that launches it.
    const [first, then] = spec['requests'] as [{ spec: object }, object, object];
    const byAlice = { ...first, spec: { ...first.spec, principalArn: sessionIn(TWO, 's0'), declaredContext: [] } };
    expect(notices({ start: TWO, startSession: { origin: { kind: 'assume-role' }, sessionName: 'session-s0', sourceIdentity: 'alice', transitiveTagKeys: [], sessionPolicy: false }, steps: [launch, second], requests: [byAlice, (spec['requests'] as object[])[2] ?? then] })).toEqual(['s2 aws:SourceIdentity']);
    const begins = (sourceIdentity: string | null): object => ({ start: ONE, startSession: { origin: { kind: 'assume-role' }, sessionName: LAUNCHED_SESSION_NAME, sourceIdentity, transitiveTagKeys: [], sessionPolicy: false }, steps: [second] });
    expect([notices(begins('alice')), notices(begins('mallory')), notices(begins(null))]).toEqual([[], ['s2 aws:SourceIdentity'], ['s2 aws:SourceIdentity']]);
    // A step whose id only looks like a part of another is a step.
    const named = chain(BOB, [{ id: 's1', from: BOB, to: ONE, ...ALICE }, { id: 's1.x', from: ONE, to: TWO, session: sessionIn(ONE, 's1'), sourceIdentity: 'bob', ...says('sts:SourceIdentity', 'bob') }]);
    expect(contradictedDeclarations(PathSpec.parse(named))).toEqual([]);
  });
});
