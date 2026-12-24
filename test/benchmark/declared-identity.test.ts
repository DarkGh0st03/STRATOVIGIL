// SPDX-License-Identifier: AGPL-3.0-or-later
/** What `check` tells the author of a scenario about a declared source identity (M7b). Invented paths. */
import { describe, expect, it } from 'vitest';
import { contradictedIdentities } from '../../src/benchmark/index.js';
import { LAUNCHED_SESSION_NAME, PathSpec } from '../../src/domain/index.js';
import { MEMBER } from '../validation/world.js';
import { BOB } from '../verification/group-request-world.js';
import { chain, launches, sessionIn, type Assumption } from './path-world.js';

const [ONE, TWO, THREE] = ['team/one', 'two', 'three'].map((n) => `arn:aws:iam::${MEMBER}:role/${n}`) as [string, string, string];
const says = (key: string, value: string | readonly string[] | null): Partial<Assumption> => ({ context: [{ key, value: value === null ? { state: 'known-absent' } : { state: 'present', value }, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } }] });
const varies = (key: string): Partial<Assumption> => ({ domains: [{ key, valued: 'single', absent: true, empty: false, values: ['a', 'b'], assumptionId: 'no-endpoint' }] });
const steps = (first: Partial<Assumption>, second: Partial<Assumption> = {}, third: Partial<Assumption> = {}): string[] =>
  contradictedIdentities(PathSpec.parse(chain(BOB, [{ id: 's1', from: BOB, to: ONE, ...first }, { id: 's2', from: ONE, to: TWO, session: sessionIn(ONE, 's1'), ...second }, { id: 's3', from: TWO, to: THREE, session: sessionIn(TWO, 's2'), ...third }]))).map((n) => `${n.stepId} ${n.key}`);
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
    const environment = (key: string): Partial<Assumption> => ({ context: [{ key, value: { state: 'known-absent' }, justification: { kind: 'environment', variable: 'identity', scope: 'per-request' } }] });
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
      return contradictedIdentities(PathSpec.parse({ ...spec, startSession: { origin, sessionName, sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false } })).map((n) => n.key);
    };
    const [onInstance, assumed] = [start({ kind: 'ec2-instance', instanceArn: `arn:aws:ec2:eu-west-1:${MEMBER}:instance/${id}` }, id), start({ kind: 'assume-role' }, 'session-s0')];
    // The instance is another one than the one the path says.
    expect([federated, delivery, instance].map((key) => [onInstance(key), assumed(key)])).toEqual([[[federated], [federated]], [[], [delivery]], [[instance], [instance]]]);
  });

  it('comes with what the credentials of an instance cannot have, where the path says the instance and where a step launches it', () => {
    const [delivery, vpc, instance, factor, age] = ['ec2:RoleDelivery', 'aws:Ec2InstanceSourceVpc', 'ec2:SourceInstanceARN', 'aws:MultiFactorAuthPresent', 'aws:MultiFactorAuthAge'];
    const id = 'i-0123456789abcdef0';
    const arn = `arn:aws:ec2:eu-west-1:${MEMBER}:instance/${id}`;
    const environment = (key: string): Partial<Assumption> => ({ context: [{ key, value: { state: 'known-absent' }, justification: { kind: 'environment', variable: 'v', scope: 'per-request' } }] });
    const domain = (key: string, values: readonly string[], absent = false): Partial<Assumption> => ({ domains: [{ key, valued: 'single', absent, empty: false, values, assumptionId: 'no-endpoint' }] });
    const begins = (over: Partial<Assumption>): string[] => {
      const spec = chain(ONE, [{ id: 's1', from: ONE, to: TWO, session: sessionIn(ONE, 's1').replace('session-s1', id), ...over }]);
      return contradictedIdentities(PathSpec.parse({ ...spec, startSession: { origin: { kind: 'ec2-instance', instanceArn: arn }, sessionName: id, sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false } })).map((n) => n.key);
    };
    const launched = (over: Partial<Assumption>): string[] => {
      const spec = launches(ONE, TWO, THREE);
      const [last] = chain(TWO, [{ id: 's2', from: TWO, to: THREE, session: sessionIn(TWO, 's1').replace('session-s1', LAUNCHED_SESSION_NAME), ...over }])['requests'] as object[];
      return contradictedIdentities(PathSpec.parse({ ...spec, requests: [...(spec['requests'] as object[]).slice(0, -1), last] })).map((n) => n.key);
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

  it('does not need every request, nor one that can be read', () => {
    const spec = chain(BOB, [{ id: 's1', from: BOB, to: ONE, ...ALICE }, { id: 's2', from: ONE, to: TWO, session: sessionIn(ONE, 's1'), ...says('sts:SourceIdentity', 'mallory') }]);
    const [first, second] = spec['requests'] as [object, object];
    const of = (requests: readonly object[]): number => contradictedIdentities(PathSpec.parse({ ...spec, requests })).length;
    expect([of([first, second]), of([second]), of([first]), of([{ ...first, spec: {} }, second])]).toEqual([1, 1, 0, 1]);
  });

  it('is read in what a step asks beside its action, and in the session that a path begins in or an instance has', () => {
    const [profile, launched] = [`arn:aws:iam::${MEMBER}:instance-profile/one`, sessionIn(ONE, 's1').replace('session-s1', LAUNCHED_SESSION_NAME)];
    const spec = chain(BOB, [{ id: 's1', from: BOB, to: ONE, ...ALICE, beside: true, ...says('sts:SourceIdentity', 'mallory') }, { id: 's2', from: ONE, to: TWO, session: launched, ...says('aws:SourceIdentity', 'alice') }]);
    const notices = (over: object): string[] => contradictedIdentities(PathSpec.parse({ ...spec, ...over })).map((n) => `${n.stepId} ${n.key}`);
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
    expect(contradictedIdentities(PathSpec.parse(named))).toEqual([]);
  });
});
