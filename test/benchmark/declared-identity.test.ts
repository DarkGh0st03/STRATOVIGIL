// SPDX-License-Identifier: AGPL-3.0-or-later
/** What `check` tells the author of a scenario about a declared source identity (M7b). Invented paths. */
import { describe, expect, it } from 'vitest';
import { contradictedIdentities } from '../../src/benchmark/index.js';
import { PathSpec } from '../../src/domain/index.js';
import { MEMBER } from '../validation/world.js';
import { BOB } from '../verification/group-request-world.js';
import { chain, sessionIn, type Assumption } from './path-world.js';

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

  it('does not need every request, nor one that can be read', () => {
    const spec = chain(BOB, [{ id: 's1', from: BOB, to: ONE, ...ALICE }, { id: 's2', from: ONE, to: TWO, session: sessionIn(ONE, 's1'), ...says('sts:SourceIdentity', 'mallory') }]);
    const [first, second] = spec['requests'] as [object, object];
    const of = (requests: readonly object[]): number => contradictedIdentities(PathSpec.parse({ ...spec, requests })).length;
    expect([of([first, second]), of([second]), of([first]), of([{ ...first, spec: {} }, second])]).toEqual([1, 1, 0, 1]);
  });
});
