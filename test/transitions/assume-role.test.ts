// SPDX-License-Identifier: AGPL-3.0-or-later
/** M3 AssumeRole model (shared TCB): request preconditions, session window, abstract effect. */
import { describe, expect, it } from 'vitest';
import { PATH_STATE_SCHEMA, type PathState, type SessionDescriptor } from '../../src/domain/index.js';
import { applyAssumeRoleEffect, checkAssumeRoleRequest, checkSessionWindow, instantPlus, sessionArnOf } from '../../src/transitions/index.js';

const p = (name: string, value: string) => ({ name, value });
const status = (params: { name: string; value: string }[], chained = true) => Object.fromEntries(checkAssumeRoleRequest(params, chained).preconditions.map((r) => [r.preconditionId, r.status]));

describe('fixed request preconditions (STS-AR)', () => {
  it('accepts a modelled request within the documented bounds', () => {
    const c = checkAssumeRoleRequest([p('RoleSessionName', 't1-target-session'), p('DurationSeconds', '900')], true);
    expect(c.preconditions.every((r) => r.status === 'satisfied')).toBe(true);
    expect(c).toMatchObject({ sessionName: 't1-target-session', durationSeconds: 900, invalid: [], unsupported: [] });
  });

  it('separates invalid (not a parameter), unsupported (not modelled) and out-of-domain values', () => {
    expect(checkAssumeRoleRequest([p('Foo', 'x'), p('RoleSessionName', 'ab'), p('DurationSeconds', '900')], true).invalid).toEqual(['Foo']);
    expect(status([p('ExternalId', 'x'), p('RoleSessionName', 'ab'), p('DurationSeconds', '900')])['operation:parameters-modelled']).toBe('unknown');
    expect(status([p('RoleSessionName', 'a'), p('DurationSeconds', '900')])['operation:role-session-name']).toBe('not-satisfied');
    expect(status([p('RoleSessionName', 'bad name'), p('DurationSeconds', '900')])['operation:role-session-name']).toBe('not-satisfied');
    expect(status([p('RoleSessionName', 'x'.repeat(65)), p('DurationSeconds', '900')])['operation:role-session-name']).toBe('not-satisfied');
    expect(status([p('DurationSeconds', '900')])['operation:role-session-name']).toBe('not-satisfied');
  });

  it('applies the documented duration bounds and the role chaining limit', () => {
    expect(status([p('RoleSessionName', 'ab'), p('DurationSeconds', '899')])['operation:duration-seconds']).toBe('not-satisfied');
    expect(status([p('RoleSessionName', 'ab'), p('DurationSeconds', '3600')])['operation:duration-seconds']).toBe('satisfied');
    expect(status([p('RoleSessionName', 'ab'), p('DurationSeconds', '3601')])['operation:duration-seconds']).toBe('not-satisfied');
    // Not chained: above the one-hour floor depends on the role's MaxSessionDuration, which is not evidenced.
    expect(status([p('RoleSessionName', 'ab'), p('DurationSeconds', '7200')], false)['operation:duration-seconds']).toBe('unknown');
    expect(status([p('RoleSessionName', 'ab'), p('DurationSeconds', '43201')], false)['operation:duration-seconds']).toBe('not-satisfied');
    expect(status([p('RoleSessionName', 'ab'), p('DurationSeconds', '9e2')])['operation:duration-seconds']).toBe('not-satisfied');
  });
});

describe('session window', () => {
  const asOf = '2026-12-01T00:00:00Z';
  it('requires a bounded window containing the analysis time', () => {
    expect(checkSessionWindow({ issuedAt: '2026-11-30T23:30:00Z', expiresAt: '2026-12-01T00:30:00Z' }, asOf).status).toBe('satisfied');
    expect(checkSessionWindow({ issuedAt: '2026-11-30T23:30:00Z', expiresAt: '2026-12-01T00:00:00Z' }, asOf).status).toBe('not-satisfied');
    expect(checkSessionWindow({ issuedAt: '2026-12-01T00:00:00Z', expiresAt: '2026-12-01T00:10:00Z' }, asOf).status).toBe('not-satisfied');
    expect(checkSessionWindow({ issuedAt: '2026-11-30T00:00:00Z', expiresAt: '2026-12-01T12:00:01Z' }, asOf).status).toBe('not-satisfied');
  });
});

describe('abstract effect', () => {
  const s0: SessionDescriptor = {
    sessionRef: 'S0',
    kind: 'role-session',
    principalArn: 'arn:aws:sts::111111111111:assumed-role/t1-caller/t1-initial',
    roleArn: 'arn:aws:iam::111111111111:role/t1-caller',
    accountId: '111111111111',
    roleIdentity: 'role-identity-caller',
    roleUniqueId: 'AROAT1CALLER00000001',
    sessionName: 't1-initial',
    validity: { issuedAt: '2026-11-30T23:30:00Z', expiresAt: '2026-12-01T00:30:00Z' },
    sessionPolicy: 'none',
    sessionTags: 'none',
    sourceIdentity: 'none',
    chained: false,
    origin: { kind: 'declared-initial', possessionAssumption: 'A-POSSESSION', attributesAssumption: 'A-S0-ATTRIBUTES', evidence: ['session-initial'] },
  };
  const from: PathState = { schema: PATH_STATE_SCHEMA, stateId: 's0', step: 0, snapshot: { kind: 'canonical', sha256: 'a'.repeat(64), size: 1 }, analysisAsOf: '2026-12-01T00:00:00Z', sessions: [s0], assumptions: ['A-POSSESSION'] };
  it('adds a chained session of the target incarnation, keeps s0 and the snapshot, and is deterministic', () => {
    const input = { from, actor: s0, target: { roleArn: 'arn:aws:iam::111111111111:role/t1-target', accountId: '111111111111', roleIdentity: 'role-identity-target', roleUniqueId: 'AROAT1TARGET00000001' }, sessionName: 'x1', durationSeconds: 900, partition: 'aws', sessionRef: 'S1', stateId: 's1' };
    const s1 = applyAssumeRoleEffect(input);
    expect(s1.step).toBe(1);
    expect(s1.snapshot).toEqual(from.snapshot);
    expect(s1.sessions[0]).toEqual(s0);
    expect(s1.sessions[1]).toMatchObject({ sessionRef: 'S1', principalArn: sessionArnOf('aws', '111111111111', input.target.roleArn, 'x1'), roleUniqueId: 'AROAT1TARGET00000001', chained: true, validity: { issuedAt: '2026-12-01T00:00:00Z', expiresAt: instantPlus('2026-12-01T00:00:00Z', 900) } });
    expect(applyAssumeRoleEffect(input)).toEqual(s1);
    expect(from.sessions).toHaveLength(1);
  });
});
