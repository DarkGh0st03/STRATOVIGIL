// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { preconditionsOf } from '../../src/application/step-preconditions.js';

const [ALLOWED, DENIED, DEPENDS] = ['allowed-in-every-region', 'denied-in-every-region', 'depends-on-context'] as const;
const shown = (...p: Parameters<typeof preconditionsOf>): Record<string, string> => Object.fromEntries(preconditionsOf(...p).map((c) => [`${c.kind}:${c.id}`, c.status]));
const [OWN, ROLE, SERVICE, PROFILE, IAM, CALL] = ['state:request-is-of-the-principal-of-the-step', 'state:role-exists', 'state:service-can-assume-the-role', 'state:instance-profile-holds-the-role', 'iam-decision:authorization', 'operation:call-succeeds'] as const;

describe('the preconditions of a step', () => {
  it('are those of its kind', () => {
    expect(shown({ kind: 'assume-role' }, ALLOWED, true)).toEqual({ [OWN]: 'satisfied', [ROLE]: 'satisfied', [IAM]: 'satisfied', [CALL]: 'unknown' });
    expect(shown({ kind: 'launch-instance' }, ALLOWED, true)).toEqual({ [OWN]: 'satisfied', [ROLE]: 'satisfied', [SERVICE]: 'satisfied', [PROFILE]: 'unknown', [IAM]: 'satisfied', [CALL]: 'unknown' });
    expect(shown({ kind: 'read-object' }, ALLOWED, true)).toEqual({ [OWN]: 'satisfied', [IAM]: 'satisfied', [CALL]: 'unknown' });
    expect(preconditionsOf({ kind: 'operation', undischarged: ['authorization', 'call-succeeds', 'visibility'] }, ALLOWED, true).map((c) => [c.id, c.status])).toEqual([['request-is-of-the-principal-of-the-step', 'satisfied'], ['authorization', 'satisfied'], ['call-succeeds', 'unknown'], ['visibility', 'unknown']]);
    expect(shown(undefined, ALLOWED, true)).toEqual({ [IAM]: 'satisfied' });
  });

  it('say what the classification says of the request', () => {
    expect(shown({ kind: 'read-object' }, DENIED, true)).toEqual({ [OWN]: 'satisfied', [IAM]: 'not-satisfied', [CALL]: 'unknown' });
    expect(shown({ kind: 'read-object' }, DEPENDS, true)).toEqual({ [OWN]: 'satisfied', [IAM]: 'unknown', [CALL]: 'unknown' });
    // Without one the request may be of another principal, or of no step at all.
    expect(shown({ kind: 'launch-instance' }, null, true)).toEqual({ [OWN]: 'unknown', [ROLE]: 'satisfied', [SERVICE]: 'unknown', [PROFILE]: 'unknown', [IAM]: 'unknown', [CALL]: 'unknown' });
  });

  it('are not known of a claim that was not verified', () => {
    for (const kind of ['assume-role', 'launch-instance', 'read-object'] as const) for (const status of [ALLOWED, DENIED, DEPENDS, null]) expect(new Set(Object.values(shown({ kind }, status, false)))).toEqual(new Set(['unknown']));
    expect(shown(undefined, DENIED, false)).toEqual({ [IAM]: 'unknown' });
  });
});
