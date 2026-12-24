// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What has to hold for the request of a step of a supplied history, as a view
 * of its classification shows it.
 *
 * Nothing is known of a claim that was not verified. A classification exists
 * only for a request that is the act of its step, made by the principal that
 * the step before it left. Whether a call succeeds is never known here, nor
 * that an instance profile holds the role, which the path declares.
 */
import type { HistoryStepRecord, RequestClassification, ViewTransition } from '../domain/index.js';

type Precondition = ViewTransition['preconditions'][number];

/** `step` is undefined for a permission that a step needs beside its action. */
export function preconditionsOf(step: Pick<HistoryStepRecord, 'kind'> & { readonly undischarged?: readonly string[] } | undefined, classified: RequestClassification['engineStatus'] | null, verified: boolean): Precondition[] {
  const when = (holds: boolean): Precondition['status'] => (verified && holds ? 'satisfied' : 'unknown');
  const state = (id: string, status: Precondition['status']): Precondition => ({ id, kind: 'state', status });
  const authorized: Precondition = { id: 'authorization', kind: 'iam-decision', status: verified && classified === 'denied-in-every-region' ? 'not-satisfied' : when(classified === 'allowed-in-every-region') };
  if (step === undefined) return [authorized];
  const launch = step.kind === 'launch-instance';
  const open = step.undischarged ?? ['call-succeeds'];
  return [
    state('request-is-of-the-principal-of-the-step', when(classified !== null)),
    ...(launch || step.kind === 'assume-role' ? [state('role-exists', when(true))] : []),
    ...(launch ? [state('service-can-assume-the-role', when(classified !== null)), state('instance-profile-holds-the-role', 'unknown')] : []),
    authorized,
    ...open.filter((id) => id !== 'authorization').map((id): Precondition => ({ id, kind: 'operation', status: 'unknown' })),
  ];
}
