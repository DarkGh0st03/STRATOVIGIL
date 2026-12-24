// SPDX-License-Identifier: AGPL-3.0-or-later
/** Synthetic paths of several role assumptions as their caller writes them, for the comparison of the product with its baseline. */
import { LONG_TERM_CAPABILITY, PATH_SPEC_SCHEMA, REQUEST_SPEC_SCHEMA } from '../../src/domain/index.js';
import type { Json } from '../application/classify-world.js';
import { MEMBER } from '../validation/world.js';

/** One role assumption, with the session that asks when it is one, and what the call and the request carry. */
export interface Assumption {
  readonly id: string;
  readonly from: string;
  readonly to: string;
  readonly session?: string;
  readonly sourceIdentity?: string;
  readonly sessionTags?: readonly string[];
  readonly transitiveTagKeys?: readonly string[];
  /** With a request for the permission to set the source identity, which the action does not give. */
  readonly beside?: boolean;
  readonly context?: readonly Json[];
  readonly domains?: readonly Json[];
}
export const principal = (arn: string): Json => ({ kind: 'principal', arn });
/** The ARN of the session that the step `id` opens in a role. */
export const sessionIn = (role: string, id: string): string => `arn:aws:sts::${MEMBER}:assumed-role/${role.slice(role.lastIndexOf('/') + 1)}/session-${id}`;

export function chain(start: string, moves: readonly Assumption[]): Json {
  const goal = moves.at(-1)?.to ?? '';
  return {
    schema: PATH_SPEC_SCHEMA,
    historyId: 'h-1',
    candidate: {
      candidateId: 'declared-1',
      initialState: { foothold: principal(start), capabilities: [LONG_TERM_CAPABILITY], abstractState: [] },
      goal: { kind: 'action-on-resource', action: 'sts:AssumeRole', resource: principal(goal) },
      transitions: moves.map((m, i) => ({
        step: i + 1,
        family: 'assume-role',
        actor: principal(m.from),
        target: principal(m.to),
        parameters: [{ name: 'RoleSessionName', value: `session-${m.id}` }, ...(m.sourceIdentity === undefined ? [] : [{ name: 'SourceIdentity', value: m.sourceIdentity }])],
      })),
      controlledParameters: [],
      assumptions: [{ assumptionId: 'no-endpoint', statement: 'nothing else is on the network' }, { assumptionId: 'no-session-policy', statement: 'declared by the test' }],
      domain: { accountIds: [MEMBER], regions: [], services: ['sts'] },
      bounds: { maxSteps: 8, maxBranches: 1, maxEvaluations: 64 },
    },
    start,
    steps: moves.map((m) => ({ kind: 'assume-role', stepId: m.id, roleArn: m.to, sessionName: `session-${m.id}`, sourceIdentity: m.sourceIdentity ?? null, sessionTags: m.sessionTags ?? [], transitiveTagKeys: m.transitiveTagKeys ?? [], sessionPolicy: false })),
    requests: moves.flatMap((m) => (m.beside === true ? ['', '.set-source-identity'] : ['']).map((part) => ({
      stepId: `${m.id}${part}`,
      spec: {
        schema: REQUEST_SPEC_SCHEMA,
        requestId: `req-${m.id}${part}`,
        principalArn: m.session ?? m.from,
        action: part === '' ? 'sts:AssumeRole' : 'sts:SetSourceIdentity',
        resourceArn: m.to,
        resourceAccountId: MEMBER,
        sessionPolicy: m.session === undefined ? { state: 'unknown' } : { state: 'none', assumptionId: 'no-session-policy' },
        network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' },
        declaredContext: m.context ?? [],
      },
      domains: m.domains ?? [],
    }))),
  };
}

/** The same path, whose last caller then reads an object. The candidate says who owns it, and that no KMS key encrypts it or which one does. */
export function thenReads(spec: Json, objectArn: string, over: { readonly from: string; readonly session: string; readonly keyArn?: string }): Json {
  const candidate = spec['candidate'] as Json;
  const [transitions, requests] = [candidate['transitions'] as Json[], spec['requests'] as { spec: Json }[]];
  const object = { kind: 'resource', arn: objectArn };
  const asked = { ...requests[0]?.spec, principalArn: over.session, sessionPolicy: { state: 'none', assumptionId: 'no-session-policy' } };
  return {
    ...spec,
    candidate: {
      ...candidate,
      goal: { kind: 'action-on-resource', action: 's3:GetObject', resource: object },
      transitions: [...transitions, { step: transitions.length + 1, family: 's3-get-object', actor: principal(over.from), target: object, parameters: over.keyArn === undefined ? [] : [{ name: 'KmsKeyArn', value: over.keyArn }] }],
      assumptions: [...(candidate['assumptions'] as Json[]), { assumptionId: 'owned', statement: 'no ACLs' }, { assumptionId: 'no-kms-key', statement: 'no key of KMS' }, { assumptionId: 'the-key', statement: 'the key of the object, without grants, that Amazon S3 uses for the caller' }],
      domain: { ...(candidate['domain'] as Json), services: ['sts', 's3', 'kms'], regions: ['eu-west-1'] },
    },
    steps: [...(spec['steps'] as Json[]), { kind: 'read-object', stepId: 'r1', objectArn, encryption: over.keyArn === undefined ? { state: 'without-kms', assumptionId: 'no-kms-key' } : { state: 'kms', keyArn: over.keyArn, assumptionId: 'the-key' } }],
    requests: [
      ...requests,
      { stepId: 'r1', spec: { ...asked, requestId: 'req-r1', action: 's3:GetObject', resourceArn: objectArn, objectOwner: { state: 'bucket-owner-enforced', assumptionId: 'owned' } }, domains: [] },
      ...(over.keyArn === undefined ? [] : [{ stepId: 'r1.decrypt', spec: { ...asked, requestId: 'req-r1.decrypt', action: 'kms:Decrypt', resourceArn: over.keyArn, network: { state: 'by-amazon-s3', assumptionId: 'the-key' }, keyGrants: { state: 'none', assumptionId: 'the-key' } }, domains: [] }]),
    ],
  };
}
