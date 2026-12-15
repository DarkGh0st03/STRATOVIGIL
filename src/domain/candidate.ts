// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * CandidatePath declaration (FR36) and its structural record (M1c).
 *
 * A candidate is input to be analysed, never a finding. M1 checks structure
 * only: shape, references, ordering, parameters, domain, bounds. It does not
 * discover paths, call an evaluator, compose, or verify, and it never labels a
 * candidate REJECTED or VALIDATED.
 */
import { z } from 'zod';
import { CanonicalRef, RawRef } from './refs.js';
import { IdentityExistence } from './snapshot.js';
import { AccountId, Arn, LocalId, NameValue, Region } from './primitives.js';

export const CANDIDATE_SET_SCHEMA = 'stratovigil.candidate-set/v0.1';
export const CANDIDATE_RECORDS_SCHEMA = 'stratovigil.candidate-records/v0.2';

/** The six FR37 families of the v0.1 perimeter. M1 has no catalog: none is evaluated. */
export const FR37_FAMILIES = Object.freeze([
  'assume-role',
  'pass-role-run-instances',
  'instance-credentials',
  's3-get-object',
  'modify-iam-policy',
  'remove-permissions-boundary',
] as const);

export const FamilyId = z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/);

export const EntityRef = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('principal'), arn: Arn }),
  z.strictObject({ kind: z.literal('resource'), arn: Arn }),
  z.strictObject({ kind: z.literal('managed-policy'), arn: Arn }),
  z.strictObject({ kind: z.literal('account'), accountId: AccountId }),
]);

export const Transition = z.strictObject({
  step: z.number().int().min(1).max(1000),
  family: FamilyId,
  actor: EntityRef,
  target: EntityRef,
  parameters: z.array(NameValue).max(64),
});

export const CandidatePath = z.strictObject({
  candidateId: LocalId,
  initialState: z.strictObject({
    foothold: EntityRef,
    capabilities: z.array(z.string().min(1).max(256)).max(256),
    abstractState: z.array(NameValue).max(256),
  }),
  goal: z.strictObject({ kind: z.literal('action-on-resource'), action: z.string().regex(/^[a-z0-9-]{2,64}:[A-Za-z0-9*]{1,128}$/), resource: EntityRef }),
  transitions: z.array(Transition).min(1).max(1000),
  controlledParameters: z.array(z.strictObject({ name: z.string().min(1).max(256), domain: z.array(z.string().max(1024)).min(1).max(1024) })).max(64),
  assumptions: z.array(z.strictObject({ assumptionId: LocalId, statement: z.string().min(1).max(2048) })).max(256),
  domain: z.strictObject({ accountIds: z.array(AccountId).min(1).max(1000), regions: z.array(Region).max(64), services: z.array(z.string().regex(/^[a-z0-9-]{2,64}$/)).max(256) }),
  bounds: z.strictObject({ maxSteps: z.number().int().min(1).max(1000), maxBranches: z.number().int().min(1).max(1_000_000), maxEvaluations: z.number().int().min(1).max(10_000_000) }),
});

/** The candidate file: each candidate is validated on its own, so one malformed entry hides no other. */
export const CandidateSet = z.strictObject({
  schema: z.literal(CANDIDATE_SET_SCHEMA),
  origin: z.literal('synthetic'),
  producer: z.string().min(1).max(128),
  candidates: z.array(z.unknown()).max(10_000),
});

export const StructuralIssue = z.strictObject({ code: z.string(), message: z.string(), path: z.string() });

export const ReferenceRecord = z.strictObject({
  path: z.string(),
  alias: z.string(),
  resolution: z.enum(['resolved', 'unresolved', 'ambiguous', 'conflict', 'recreated', 'absent']),
  /** Identified (possibly historical) identity; null when unresolved, ambiguous or in conflict. */
  identity: z.union([z.string(), z.null()]),
  /** Existence of the identified identity at the analysis time (M1-R1). */
  existence: z.union([IdentityExistence, z.literal('unresolved')]),
});

export const CandidateRecord = z.strictObject({
  index: z.number().int().min(0),
  candidateId: z.union([z.string(), z.null()]),
  /**
   * `input-error`: malformed (structured error, not REJECTED).
   * `well-formed`: structure valid; semantics not evaluated in M1.
   */
  structure: z.enum(['input-error', 'well-formed']),
  issues: z.array(StructuralIssue),
  references: z.array(ReferenceRecord),
  transitions: z.array(z.strictObject({ step: z.number().int(), family: z.string(), status: z.enum(['not-evaluated', 'unsupported']), blocker: z.string() })),
  /** Always UNKNOWN or INPUT_ERROR in M1: there is no semantic engine. */
  outcome: z.enum(['INPUT_ERROR', 'UNKNOWN']),
  blockers: z.array(z.string()),
  canonical: z.union([CanonicalRef, z.null()]),
});

export const CandidateRecords = z.strictObject({
  schema: z.literal(CANDIDATE_RECORDS_SCHEMA),
  candidateSetRaw: RawRef,
  snapshot: CanonicalRef,
  structureRules: z.string(),
  records: z.array(CandidateRecord),
});

export type EntityRef = z.infer<typeof EntityRef>;
export type CandidatePath = z.infer<typeof CandidatePath>;
export type CandidateSet = z.infer<typeof CandidateSet>;
export type CandidateRecord = z.infer<typeof CandidateRecord>;
export type CandidateRecords = z.infer<typeof CandidateRecords>;
export type ReferenceRecord = z.infer<typeof ReferenceRecord>;
export type StructuralIssue = z.infer<typeof StructuralIssue>;
