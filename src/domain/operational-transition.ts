// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Operation claims (M4a): a caller's claim that one IAM operation of the
 * operation catalog, on one identified target, is the supplied abstract
 * transition. A claim is checked against the documented effect of the
 * operation; it is never made, searched for or executed here.
 *
 * The claim names its target by the complete M1 identity id, its identifying
 * parameters as strings, and, for every value parameter, the variable of the
 * environment the written value is read from. The transition is the abstract
 * transition contract, unchanged. See docs/phase-08/m4a/OPERATIONAL_TRANSITION_MODEL.md.
 */
import { z } from 'zod';
import { LocalId, Sha256Hex } from './primitives.js';
import { IdentityId } from './snapshot.js';

export const OPERATION_CLAIM_SCHEMA = 'stratovigil.operation-claim/v0.1';
export const OPERATION_CLAIM_CONTRACT_VERSION = '0.1.0';

export const OPERATION_CLAIM_LIMITS = Object.freeze({
  maxParameters: 8,
  maxParameterNameLength: 64,
  maxParameterLength: 2048,
  /** A claim carries one abstract transition: the bound of that contract. */
  maxSerializedBytes: 1024 * 1024,
  maxIssues: 64,
});

const L = OPERATION_CLAIM_LIMITS;
const ParameterName = z.string().regex(/^[A-Za-z][A-Za-z0-9]{0,63}$/, 'invalid parameter name');
const bounded = <T extends z.ZodType>(record: T) => record.refine((r) => Object.keys(r as object).length <= L.maxParameters, `at most ${String(L.maxParameters)} entries`);

export const OperationClaim = z.strictObject({
  schema: z.literal(OPERATION_CLAIM_SCHEMA),
  contractVersion: z.literal(OPERATION_CLAIM_CONTRACT_VERSION),
  claimId: LocalId,
  /** The version of the operation catalog the claim is written for. */
  catalogVersion: z.string().min(1).max(32),
  operation: z.string().min(1).max(128),
  target: z.strictObject({ identityId: IdentityId }),
  /** Identifying parameters, as the API names them. */
  parameters: bounded(z.record(ParameterName, z.string().max(L.maxParameterLength))),
  /** For every value parameter: the variable whose value is written. */
  values: bounded(z.record(ParameterName, Sha256Hex)),
  /** An abstract transition document, checked by its own checker. */
  transition: z.unknown(),
});

export const OPERATION_CLAIM_ISSUE_CODES = [
  'decode',
  'malformed',
  'bounds',
  'unsupported-version',
  /** The M1 adapter output is not validated, or not over the evidence state of the environment. */
  'unvalidated-support',
  /** The target identity is not a subject of the M1 adapter output. */
  'identity-unbound',
  /** The target is not of the entity type the operation acts on. */
  'identity-type-mismatch',
  /** A parameter is missing, unknown or outside its documented domain; a value variable is missing or extra. */
  'parameter-invalid',
  /** The effects of the supplied transition are not the documented effect of the operation. */
  'effect-mismatch',
  /** The written value is not the identifying parameter it must equal. */
  'value-mismatch',
  /** The supplied transition is refused by the abstract transition checker. */
  'transition-invalid',
] as const;

export const OperationClaimIssue = z.strictObject({
  code: z.enum(OPERATION_CLAIM_ISSUE_CODES),
  pointer: z.string().max(512),
  message: z.string().max(1024),
  /** The issue code of the abstract transition checker, for `transition-invalid`. */
  transitionCode: z.union([z.string().max(64), z.null()]),
});

export type OperationClaim = z.infer<typeof OperationClaim>;
export type OperationClaimIssueCode = (typeof OPERATION_CLAIM_ISSUE_CODES)[number];
export type OperationClaimIssue = z.infer<typeof OperationClaimIssue>;
