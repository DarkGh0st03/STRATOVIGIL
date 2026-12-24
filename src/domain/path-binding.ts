// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The binding of a declared candidate path to a supplied history and to its
 * requests (M4d): whether the three are about the same path. A binding is a
 * check over what a caller supplies. It proposes no candidate, no step and no
 * request, and it decides nothing about authorization.
 *
 * The binding is strict. Everything the candidate says has to be said by the
 * history or by a request, and the reverse; what is said on one side only is
 * an issue, and a path with an issue has no outcome but UNKNOWN. See
 * docs/phase-08/m4d/PATH_BINDING_MODEL.md.
 */
import { z } from 'zod';
import { FamilyId } from './candidate.js';
import { ExposedOutcome } from './request-classification.js';
import { LocalId, Sha256Hex } from './primitives.js';
import { CanonicalRef } from './refs.js';
import { TRANSITION_HISTORY_LIMITS } from './transition-history.js';

export const PATH_BINDING_SCHEMA = 'stratovigil.path-binding/v0.1';
export const PATH_BINDING_VERIFICATION_SCHEMA = 'stratovigil.path-binding-verification/v0.1';

export const PATH_BINDING_LIMITS = Object.freeze({ maxIssues: 256 });

/** The capability a candidate declares when its foothold acts with its own long-term credentials. */
export const LONG_TERM_CAPABILITY = 'long-term-credentials';
/** The capability of a foothold that begins in a session of its role, whose properties are the abstract state of the candidate. */
export const SESSION_CAPABILITY = 'role-session';

/** The step kind of a history, or the family of the operation it claims, as a candidate names it. A family that is not here has no step. */
export const STEP_FAMILY = Object.freeze({ 'assume-role': 'assume-role', 'launch-instance': 'pass-role-run-instances', 'read-object': 's3-get-object', 'iam-policy-modification': 'modify-iam-policy', 'boundary-removal': 'remove-permissions-boundary' } as const);

export const PATH_BINDING_ISSUE_CODES = [
  /** The history does not begin at the state of the snapshot, or the candidate declares state nothing models. */
  'initial-state',
  /** The candidate begins as another principal, or not with its long-term credentials alone. */
  'foothold',
  /** The numbers of the steps differ, or the candidate does not number its own from 1. */
  'steps',
  'family',
  'actor',
  'target',
  /** A parameter has another value, is on one side only, or is repeated. */
  'parameter',
  /** The candidate leaves a parameter to the caller: a history is about one value. */
  'free-parameter',
  /** A step has no request or more than one, or a request has no step. */
  'request',
  /** The goal is not the act of the last step. */
  'goal',
  /** A request rests on an assumption the candidate does not declare. */
  'assumption',
  /** An account or a service of the path is outside the domain of the candidate, or its bounds are too small. */
  'domain',
] as const;

export const PathBindingIssue = z.strictObject({
  code: z.enum(PATH_BINDING_ISSUE_CODES),
  /** The step of the history it is about; null for the path. */
  stepId: z.union([LocalId, z.null()]),
  subject: z.string().max(512),
});

export const PathBinding = z
  .strictObject({
    schema: z.literal(PATH_BINDING_SCHEMA),
    /** RFC 8785 digest of the candidate. */
    candidateDigest: Sha256Hex,
    candidateId: LocalId,
    suppliedHistory: CanonicalRef,
    snapshotDigest: Sha256Hex,
    requestsDigest: Sha256Hex,
    /** The steps of the history in their order, each with the family of the candidate's step at that place. */
    steps: z.array(z.strictObject({ stepId: LocalId, family: z.union([FamilyId, z.null()]) })).max(TRANSITION_HISTORY_LIMITS.maxSteps),
    bound: z.boolean(),
    issues: z.array(PathBindingIssue).max(PATH_BINDING_LIMITS.maxIssues),
  })
  .refine((b) => b.bound === (b.issues.length === 0), { error: 'a path is bound when nothing is left open', path: ['bound'] });

/** What a consumer may use: the outcome of a candidate path, from a binding and a history verified now. */
export const PathBindingVerification = z
  .strictObject({
    schema: z.literal(PATH_BINDING_VERIFICATION_SCHEMA),
    bindingDigest: Sha256Hex,
    /** RFC 8785 digest of the classification of the history the outcome is from. */
    classificationDigest: Sha256Hex,
    verifierVersion: z.string().max(32),
    verificationStatus: z.enum(['VERIFIED', 'FAILED']),
    bound: z.boolean(),
    outcome: ExposedOutcome,
    dependsOn: z.union([z.string().min(1).max(1024), z.null()]),
    checks: z.array(z.strictObject({ id: z.string().min(1).max(64), status: z.enum(['pass', 'fail']), detail: z.string().max(512) })).min(1).max(16),
    authorization: z.literal('not-established'),
  })
  .superRefine((r, ctx) => {
    if (r.outcome !== 'UNKNOWN' && (r.verificationStatus !== 'VERIFIED' || !r.bound)) ctx.addIssue({ code: 'custom', message: 'only a verified, bound path has an outcome', path: ['outcome'] });
    if ((r.outcome === 'CONDITIONAL') !== (r.dependsOn !== null)) ctx.addIssue({ code: 'custom', message: 'a conditional outcome, and only one, names its key', path: ['dependsOn'] });
    if (r.checks.some((c) => c.status === 'fail') !== (r.verificationStatus === 'FAILED')) ctx.addIssue({ code: 'custom', message: 'the status is not that of the checks', path: ['verificationStatus'] });
  });

export type PathBindingIssue = z.infer<typeof PathBindingIssue>;
export type PathBinding = z.infer<typeof PathBinding>;
export type PathBindingVerification = z.infer<typeof PathBindingVerification>;
