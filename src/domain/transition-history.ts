// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Transition histories (M4a; FR15): an ordered list of supplied steps over one
 * variable environment, starting from one principal. A step is an operation
 * claim or a role assumption. A history is checked for structure only: every
 * step bound to the one before it, the acting principal and session, and the
 * persistent constraints sessions carry. A consistent history is never a
 * statement that its steps are authorized, possible or executed. See
 * docs/phase-08/m4a/TRANSITION_HISTORY_MODEL.md.
 */
import { z } from 'zod';
import { LocalId, Sha256Hex } from './primitives.js';
import { IdentityId } from './snapshot.js';

export const TRANSITION_HISTORY_SCHEMA = 'stratovigil.transition-history/v0.1';
export const TRANSITION_HISTORY_CONTRACT_VERSION = '0.1.0';

export const TRANSITION_HISTORY_LIMITS = Object.freeze({
  maxSteps: 64,
  /** Session tags of one role assumption (STS AssumeRole: up to 50). */
  maxSessionTags: 50,
  maxTransitiveTagKeys: 50,
  /** Canonical size of one serialized history (claims included). */
  maxSerializedBytes: 8 * 1024 * 1024,
  maxIssues: 64,
});

const L = TRANSITION_HISTORY_LIMITS;

/** Who acts: an identity, with the session it acts in, or null for its own long-term credentials. */
export const HistoryActor = z.strictObject({ identityId: IdentityId, session: z.union([LocalId, z.null()]) });

/** A session tag key (STS: 1 to 128 characters). */
export const TagKey = z.string().regex(/^[\p{L}\p{Z}\p{N}_.:/=+\-@]{1,128}$/u, 'invalid tag key');

export const OperationStep = z.strictObject({
  kind: z.literal('operation'),
  stepId: LocalId,
  actor: HistoryActor,
  /** An operation claim document, checked by its own checker. */
  claim: z.unknown(),
});

export const AssumeRoleStep = z.strictObject({
  kind: z.literal('assume-role'),
  stepId: LocalId,
  actor: HistoryActor,
  /** The role assumed, by its complete M1 identity id. */
  target: z.strictObject({ identityId: IdentityId }),
  /** RoleSessionName: 2 to 64 characters of `[\w+=,.@-]`. */
  sessionName: z.string().regex(/^[\w+=,.@-]{2,64}$/u, 'invalid role session name'),
  /** SourceIdentity: 2 to 256 characters of `[\w+=,.@-]`, not beginning with `aws:`; null when not passed. */
  sourceIdentity: z.union([z.string().regex(/^(?!aws:)[\w+=,.@-]{2,256}$/iu, 'invalid source identity'), z.null()]),
  /** Keys of the session tags passed. */
  sessionTags: z.array(TagKey).max(L.maxSessionTags),
  transitiveTagKeys: z.array(TagKey).max(L.maxTransitiveTagKeys),
  /** Whether session policies are passed. Their persistence into chained sessions is not documented. */
  sessionPolicy: z.boolean(),
});

export const TransitionHistory = z.strictObject({
  schema: z.literal(TRANSITION_HISTORY_SCHEMA),
  contractVersion: z.literal(TRANSITION_HISTORY_CONTRACT_VERSION),
  historyId: LocalId,
  /** The environment every step is checked in, and the overlay the first operation starts from. */
  pre: z.strictObject({ environmentDigest: Sha256Hex, overlayDigest: Sha256Hex }),
  /** The user acting at the start, with its long-term credentials (a role acts only in a session). */
  initial: z.strictObject({ identityId: IdentityId }),
  steps: z.array(z.unknown()).min(1).max(L.maxSteps),
});

export const TRANSITION_HISTORY_ISSUE_CODES = [
  'decode',
  'malformed',
  'bounds',
  'unsupported-version',
  /** The environment is not the claimed one, the M1 adapter output is not over its evidence state, or the history does not start at an overlay it names. */
  'pre-mismatch',
  /** The M1 adapter output, or the support of the environment, is missing or was not built or validated by its module (from checker 0.3.0). */
  'unvalidated-support',
  'duplicate-step',
  /** A step acts as another principal or session than the current one. */
  'actor-mismatch',
  /** An operation does not start from the post-state of the operation before it (or from the history's pre-state). */
  'binding-mismatch',
  /** The claim of an operation step is refused by its checker. */
  'claim-invalid',
  /** The role assumed is not a role of the M1 adapter output, or the initial principal is not a user of it. */
  'target-invalid',
] as const;

export const TransitionHistoryIssue = z.strictObject({
  code: z.enum(TRANSITION_HISTORY_ISSUE_CODES),
  pointer: z.string().max(512),
  message: z.string().max(1024),
  /** The issue code of the claim checker, for `claim-invalid`. */
  claimCode: z.union([z.string().max(64), z.null()]),
});

export type HistoryActor = z.infer<typeof HistoryActor>;
export type OperationStep = z.infer<typeof OperationStep>;
export type AssumeRoleStep = z.infer<typeof AssumeRoleStep>;
export type TransitionHistory = z.infer<typeof TransitionHistory>;
export type TransitionHistoryIssueCode = (typeof TRANSITION_HISTORY_ISSUE_CODES)[number];
export type TransitionHistoryIssue = z.infer<typeof TransitionHistoryIssue>;
