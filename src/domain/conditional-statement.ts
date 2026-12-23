// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a reader may be told of a CONDITIONAL outcome (M4c; FR17, FR18, MC1).
 *
 * The statement is about one supplied request. It names the key the decision
 * depends on and the assumptions, and no value, region, witness, policy or
 * statement: it does not say in which states the request is allowed. See
 * docs/phase-08/m4c/CONDITIONAL_STATEMENT_MODEL.md.
 */
import { z } from 'zod';
import { LocalId, Sha256Hex } from './primitives.js';
import { REQUEST_CLASSIFICATION_LIMITS } from './request-classification.js';

export const CONDITIONAL_STATEMENT_SCHEMA = 'stratovigil.conditional-statement/v0.2';

/** What the statement never means; the list is fixed. */
export const CONDITIONAL_LIMITATIONS = [
  /** The decision is the one of the model over the recorded evidence. */
  'model-only',
  /** It is about the supplied request and no other one. */
  'supplied-request-only',
  /** It does not say which states of the key give which decision. */
  'no-state-given',
  /** It does not say that the environment can take those states. */
  'reachability-not-established',
  /** An allowed request may still fail, or not be made. */
  'success-not-established',
] as const;

export const ConditionalStatement = z.strictObject({
  schema: z.literal(CONDITIONAL_STATEMENT_SCHEMA),
  scope: z.literal('request'),
  /** Digests of what the outcome is about, as in the classification. */
  binding: z.strictObject({ specDigest: Sha256Hex, snapshotDigest: Sha256Hex, semanticConfigDigest: Sha256Hex, profileDigest: Sha256Hex, domainsDigest: Sha256Hex, groupEvidenceDigest: Sha256Hex.nullable() }),
  /** Digest of the verified classification. */
  classificationDigest: Sha256Hex,
  /** The one environmental key the decision changes with. */
  dependsOn: z.string().min(1).max(1024),
  assumptions: z.array(z.strictObject({ assumptionId: LocalId, subject: z.string().max(1024) })).min(1).max(REQUEST_CLASSIFICATION_LIMITS.maxAssumptions),
  limitations: z.array(z.enum(CONDITIONAL_LIMITATIONS)).refine((l) => l.join() === CONDITIONAL_LIMITATIONS.join(), { error: 'every limitation, in order' }),
  authorization: z.literal('not-established'),
});
export type ConditionalStatement = z.infer<typeof ConditionalStatement>;
