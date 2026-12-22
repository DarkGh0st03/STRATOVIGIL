// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Stored artifacts of supplied histories (M4c): the manifest that ties one
 * supplied transition history to the exact context it is about, and the
 * record of its independent verification in that context.
 *
 * Both are canonical objects named by the SHA-256 of their bytes; neither
 * holds a digest of itself. Every digest in them is a claim that a reader
 * computes again. They say nothing about authorization, and nothing here
 * builds or changes a history. See docs/phase-08/m4c/STORED_HISTORY_MODEL.md.
 */
import { z } from 'zod';
import { FRAGMENT_PROFILE_SCHEMA, FRAGMENT_PROFILE_SCHEMA_V1 } from './fragment-profile.js';
import { BuildIdentity } from './path.js';
import { Sha256Hex } from './primitives.js';
import { CanonicalRef } from './refs.js';
import { IdentityId } from './snapshot.js';
import { STATE_OVERLAY_LIMITS } from './state-overlay.js';

export const SUPPLIED_HISTORY_SCHEMA = 'stratovigil.supplied-history/v0.1';
export const HISTORY_VERIFICATION_RECORD_SCHEMA = 'stratovigil.history-verification-record/v0.1';

export const SUPPLIED_HISTORY_LIMITS = Object.freeze({
  /** Canonical bytes of a supplied-history manifest. */
  maxManifestBytes: 64 * 1024,
  /** Canonical bytes of a verification record. */
  maxVerificationBytes: 256 * 1024,
  maxChecks: 64,
});

/** The semantic profile an artifact is made for. */
export const SemanticProfileName = z.strictObject({ schema: z.enum([FRAGMENT_PROFILE_SCHEMA_V1, FRAGMENT_PROFILE_SCHEMA]), digest: Sha256Hex });

/** Everything the meaning of a supplied history depends on besides the history itself. */
export const HistoryContextBinding = z.strictObject({
  /** The derivation manifest of the environment: the anchor everything below is rebuilt from. */
  derivation: CanonicalRef,
  environmentDigest: Sha256Hex,
  /** The evidence state below the environment. */
  stateDigest: Sha256Hex,
  /** The M1 adapter output that holds it. */
  adapterOutput: CanonicalRef,
  /** The overlay the history starts from. */
  startOverlay: z.strictObject({ overlayDigest: Sha256Hex, generation: z.number().int().min(0).max(STATE_OVERLAY_LIMITS.maxGeneration) }),
  /** The last overlay of the verified overlay history of the environment. */
  finalOverlayDigest: Sha256Hex,
  assessmentDigest: z.union([Sha256Hex, z.null()]),
  seedCoverage: z.enum(['complete', 'partial']),
  /** The identity the history starts with. */
  initialIdentity: IdentityId,
});

export const SuppliedHistoryManifest = z.strictObject({
  schema: z.literal(SUPPLIED_HISTORY_SCHEMA),
  history: CanonicalRef,
  context: HistoryContextBinding,
  profile: SemanticProfileName,
});

const Version = z.string().min(1).max(64);

export const HistoryVerificationRecord = z.strictObject({
  schema: z.literal(HISTORY_VERIFICATION_RECORD_SCHEMA),
  suppliedHistory: CanonicalRef,
  /** The record of the engine that was verified. */
  engineRecord: CanonicalRef,
  history: CanonicalRef,
  context: HistoryContextBinding,
  profile: SemanticProfileName,
  versions: z.strictObject({ engine: z.strictObject({ catalog: Version, interpreter: Version, checker: Version }), historyVerifier: Version, environmentDerivationVerifier: Version }),
  build: BuildIdentity,
  /** What the engine record concludes; it is an established structure only with status VERIFIED. */
  outcome: z.enum(['consistent', 'constraint-violated', 'unknown', 'refused']),
  status: z.enum(['VERIFIED', 'FAILED', 'INCONCLUSIVE']),
  checks: z
    .array(z.strictObject({ id: z.string().min(1).max(64), status: z.enum(['pass', 'fail', 'inconclusive']), detail: z.string().max(512) }))
    .min(1)
    .max(SUPPLIED_HISTORY_LIMITS.maxChecks),
  /** Structure only: authorization is never established by this record. */
  authorization: z.literal('not-established'),
});

export type SemanticProfileName = z.infer<typeof SemanticProfileName>;
export type HistoryContextBinding = z.infer<typeof HistoryContextBinding>;
export type SuppliedHistoryManifest = z.infer<typeof SuppliedHistoryManifest>;
export type HistoryVerificationRecord = z.infer<typeof HistoryVerificationRecord>;
