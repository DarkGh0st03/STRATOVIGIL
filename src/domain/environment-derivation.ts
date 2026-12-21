// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Derivation manifests of variable environments (M4a): the artifact that ties
 * one stored environment to a verified overlay history, a freshness policy
 * and, optionally, the parent environment it extends.
 *
 * The identity of a manifest is the SHA-256 of its RFC 8785 bytes, supplied
 * by the caller as trust anchor; the manifest holds no digest of itself. It
 * names content; it does not say who made it. See
 * docs/phase-08/m4a/ENVIRONMENT_DERIVATION_MODEL.md.
 */
import { z } from 'zod';
import { Sha256Hex } from './primitives.js';
import { CanonicalRef } from './refs.js';
import { VARIABLE_ENVIRONMENT_LIMITS } from './variable-environment.js';

export const ENVIRONMENT_DERIVATION_SCHEMA = 'stratovigil.variable-environment-derivation/v0.1';

export const ENVIRONMENT_DERIVATION_LIMITS = Object.freeze({
  /** Canonical bytes of a derivation manifest. */
  maxManifestBytes: 64 * 1024,
});

export const EnvironmentDerivationManifest = z.strictObject({
  schema: z.literal(ENVIRONMENT_DERIVATION_SCHEMA),
  /** The environment whose derivation is claimed, and the digest it records. */
  environment: z.strictObject({ ref: CanonicalRef, environmentDigest: Sha256Hex }),
  /** The environment it extends by appending steps, or null for an environment built from its root. */
  parent: z.union([z.strictObject({ ref: CanonicalRef, environmentDigest: Sha256Hex, steps: z.number().int().min(0).max(VARIABLE_ENVIRONMENT_LIMITS.maxSteps) }), z.null()]),
  /** The overlay history the environment is made in: an ancestry manifest and the final overlay of it. */
  overlays: z.strictObject({ ancestry: CanonicalRef, finalOverlay: CanonicalRef }),
  /** The freshness policy the assessment is computed from, or null when the environment needs none. */
  policy: z.union([CanonicalRef, z.null()]),
});
export type EnvironmentDerivationManifest = z.infer<typeof EnvironmentDerivationManifest>;
