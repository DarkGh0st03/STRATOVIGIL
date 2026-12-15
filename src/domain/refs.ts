// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Typed artefact references (M1b).
 *
 * A raw reference names exact input bytes (SHA-256 over the bytes as
 * received). A canonical reference names RFC 8785 canonical bytes (SHA-256
 * over the canonical UTF-8 form). The two are distinct types and are stored in
 * separate trees, so one can never be used in place of the other. A digest
 * shows integrity of bytes, not authenticity of their source.
 */
import { z } from 'zod';
import { Sha256Hex } from './primitives.js';

export const RawRef = z.strictObject({
  kind: z.literal('raw'),
  sha256: Sha256Hex,
  size: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
});

export const CanonicalRef = z.strictObject({
  kind: z.literal('canonical'),
  sha256: Sha256Hex,
  size: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
});

export type RawRef = z.infer<typeof RawRef>;
export type CanonicalRef = z.infer<typeof CanonicalRef>;
export type ArtifactRef = RawRef | CanonicalRef;
