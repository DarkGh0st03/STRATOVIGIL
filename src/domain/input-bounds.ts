// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Application input bounds, profile `m1-default` (M1a; M-S1, ST01).
 *
 * These are STRATOVIGIL's own bounds, distinct from AWS quotas. The policy
 * document bound is chosen at or above every per-document provider maximum of
 * the modelled policy classes, so that no document AWS would accept is refused
 * for size; the justification, with sources, is in
 * docs/phase-08/m1/INPUT_BOUNDS.md. Aggregate AWS quotas (for example the sum
 * of a role's inline policies) are not per-file bounds and are not enforced
 * here.
 *
 * Exceeding a bound is reported as `out-of-bound` (possibly valid data that is
 * not processed), never as invalid input and never as an empty document.
 */
import type { JsonLimits } from '../foundation/index.js';

export const INPUT_BOUNDS_PROFILE = 'm1-default';

/**
 * One raw policy document. 262,144 bytes = 131,072 characters (the largest
 * per-document API length among the modelled classes: IAM CreatePolicy and
 * CreateRole, whitespace included) times 2, the most UTF-8 bytes a character
 * in their allowed range (U+0009–U+00FF) can take. It also exceeds KMS
 * (32,768 bytes), VPC endpoint (20,480 characters, at most 81,920 bytes), S3
 * bucket (20 KB), SQS (8,192 bytes), SCP (10,240 characters, at most 40,960
 * bytes) and RCP (5,120 characters) document limits.
 */
export const POLICY_DOCUMENT_LIMITS: JsonLimits = Object.freeze({
  maxBytes: 262_144,
  maxDepth: 32,
  maxStringLength: 131_072,
  maxMembers: 65_536,
  maxElements: 131_072,
  maxNodes: 131_072,
  maxNumberLength: 64,
});

/** Policy documents over this size are not read beyond it and not retained (`not-retained`). */
export const MAX_RETAINED_DOCUMENT_BYTES = POLICY_DOCUMENT_LIMITS.maxBytes;
/** Aggregate retention bound per run; further documents are recorded as `not-retained`. */
export const MAX_TOTAL_DOCUMENT_BYTES = 64 * 1024 * 1024;
export const MAX_DOCUMENT_FILES = 10_000;

/** The fixture bundle file (observations, no policy content). */
export const BUNDLE_LIMITS: JsonLimits = Object.freeze({
  maxBytes: 16 * 1024 * 1024,
  maxDepth: 16,
  maxStringLength: 8_192,
  maxMembers: 256,
  maxElements: 100_000,
  maxNodes: 2_000_000,
  maxNumberLength: 32,
});

export const CONFIG_LIMITS: JsonLimits = Object.freeze({
  maxBytes: 1024 * 1024,
  maxDepth: 8,
  maxStringLength: 4_096,
  maxMembers: 64,
  maxElements: 1_000,
  maxNodes: 100_000,
  maxNumberLength: 32,
});

export const CANDIDATE_LIMITS: JsonLimits = Object.freeze({
  maxBytes: 4 * 1024 * 1024,
  maxDepth: 16,
  maxStringLength: 4_096,
  maxMembers: 64,
  maxElements: 10_000,
  maxNodes: 1_000_000,
  maxNumberLength: 32,
});

/** Bound on one object read back from the artefact store. */
export const MAX_STORED_OBJECT_BYTES = 64 * 1024 * 1024;
