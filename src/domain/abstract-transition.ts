// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Abstract transitions (M4a): a caller's claim that, at one request of a
 * variable environment, effects on slots of the overlay of that request give
 * a write set and a post-state overlay. The contract names no operation, no
 * API and no permission: an effect is a change of one slot, or an effect that
 * is known to exist and not identified. See
 * docs/phase-08/m4a/ABSTRACT_TRANSITION_MODEL.md.
 */
import { z } from 'zod';
import { LocalId, Sha256Hex } from './primitives.js';
import { SlotRef, STATE_OVERLAY_LIMITS } from './state-overlay.js';
import { OverlayPoint } from './variable-environment.js';

export const ABSTRACT_TRANSITION_SCHEMA = 'stratovigil.abstract-transition/v0.1';
export const ABSTRACT_TRANSITION_CONTRACT_VERSION = '0.1.0';

export const ABSTRACT_TRANSITION_LIMITS = Object.freeze({
  /** Effects of one transition: no more than the writes of one write set. */
  maxEffects: STATE_OVERLAY_LIMITS.maxWritesPerSet,
  maxTextLength: 1024,
  maxSerializedBytes: 1024 * 1024,
  maxIssues: 64,
});

const L = ABSTRACT_TRANSITION_LIMITS;
const Text = z.string().min(1).max(L.maxTextLength);

/** The target takes the value read from a variable of the environment at the request. */
export const SetEffect = z.strictObject({ effectId: LocalId, kind: z.literal('set'), target: SlotRef, variableId: Sha256Hex });
/** The target becomes known-absent. */
export const RemoveEffect = z.strictObject({ effectId: LocalId, kind: z.literal('remove'), target: SlotRef });
/** An effect known to exist whose change is not identified. Its target, if known, is informative only. */
export const UnidentifiedEffect = z.strictObject({ effectId: LocalId, kind: z.literal('unidentified'), target: z.union([SlotRef, z.null()]), reason: Text });
/** Any other kind: read only to be reported as unsupported. */
export const OtherEffect = z.looseObject({ effectId: LocalId, kind: LocalId });

export const SUPPORTED_EFFECT_KINDS = ['set', 'remove'] as const;

export const AbstractTransition = z.strictObject({
  schema: z.literal(ABSTRACT_TRANSITION_SCHEMA),
  contractVersion: z.literal(ABSTRACT_TRANSITION_CONTRACT_VERSION),
  transitionId: LocalId,
  pre: z.strictObject({ environmentDigest: Sha256Hex, request: Sha256Hex, overlay: OverlayPoint }),
  effects: z.array(z.unknown()).min(1).max(L.maxEffects),
  /** The write-set document the effects claim to give, or null when no post-state is claimed. */
  writeSet: z.union([z.looseObject({}), z.null()]),
  /** The overlay digest claimed after the write set, or null. */
  post: z.union([z.strictObject({ overlayDigest: Sha256Hex }), z.null()]),
});

export const ABSTRACT_TRANSITION_ISSUE_CODES = [
  'decode',
  'malformed',
  'bounds',
  'unsupported-version',
  /** The environment was not validated by its module, or the support is not validated or not of its history. */
  'unvalidated-support',
  /** The environment digest or the overlay of the request is not the claimed pre-state. */
  'pre-mismatch',
  'request-unknown',
  /** The overlay of the request is not supplied. */
  'support-missing',
  'duplicate-effect',
  'target-unknown',
  'duplicate-target',
  'variable-unknown',
  /** The named variable is not the one in force for its subject at the request. */
  'variable-not-in-force',
  /** The write set is not the one the effects give: another base, another value or operation, or not a write set. */
  'write-set-mismatch',
  /** A write on a slot that no effect names. */
  'frame-violation',
  /** An effect without its write. */
  'missing-write',
  /** A post-state claimed together with an outcome that has none, or the overlay the write set gives is not the claimed one. */
  'post-mismatch',
] as const;

export const AbstractTransitionIssue = z.strictObject({ code: z.enum(ABSTRACT_TRANSITION_ISSUE_CODES), pointer: z.string().max(512), message: z.string().max(1024) });

export type SetEffect = z.infer<typeof SetEffect>;
export type RemoveEffect = z.infer<typeof RemoveEffect>;
export type UnidentifiedEffect = z.infer<typeof UnidentifiedEffect>;
export type AbstractTransition = z.infer<typeof AbstractTransition>;
export type AbstractTransitionIssueCode = (typeof ABSTRACT_TRANSITION_ISSUE_CODES)[number];
export type AbstractTransitionIssue = z.infer<typeof AbstractTransitionIssue>;
