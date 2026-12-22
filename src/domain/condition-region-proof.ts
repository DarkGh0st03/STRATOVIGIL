// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The proof that the possible states of every condition key are split into
 * regions on which each condition has one truth value (M4c; FR13, MC4, MC5).
 *
 * A region is defined by its presence and by one truth value for each atom
 * of the key: it is the set of the possible states that have them. Every
 * atom is constant on it by definition. What a verifier has to establish is
 * that the listed regions are exactly the ones some possible state is in.
 *
 * What the producer could not read (`unread`) or split (`unsplit`) is part of
 * the proof. A proof says nothing about a request: it is about conditions.
 * See docs/phase-08/m4c/INDEPENDENT_PARTITION_MODEL.md.
 */
import { z } from 'zod';
import { FRAGMENT_PROFILE_SCHEMA } from './fragment-profile.js';
import { Sha256Hex } from './primitives.js';

export const CONDITION_REGION_PROOF_SCHEMA = 'stratovigil.condition-region-proof/v0.1';

export const CONDITION_REGION_PROOF_LIMITS = Object.freeze({
  maxPolicies: 64,
  maxKeys: 256,
  maxAtomsPerKey: 64,
  maxRegionsPerKey: 1024,
  maxValues: 1024,
  maxUnread: 2048,
  /** A condition value, or a value a key may take. */
  maxTextLength: 8192,
  maxSerializedBytes: 8 * 1024 * 1024,
});

const L = CONDITION_REGION_PROOF_LIMITS;
const Text = z.string().max(L.maxTextLength);

/** Where a condition stands: the policy, by its place in the list, and the pointer in it. */
export const ConditionPointer = z.strictObject({ policy: z.number().int().min(0).max(L.maxPolicies - 1), pointer: z.string().max(4096) });

/** One state of a key: absent, one value (single-valued key), or a set of values (multivalued key). */
export const KeyState = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('absent') }),
  z.strictObject({ kind: z.literal('value'), value: Text }),
  z.strictObject({ kind: z.literal('set'), values: z.array(Text).max(L.maxValues) }),
]);

/** The states a key may take at the request. */
export const PossibleStates = z.strictObject({
  valued: z.enum(['single', 'multi']),
  classification: z.enum(['D', 'A', 'V', 'U']),
  absent: z.boolean(),
  /** Multivalued keys only: whether the key may be present without values. */
  empty: z.boolean(),
  /** The values the key, or an element of it, may have. */
  values: z.union([z.literal('any'), z.array(Text).max(L.maxValues)]),
});

export const ConditionRegion = z.strictObject({ presence: z.enum(['absent', 'empty', 'present']), truths: z.array(z.boolean()).max(L.maxAtomsPerKey), witness: KeyState });

const about = { key: z.string().min(1).max(1024), states: PossibleStates, atoms: z.array(ConditionPointer).min(1).max(L.maxAtomsPerKey) };

export const ConditionKeyProof = z.discriminatedUnion('status', [
  z.strictObject({ status: z.literal('split'), ...about, regions: z.array(ConditionRegion).min(1).max(L.maxRegionsPerKey) }),
  z.strictObject({ status: z.literal('unsplit'), ...about, atoms: z.array(ConditionPointer).min(1).max(1024), reason: z.string().min(1).max(128) }),
]);

export const ConditionRegionProof = z.strictObject({
  schema: z.literal(CONDITION_REGION_PROOF_SCHEMA),
  profile: z.strictObject({ schema: z.literal(FRAGMENT_PROFILE_SCHEMA), digest: Sha256Hex }),
  /** RFC 8785 digest of the list of parsed policies. */
  policiesDigest: Sha256Hex,
  /** One entry for each key a read condition tests, sorted by key. */
  keys: z.array(ConditionKeyProof).max(L.maxKeys),
  /** The conditions that were not read, in document order. */
  unread: z.array(ConditionPointer).max(L.maxUnread),
});

export type ConditionPointer = z.infer<typeof ConditionPointer>;
export type KeyState = z.infer<typeof KeyState>;
export type PossibleStates = z.infer<typeof PossibleStates>;
export type ConditionRegion = z.infer<typeof ConditionRegion>;
export type ConditionKeyProof = z.infer<typeof ConditionKeyProof>;
export type ConditionRegionProof = z.infer<typeof ConditionRegionProof>;
