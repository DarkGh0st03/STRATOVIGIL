// SPDX-License-Identifier: AGPL-3.0-or-later
/** Policies, possible states and engine proofs for the tests of the region verifier. */
import type { ConditionRegionProof, PossibleStates } from '../../src/domain/index.js';
import { fragmentProfile, fragmentProfileDigest, proveConditionRegions, type RegionProofInput } from '../../src/validation/index.js';

export const PROFILE_DIGEST = fragmentProfileDigest(fragmentProfile());
export const statement = (Condition: unknown, Effect = 'Allow') => ({ Effect, Action: '*', Resource: '*', Condition });
export const policy = (...conditions: unknown[]) => ({ Version: '2012-10-17', Statement: conditions.map((c) => statement(c)) });

export const states = (over: Partial<PossibleStates> = {}): PossibleStates => ({ valued: 'single', classification: 'U', absent: true, empty: false, values: 'any', ...over });

/** The proof of the engine, for possible states given by lowercased key. */
export function engineProof(policies: readonly unknown[], by: Readonly<Record<string, PossibleStates>> = {}, limits?: RegionProofInput['limits']): ConditionRegionProof {
  const r = proveConditionRegions({ policies, states: new Map(Object.entries(by)), ...(limits === undefined ? {} : { limits }) });
  if (!r.ok) throw new Error(r.reason);
  return r.value;
}
