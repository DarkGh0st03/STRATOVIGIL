// SPDX-License-Identifier: AGPL-3.0-or-later
/** Policies, times and result helpers for the state-freshness tests. Synthetic records about abstract keys only. */
import { STATE_FRESHNESS_CONTRACT_VERSION, STATE_FRESHNESS_POLICY_SCHEMA, type EvidenceState, type Freshness, type StateFreshnessAssessment, type StateFreshnessPolicy } from '../../src/domain/index.js';
import { assessStateFreshness, type StateFreshnessResult } from '../../src/evidence/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { AT } from './state-world.js';

export const HOUR = 3600;
/** One millisecond, in seconds: the precision of a timestamp. */
export const MS = 1 / 1000;

/** The instant `seconds` before the analysis time (after it when negative). */
export const ago = (seconds: number): string => new Date(Date.parse(AT) - Math.round(seconds * 1000)).toISOString();

export type PolicyParts = Partial<Record<keyof StateFreshnessPolicy, unknown>>;

export const policyDoc = (parts: PolicyParts = {}): Record<string, unknown> => ({
  schema: STATE_FRESHNESS_POLICY_SCHEMA,
  contractVersion: STATE_FRESHNESS_CONTRACT_VERSION,
  policyVersion: 'test-1',
  asOf: AT,
  defaultMaxAgeSeconds: HOUR,
  perSource: [],
  futureToleranceSeconds: 60,
  ...parts,
});

export function got<T>(r: StateFreshnessResult<T>): T {
  if (!r.ok) throw new Error(`unexpected issues: ${JSON.stringify(r.issues)}`);
  return r.value;
}

export function refused<T>(r: StateFreshnessResult<T>): string[] {
  if (r.ok) throw new Error('expected a rejection');
  return [...new Set(r.issues.map((i) => i.code))].sort();
}

export const assess = (state: EvidenceState, parts: PolicyParts = {}): StateFreshnessAssessment => got(assessStateFreshness(state, policyDoc(parts)));

export const classes = (a: StateFreshnessAssessment): Record<string, Freshness> => Object.fromEntries(a.records.map((r) => [r.recordId, r.freshness]));

/** A mutable JSON copy of an assessment. */
export interface Copy extends Record<string, unknown> {
  records: Record<string, unknown>[];
  policy: Record<string, unknown>;
  state: Record<string, unknown>;
}

/** A copy of an assessment, changed, with its self-digest computed again. */
export function resealed(a: StateFreshnessAssessment, change: (copy: Copy) => void): Record<string, unknown> {
  const copy = JSON.parse(JSON.stringify(a)) as Copy;
  delete copy['assessmentDigest'];
  change(copy);
  const d = canonicalDigest(copy);
  if (!d.ok) throw new Error(d.error);
  return { ...copy, assessmentDigest: d.value };
}
