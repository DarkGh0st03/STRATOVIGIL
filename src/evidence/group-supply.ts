// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Group evidence as a caller supplies it with a snapshot (M4c; MC1): the
 * normalized evidence, and the group adapter output that was made from it
 * and from the snapshot. The two are checked against each other and against
 * the snapshot before any membership is read; a mismatch is an input error,
 * never an unknown. The engine and the exposure of a classification both
 * start from this check.
 *
 * Freshness was judged by the normalizer, at the analysis time of the
 * snapshot. The assessment that the views need uses the same instant and the
 * longest age the contract admits, so it adds nothing to that judgement.
 */
import { GroupEvidence, STATE_FRESHNESS_CONTRACT_VERSION, STATE_FRESHNESS_POLICY_SCHEMA, type GroupOverlayAdapterOutput, type Snapshot, type StateFreshnessAssessment } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import { assessAdapterFreshness } from './adapter-freshness.js';
import { validateGroupAdapterOutput } from './group-adapter.js';
import { bindGroupMembershipEvidence, type GroupMembershipEvidence } from './group-membership.js';

/** Group evidence as a caller supplies it. */
export interface GroupEvidenceSupply {
  /** Normalized group evidence (`group-evidence/v0.2`). */
  readonly evidence: unknown;
  /** The group adapter output made from that evidence and from the snapshot. */
  readonly output: unknown;
}

/** A supply that was found to belong together and to the snapshot. */
export interface BoundGroupEvidence {
  readonly evidence: GroupEvidence;
  readonly output: GroupOverlayAdapterOutput;
  readonly membership: GroupMembershipEvidence;
  readonly assessment: StateFreshnessAssessment;
}
export type GroupSupplyResult = { readonly ok: true; readonly value: BoundGroupEvidence } | { readonly ok: false; readonly issues: readonly string[] };

const LONGEST_AGE_SECONDS = 31_536_000;

export function bindGroupEvidenceSupply(supply: GroupEvidenceSupply, snapshot: Snapshot): GroupSupplyResult {
  const no = (what: string, issues: readonly { readonly code: string; readonly message: string }[] = []): { readonly ok: false; readonly issues: readonly string[] } => ({ ok: false, issues: [`groups: ${what}`, ...issues.slice(0, 8).map((i) => `groups: ${i.code}: ${i.message}`)] });
  const output = validateGroupAdapterOutput(supply.output);
  if (!output.ok) return no('the adapter output does not follow its contract', output.issues);
  const digest = canonicalDigest(snapshot);
  if (!digest.ok || output.value.m1.input.snapshotDigest !== digest.value) return no('the adapter output was not made from this snapshot');
  const bound = bindGroupMembershipEvidence(output.value, supply.evidence);
  if (!bound.ok) return no('the adapter output was not made from this group evidence', bound.issues);
  const assessed = assessAdapterFreshness(output.value, {
    schema: STATE_FRESHNESS_POLICY_SCHEMA,
    contractVersion: STATE_FRESHNESS_CONTRACT_VERSION,
    policyVersion: 'as-normalized',
    asOf: snapshot.analysisAsOf,
    defaultMaxAgeSeconds: LONGEST_AGE_SECONDS,
    perSource: [],
    futureToleranceSeconds: 86_400,
  });
  if (!assessed.ok) return no('the evidence is not for the analysis time of the snapshot', assessed.issues);
  return { ok: true, value: { evidence: GroupEvidence.parse(supply.evidence), output: output.value, membership: bound.value, assessment: assessed.value.assessment } };
}
