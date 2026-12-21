// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Freshness of an evidence state whose adapter lineage is verified (M4a).
 *
 * `assessAdapterFreshness` (evidence module) checks an adapter output under
 * its own contract and binds the analysis time. This function also runs the
 * existing lineage verifier of that contract, against a trust anchor the
 * caller supplies, and only then states that the assessment is about a
 * verified output. It adds no verification rule of its own and writes
 * nothing.
 *
 * The policy, the output and the analysis time are checked first, so that an
 * incompatible request reads nothing from the store.
 *
 * A verified lineage says that this build derives the output from the stored
 * evidence. It does not authenticate the evidence, and it does not turn
 * partial document coverage into complete coverage: the lineage, with its
 * coverage, is part of the result.
 */
import { M1_OVERLAY_ADAPTER_SCHEMA, type CanonicalRef, type GROUP_OVERLAY_ADAPTER_SCHEMA, type StateFreshnessIssue } from '../domain/index.js';
import { assessAdapterFreshness, type AdapterFreshness } from '../evidence/index.js';
import type { ArtifactStore } from '../ports/index.js';
import { verifyM1AdapterLineage, type M1AdapterLineage, type M1AdapterLineageStatus } from './adapter-lineage.js';
import { verifyGroupAdapterLineage, type GroupAdapterLineage } from './group-lineage.js';

/** What the caller trusts: the ingest run of a v0.1 output, or the group-evidence manifest of a v0.2 output. */
export type AdapterFreshnessAnchor =
  | { readonly contract: typeof M1_OVERLAY_ADAPTER_SCHEMA; readonly runId: string; readonly documentSelection?: readonly string[] }
  | { readonly contract: typeof GROUP_OVERLAY_ADAPTER_SCHEMA; readonly groupManifest: CanonicalRef };

export interface VerifiedAdapterFreshnessRequest {
  readonly store: ArtifactStore;
  readonly anchor: AdapterFreshnessAnchor;
  /** The adapter output, as an in-memory value (`readM1AdapterOutput` and `readGroupAdapterOutput` read bytes). */
  readonly output: unknown;
  /** The freshness policy document. */
  readonly policy: unknown;
  /** Accept documents that were never retained (partial coverage). Default false. */
  readonly allowUnavailableDocuments?: boolean;
}

export interface VerifiedAdapterFreshness extends Omit<AdapterFreshness, 'basis'> {
  /** The lineage verifier of the contract reproduced the output from the anchored evidence. */
  readonly basis: 'verified-lineage';
  /** The result of that verifier, with its coverage. */
  readonly lineage: { readonly contract: typeof M1_OVERLAY_ADAPTER_SCHEMA; readonly value: M1AdapterLineage } | { readonly contract: typeof GROUP_OVERLAY_ADAPTER_SCHEMA; readonly value: GroupAdapterLineage };
}

export type VerifiedAdapterFreshnessResult =
  | { readonly ok: true; readonly value: VerifiedAdapterFreshness }
  /** Refused before the store was read: the policy, the output or the analysis time. */
  | { readonly ok: false; readonly stage: 'assessment'; readonly issues: readonly StateFreshnessIssue[] }
  /** The lineage verifier did not verify the output: its status and issues, unchanged. */
  | { readonly ok: false; readonly stage: 'lineage'; readonly status: Exclude<M1AdapterLineageStatus, 'verified'>; readonly issues: readonly { readonly code: string; readonly message: string }[] };

const lineageFailure = (r: { readonly status: Exclude<M1AdapterLineageStatus, 'verified'>; readonly issues: readonly { readonly code: string; readonly message: string }[] }): VerifiedAdapterFreshnessResult => ({ ok: false, stage: 'lineage', status: r.status, issues: r.issues });

/** Assesses the state of an adapter output, and verifies the lineage of that same output. */
export async function assessVerifiedAdapterFreshness(request: VerifiedAdapterFreshnessRequest): Promise<VerifiedAdapterFreshnessResult> {
  const { store, anchor } = request;
  const assessed = assessAdapterFreshness(request.output, request.policy);
  if (!assessed.ok) return { ok: false, stage: 'assessment', issues: assessed.issues };
  const { output, adapter } = assessed.value;
  if (adapter.contract !== anchor.contract) return { ok: false, stage: 'assessment', issues: [{ code: 'unsupported-version', pointer: '/schema', message: `the anchor is for ${anchor.contract}, the output is ${adapter.contract}` }] };
  const allowUnavailableDocuments = request.allowUnavailableDocuments === true;

  // The validated, frozen output is verified, not the value of the request: what is assessed is what is verified.
  let lineage: VerifiedAdapterFreshness['lineage'];
  if (anchor.contract === M1_OVERLAY_ADAPTER_SCHEMA) {
    const { runId, documentSelection } = anchor;
    const verified = await verifyM1AdapterLineage({ store, runId, output, allowUnavailableDocuments, ...(documentSelection === undefined ? {} : { documentSelection }) });
    if (!verified.ok) return lineageFailure(verified);
    lineage = { contract: anchor.contract, value: verified.value };
  } else {
    const verified = await verifyGroupAdapterLineage({ store, groupManifest: anchor.groupManifest, output, allowUnavailableDocuments });
    if (!verified.ok) return lineageFailure(verified);
    lineage = { contract: anchor.contract, value: verified.value };
  }
  return { ok: true, value: Object.freeze({ ...assessed.value, basis: 'verified-lineage', lineage: Object.freeze(lineage) }) };
}
