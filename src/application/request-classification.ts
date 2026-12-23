// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The classification of one supplied request, exposed only as far as it was
 * independently verified (M4c; MC8a).
 *
 * `classifySuppliedRequest` runs the engine and then the verifier over the
 * same inputs. `exposeClassification` verifies a classification that is
 * supplied from elsewhere. Both return the engine's claim, the verification
 * record and the outcome, which is UNKNOWN unless the claim is VERIFIED now,
 * for these inputs. A stored record is never taken in place of the
 * verification.
 *
 * An outcome is about the model: the evaluator's decision over the states the
 * context may be in, under the listed assumptions. It does not say that a
 * request is authorized, would succeed or is safe, and a CONDITIONAL one is
 * not a way to obtain access.
 */
import { CLASSIFICATION_VERIFICATION_SCHEMA, ClassificationVerification, type ArtifactRef, type ClassificationReason, type ExposedOutcome, type RequestClassification, type Snapshot } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import { classifyRequest, fragmentProfile, fragmentProfileDigest, prepareGroupSources, type GroupEvidenceSupply } from '../validation/index.js';
import { verifyRequestClassification } from '../verification/index.js';

export interface SuppliedRequestInput {
  readonly snapshot: Snapshot;
  readonly spec: unknown;
  readonly domains: readonly unknown[];
  readonly store: ArtifactStore;
  readonly evaluator: Evaluator;
  /** Evidence about the IAM groups of the account, for a request by a user; without it the policies of its groups are not known. */
  readonly groupEvidence?: GroupEvidenceSupply | undefined;
  readonly limits?: { readonly maxCells: number };
}

export interface ExposedClassification {
  readonly outcome: ExposedOutcome;
  /** The key a CONDITIONAL outcome depends on. */
  readonly dependsOn: string | null;
  /** The declarations the outcome holds under. */
  readonly assumptions: RequestClassification['assumptions'];
  /** Why there is no stronger outcome, from the engine and from the verification. */
  readonly reasons: readonly ClassificationReason[];
  /** The claim as the engine made it; its status is not the outcome. */
  readonly classification: RequestClassification;
  readonly verification: ClassificationVerification;
}
export type ExposeResult = { readonly ok: true; readonly value: ExposedClassification } | { readonly ok: false; readonly issues: readonly string[] };

/** The group evidence joined to the snapshot, the reasons why it cannot be, or undefined when none is supplied. */
const groupsOf = (input: SuppliedRequestInput): ReturnType<typeof prepareGroupSources> | undefined => (input.groupEvidence === undefined ? undefined : prepareGroupSources(input.groupEvidence, input.snapshot));

/** Verifies a supplied classification over the present inputs, and exposes what was verified. */
export async function exposeClassification(classification: RequestClassification, input: SuppliedRequestInput): Promise<ExposeResult> {
  const digest = canonicalDigest(classification);
  if (!digest.ok) return { ok: false, issues: ['classification: no canonical form'] };
  // The verifier reads the evidence; that it belongs to this snapshot is what the adapter output shows.
  const groups = groupsOf(input);
  if (groups?.ok === false) return groups;
  const read = async (ref: ArtifactRef): Promise<Uint8Array | null> => {
    const r = await input.store.read(ref);
    return r.ok ? r.value : null;
  };
  const v = await verifyRequestClassification({ classification, spec: input.spec, domains: input.domains, snapshot: input.snapshot, profileDigest: fragmentProfileDigest(fragmentProfile()), read, groupEvidence: input.groupEvidence?.evidence, evaluator: input.evaluator });
  const record = ClassificationVerification.safeParse({
    schema: CLASSIFICATION_VERIFICATION_SCHEMA,
    classificationDigest: digest.value,
    binding: classification.binding,
    verifierVersion: v.verifierVersion,
    engineStatus: classification.engineStatus,
    verificationStatus: v.status,
    outcome: v.outcome,
    dependsOn: v.dependsOn,
    evaluatorCalls: v.evaluatorCalls,
    checks: v.checks,
    authorization: 'not-established',
  });
  if (!record.success) return { ok: false, issues: ['classification: malformed'] };
  const reasons: ClassificationReason[] = [...classification.reasons];
  for (const c of v.checks) if (c.status !== 'pass') reasons.push({ code: `verification-${c.status}`, subject: c.id, source: c.detail, stage: 'verification' });
  if (v.status === 'VERIFIED' && v.outcome === 'UNKNOWN' && classification.engineStatus === 'depends-on-context') reasons.push({ code: 'condition-not-attributable', subject: 'depends-on-context', source: 'the decision does not depend on exactly one environmental key: a correlation between keys, or an unknown key, is not established', stage: 'verification' });
  return { ok: true, value: Object.freeze({ outcome: v.outcome, dependsOn: v.dependsOn, assumptions: classification.assumptions, reasons, classification, verification: record.data }) };
}

/** Classifies one supplied request and exposes what the verifier rebuilt. */
export async function classifySuppliedRequest(input: SuppliedRequestInput): Promise<ExposeResult> {
  const groups = groupsOf(input);
  if (groups?.ok === false) return groups;
  const c = await classifyRequest({ ...input, groups: groups?.value });
  return c.ok ? exposeClassification(c.value, input) : c;
}
