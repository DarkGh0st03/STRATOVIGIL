// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A classification of a supplied history, exposed only as far as it was
 * independently verified (M4c; MC8a).
 *
 * The history is opened through `requireVerifiedHistory`: without a record
 * that is VERIFIED now, in this context, by this build, nothing is
 * classified. The outcome is about the model: whether the supplied requests
 * are allowed in the states the supplied history supposes. It does not say
 * that a step is authorized, would succeed or was performed, and nothing
 * here proposes another history. The engine is not imported: its claim is an
 * input. Reads only.
 */
import { HISTORY_CLASSIFICATION_VERIFICATION_SCHEMA, HistoryClassification, HistoryClassificationVerification, Snapshot, currentFragmentProfileDigest, type ArtifactRef, type ExposedOutcome } from '../domain/index.js';
import { bindGroupEvidenceSupply, type GroupEvidenceSupply } from '../evidence/index.js';
import { canonicalDigest } from '../foundation/index.js';
import type { Evaluator } from '../ports/index.js';
import { HISTORY_CLASSIFICATION_VERIFIER_VERSION, verifyHistoryClassification } from '../verification/index.js';
import { requireVerifiedHistory, type VerifiedHistoryRequest, type VerifiedSuppliedHistory } from './supplied-history.js';

export interface SuppliedHistoryRequests extends VerifiedHistoryRequest {
  /** The snapshot the adapter output of the history was made from; checked by digest. */
  readonly snapshot: unknown;
  readonly requests: readonly unknown[];
  readonly documents: readonly unknown[];
  readonly evaluator: Evaluator;
  /** Evidence about the IAM groups of the account, joined to the base snapshot; without it the policies of a user's groups are not known. */
  readonly groupEvidence?: GroupEvidenceSupply | undefined;
  readonly limits?: { readonly maxCells: number };
}
export interface ExposedHistoryClassification {
  readonly outcome: ExposedOutcome;
  readonly dependsOn: string | null;
  /** The preconditions of the steps nothing here decides: that calls succeed, that changes are visible. */
  readonly undischarged: readonly string[];
  /** The claim of the engine; its status is not the outcome. */
  readonly classification: HistoryClassification;
  readonly verification: HistoryClassificationVerification;
}
export type ExposeHistoryResult = { readonly ok: true; readonly value: ExposedHistoryClassification } | { readonly ok: false; readonly issues: readonly string[] };

/** The history, verified now, and the snapshot it is about. */
export interface OpenedHistory {
  readonly history: VerifiedSuppliedHistory;
  readonly snapshot: Snapshot;
}
type Opened = { readonly ok: true; readonly value: OpenedHistory } | { readonly ok: false; readonly issues: readonly string[] };
/** Opens the history of a request for a classification, or says why nothing can be classified. */
export async function openHistory(p: SuppliedHistoryRequests): Promise<Opened> {
  const h = await requireVerifiedHistory(p);
  if (!h.ok) return { ok: false, issues: [`history: ${h.status}: ${h.issue.code}: ${h.issue.message}`] };
  const snapshot = Snapshot.safeParse(p.snapshot);
  if (!snapshot.success) return { ok: false, issues: ['snapshot: does not follow its contract'] };
  if (p.profile.digest !== currentFragmentProfileDigest()) return { ok: false, issues: ['profile: not the one of this build'] };
  // The verifier reads the evidence; that it belongs to this snapshot is what the adapter output shows.
  const groups = p.groupEvidence === undefined ? undefined : bindGroupEvidenceSupply(p.groupEvidence, snapshot.data);
  if (groups?.ok === false) return groups;
  return { ok: true, value: { history: h.value, snapshot: snapshot.data } };
}
/** What the engine and the verifier are both given of the opened history. */
export const contextOf = (o: OpenedHistory) => ({
  history: o.history.history,
  conclusion: o.history.engineRecord.conclusion,
  references: { suppliedHistory: o.history.record.suppliedHistory, historyVerification: o.history.reference },
  m1: o.history.context.m1,
  overlays: o.history.context.support.overlays,
  snapshot: o.snapshot,
});

/** Verifies a claim about an opened history, and exposes what was verified. */
export async function exposeOpened(claim: unknown, o: OpenedHistory, p: SuppliedHistoryRequests): Promise<ExposeHistoryResult> {
  const classification = HistoryClassification.safeParse(claim);
  const digest = canonicalDigest(claim);
  if (!classification.success || !digest.ok) return { ok: false, issues: ['classification: malformed'] };
  const read = async (ref: ArtifactRef): Promise<Uint8Array | null> => {
    const r = await p.store.read(ref);
    return r.ok ? r.value : null;
  };
  const v = await verifyHistoryClassification({ ...contextOf(o), classification: classification.data, requests: p.requests, documents: p.documents, profileDigest: p.profile.digest, read, groupEvidence: p.groupEvidence?.evidence, evaluator: p.evaluator });
  const verification = HistoryClassificationVerification.parse({
    schema: HISTORY_CLASSIFICATION_VERIFICATION_SCHEMA,
    classificationDigest: digest.value,
    verifierVersion: HISTORY_CLASSIFICATION_VERIFIER_VERSION,
    engineStatus: classification.data.engineStatus,
    verificationStatus: v.status,
    outcome: v.outcome,
    dependsOn: v.dependsOn,
    checks: v.checks,
    positions: v.positions,
    authorization: 'not-established',
  });
  const { conclusion } = o.history.engineRecord;
  return { ok: true, value: Object.freeze({ outcome: v.outcome, dependsOn: v.dependsOn, undischarged: conclusion.outcome === 'consistent' ? conclusion.undischarged : [], classification: classification.data, verification }) };
}

/** Verifies a classification supplied from elsewhere over the present history and requests, and exposes what was verified. */
export async function exposeHistoryClassification(classification: unknown, p: SuppliedHistoryRequests): Promise<ExposeHistoryResult> {
  const o = await openHistory(p);
  return o.ok ? exposeOpened(classification, o.value, p) : o;
}
