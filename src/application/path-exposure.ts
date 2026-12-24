// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The outcome of a declared candidate path of several steps, exposed only as
 * far as it was verified (M4d; MC8a). The caller supplies the candidate, the
 * stored history, its requests, the classification and the binding. The
 * history, the classification and the binding are all verified now, over the
 * same inputs. The engine is not imported. Reads only.
 *
 * The outcome is about the declared path in the model. It is not an
 * authorization, does not say that the path could be walked, and says nothing
 * about any other path to the same goal.
 */
import { CandidatePath, PATH_BINDING_VERIFICATION_SCHEMA, PathBinding, PathBindingVerification, type ExposedOutcome } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import { PATH_BINDING_VERIFIER_VERSION, verifyPathBinding } from '../verification/index.js';
import { exposeOpened, openHistory, type ExposedHistoryClassification, type OpenedHistory, type SuppliedHistoryRequests } from './history-exposure.js';

export interface SuppliedPath extends SuppliedHistoryRequests {
  /** The candidate path as a caller declares it. */
  readonly candidate: unknown;
}
export interface ExposedPath {
  readonly outcome: ExposedOutcome;
  readonly dependsOn: string | null;
  readonly binding: PathBinding;
  readonly verification: PathBindingVerification;
  /** What the history has, for a reader: it is not the outcome of the path when the path is not bound. */
  readonly history: ExposedHistoryClassification;
}
export type ExposePathResult = { readonly ok: true; readonly value: ExposedPath } | { readonly ok: false; readonly issues: readonly string[] };

export async function exposeOpenedPath(binding: unknown, classification: unknown, o: OpenedHistory, p: SuppliedPath): Promise<ExposePathResult> {
  if (!CandidatePath.safeParse(p.candidate).success) return { ok: false, issues: ['candidate: does not follow its contract'] };
  const claim = PathBinding.safeParse(binding);
  const history = await exposeOpened(classification, o, p);
  if (!history.ok) return history;
  const [bindingDigest, classificationDigest] = [canonicalDigest(binding), canonicalDigest(classification)];
  if (!claim.success || !bindingDigest.ok || !classificationDigest.ok) return { ok: false, issues: ['binding: malformed'] };
  const { record, context } = o.history;
  const verdict = verifyPathBinding({
    binding: claim.data,
    candidate: p.candidate,
    history: o.history.history,
    suppliedHistory: record.suppliedHistory,
    startOverlay: record.context.startOverlay,
    seedOverlayDigest: context.m1.overlay.overlayDigest,
    snapshot: o.snapshot,
    requests: p.requests,
    documents: p.documents,
    classified: { outcome: history.value.outcome, dependsOn: history.value.dependsOn },
  });
  const verification = PathBindingVerification.parse({ schema: PATH_BINDING_VERIFICATION_SCHEMA, bindingDigest: bindingDigest.value, classificationDigest: classificationDigest.value, verifierVersion: PATH_BINDING_VERIFIER_VERSION, ...verdict, authorization: 'not-established' });
  return { ok: true, value: Object.freeze({ outcome: verdict.outcome, dependsOn: verdict.dependsOn, binding: claim.data, verification, history: history.value }) };
}

/** Verifies a binding and a classification supplied from elsewhere over the present candidate, history and requests. */
export async function exposePath(binding: unknown, classification: unknown, p: SuppliedPath): Promise<ExposePathResult> {
  const o = await openHistory(p);
  return o.ok ? exposeOpenedPath(binding, classification, o.value, p) : o;
}
