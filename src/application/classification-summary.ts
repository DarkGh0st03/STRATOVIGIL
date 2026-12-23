// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What `classify` and `verify-classification` print of an exposed
 * classification (M4c; FR17, FR18, FR38, FR40). The outcome comes with what it
 * means and what it does not. The claim of the engine is not printed: it
 * holds the states the verifier replays, which are no answer for a reader.
 */
import type { ExposedOutcome, Snapshot } from '../domain/index.js';
import type { ClassificationInputs } from './classification-inputs.js';
import { conditionalStatement } from './conditional-statement.js';
import type { ExposedClassification } from './request-exposure.js';
import { requestUncertainty } from './uncertainty.js';

/** The outcome in words. No sentence says that a request is allowed without saying that it is the model that says so. */
export const OUTCOME_MEANING: Readonly<Record<ExposedOutcome, string>> = Object.freeze({
  VALIDATED: 'In the model, over the supplied evidence and under the listed assumptions, the request is allowed in every state its context may have. This is not an authorization, and it does not show that the call would succeed.',
  REJECTED: 'In the model, over the supplied evidence and under the listed assumptions, the request is denied in every state its context may have. It says nothing about any other request.',
  CONDITIONAL: 'In the model, the decision depends on one context key. The answer does not say which states give which decision, nor that the environment can take them. This is not an authorization.',
  UNKNOWN: 'The model reaches no verified conclusion; `uncertainty` says why. This is neither an allowance nor a denial.',
});

export function classificationSummary(command: 'classify' | 'verify-classification', e: ExposedClassification, about: ClassificationInputs['about'], snapshot: Snapshot): Record<string, unknown> {
  const { verification: v } = e;
  const checks = (status: 'fail' | 'inconclusive'): string[] => v.checks.filter((c) => c.status === status).map((c) => c.id);
  return {
    result: 'classification',
    command,
    published: false,
    ...about,
    outcome: e.outcome,
    meaning: OUTCOME_MEANING[e.outcome],
    dependsOn: e.dependsOn,
    authorization: 'not-established',
    assumptions: e.assumptions,
    engineStatus: v.engineStatus,
    verificationStatus: v.verificationStatus,
    failed: checks('fail'),
    inconclusive: checks('inconclusive'),
    classificationDigest: v.classificationDigest,
    conditionalStatement: conditionalStatement(e),
    uncertainty: requestUncertainty(e, snapshot),
  };
}
