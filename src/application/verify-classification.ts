// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `verify-classification` command: verifies a saved claim over the supplied
 * inputs and prints what was verified. The claim is untrusted: only its
 * contract is assumed, and the outcome is the one the verifier obtains now.
 * Read-only. The engine is not reachable from this module.
 */
import { RequestClassification } from '../domain/index.js';
import { readArtefactFile, withClassificationInputs, type ClassificationInputOptions } from './classification-inputs.js';
import { classificationSummary } from './classification-summary.js';
import { fail } from './path-common.js';
import { exposeClassification } from './request-exposure.js';
import type { CommandOutcome } from './validate.js';

export interface VerifyClassificationOptions extends ClassificationInputOptions {
  /** A claim printed by `classify --output claim`. */
  readonly classification: string;
}

export function verifyClassification(options: VerifyClassificationOptions): Promise<CommandOutcome> {
  return withClassificationInputs(options, async ({ input, about }) => {
    const claim = RequestClassification.safeParse(await readArtefactFile('classification', options.classification));
    if (!claim.success) return fail('input-error', 'classification', ...claim.error.issues.slice(0, 20).map((i) => ({ path: i.path.join('/'), message: i.message })));
    const r = await exposeClassification(claim.data, input);
    if (!r.ok) return fail('input-error', 'classification', ...r.issues.map((message) => ({ code: 'not-verified', message })));
    return classificationSummary('verify-classification', r.value, about, input.snapshot);
  });
}
