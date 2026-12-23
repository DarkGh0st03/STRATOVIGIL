// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `classify` command: classifies one supplied request over an ingest run and
 * prints what was independently verified. Read-only: no run is published. It
 * takes one request and never looks for, completes or proposes another one.
 *
 * `--output claim` prints the claim of the engine instead, for
 * `verify-classification`. A claim is not an outcome.
 */
import { fail } from './path-common.js';
import { withClassificationInputs, type ClassificationInputOptions } from './classification-inputs.js';
import { classificationSummary } from './classification-summary.js';
import { classifySuppliedRequest } from './request-classification.js';
import type { CommandOutcome } from './validate.js';

export interface ClassifyOptions extends ClassificationInputOptions {
  readonly output: 'summary' | 'claim';
}

export function classify(options: ClassifyOptions): Promise<CommandOutcome> {
  return withClassificationInputs(options, async ({ input, about }) => {
    const r = await classifySuppliedRequest(input);
    if (!r.ok) return fail('input-error', 'classification', ...r.issues.map((message) => ({ code: 'not-classified', message })));
    return options.output === 'claim' ? r.value.classification : classificationSummary('classify', r.value, about, input.snapshot);
  });
}
