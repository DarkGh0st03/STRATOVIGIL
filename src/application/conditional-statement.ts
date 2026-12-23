// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The statement of a CONDITIONAL outcome (M4c; FR17, FR18, MC1, MC8a), made
 * only from a request classification that was verified as conditional. The
 * classification itself carries witnesses, because the verifier replays them;
 * the statement carries none. A history gets no statement.
 */
import { CONDITIONAL_LIMITATIONS, CONDITIONAL_STATEMENT_SCHEMA, ConditionalStatement } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import type { ExposedClassification } from './request-exposure.js';

/** The statement, or null when the outcome is not a verified CONDITIONAL one. */
export function conditionalStatement(e: Pick<ExposedClassification, 'outcome' | 'dependsOn' | 'classification' | 'verification'>): ConditionalStatement | null {
  const { classification, verification, dependsOn } = e;
  if (e.outcome !== 'CONDITIONAL' || verification.verificationStatus !== 'VERIFIED' || verification.outcome !== 'CONDITIONAL') return null;
  // The record has to be the one of this claim, and about this key.
  const digest = canonicalDigest(classification);
  if (!digest.ok || digest.value !== verification.classificationDigest || dependsOn === null || dependsOn !== verification.dependsOn) return null;
  return Object.freeze(
    ConditionalStatement.parse({
      schema: CONDITIONAL_STATEMENT_SCHEMA,
      scope: 'request',
      binding: classification.binding,
      classificationDigest: digest.value,
      dependsOn,
      assumptions: classification.assumptions,
      limitations: CONDITIONAL_LIMITATIONS,
      authorization: 'not-established',
    }),
  );
}
