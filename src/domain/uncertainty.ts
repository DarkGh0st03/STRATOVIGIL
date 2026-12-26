// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What keeps a classification from a stronger outcome, in one form for
 * requests and histories (M4c; FR40): a class, the code of the stage that
 * found it, what it is about and where it comes from, and the bounds that
 * were reached. A report explains an outcome; it never gives one.
 * See docs/phase-08/m4c/UNCERTAINTY_MODEL.md.
 */
import { z } from 'zod';
import { LocalId, Sha256Hex } from './primitives.js';
import { ExposedOutcome } from './request-classification.js';

export const UNCERTAINTY_REPORT_SCHEMA = 'stratovigil.uncertainty-report/v0.1';
export const UNCERTAINTY_LIMITS = Object.freeze({ maxEntries: 1024 });

export const UNCERTAINTY_CLASSES = [
  /** A constraint that persists in the history is violated. */
  'constraint-failure',
  /** Evidence is missing, stale or not complete. */
  'incomplete-evidence',
  /** A policy, condition, operation or source outside what is modelled. */
  'unsupported-semantics',
  /** Two pieces of evidence, or evidence and a declaration, exclude each other. */
  'contradictory-observations',
  /** The state after a step, or the history itself, is not established. */
  'unverifiable-state-change',
  /** Values of the request context are not known, or cannot be attributed. */
  'context-gap',
  /** A declared bound was reached: something was not looked at. */
  'budget-exhausted',
  /** The evaluator gave no usable answer. */
  'evaluator-failure',
  /** The verifier refuted the claim or could not rebuild it. */
  'verification-failure',
  /** The supplied request is missing, malformed or not the act of its step. */
  'input-mismatch',
  /** A code this table does not know. It counts like every other one. */
  'unclassified',
] as const;
export const UncertaintyClass = z.enum(UNCERTAINTY_CLASSES);
export type UncertaintyClass = z.infer<typeof UncertaintyClass>;

/** The class of every code; a code of an earlier stage carries that stage before a colon. */
export const UNCERTAINTY_CODES: Readonly<Record<string, UncertaintyClass>> = Object.freeze({
  'constraint-violated': 'constraint-failure',
  'source-not-complete': 'incomplete-evidence',
  'deny-sources-incomplete': 'incomplete-evidence',
  'denying-class-incomplete': 'incomplete-evidence',
  'grant-sources-incomplete': 'incomplete-evidence',
  'inherited-deny-possible': 'incomplete-evidence',
  'inherited-grant-possible': 'incomplete-evidence',
  'document-unavailable': 'incomplete-evidence',
  'raw-document-required': 'incomplete-evidence',
  'principal-not-current': 'incomplete-evidence',
  'session-not-current': 'incomplete-evidence',
  'session-role-unknown': 'incomplete-evidence',
  'resource-account-not-evidenced': 'incomplete-evidence',
  'no-facts': 'incomplete-evidence',
  'target-not-current': 'incomplete-evidence',
  'action-not-supported': 'unsupported-semantics',
  'no-registry-entry': 'unsupported-semantics',
  'target-in-another-account': 'unsupported-semantics',
  'target-not-modifiable': 'unsupported-semantics',
  'launch-resource-name': 'unsupported-semantics',
  'object-owner-not-declared': 'incomplete-evidence',
  'network-not-derived': 'incomplete-evidence',
  'stand-in-named': 'unsupported-semantics',
  'additional-permission-not-modelled': 'unsupported-semantics',
  'permission-not-documented': 'unsupported-semantics',
  'permission-in-one-policy': 'unsupported-semantics',
  'service-trust-not-established': 'unsupported-semantics',
  'notprincipal-not-established': 'unsupported-semantics',
  'principal-id-not-established': 'unsupported-semantics',
  'principal-arn-not-established': 'unsupported-semantics',
  'endpoint-principal-not-read': 'unsupported-semantics',
  'set-operator-missing': 'unsupported-semantics',
  'unmodelled-deny-source': 'unsupported-semantics',
  'unmodelled-grant-source': 'unsupported-semantics',
  'session-arn-grant': 'unsupported-semantics',
  'condition-not-read': 'unsupported-semantics',
  'statement-not-read': 'unsupported-semantics',
  'key-not-split': 'unsupported-semantics',
  'regions-not-provable': 'unsupported-semantics',
  'deny-not-robust': 'unsupported-semantics',
  'context-inconsistent-with-evidence': 'contradictory-observations',
  'context-inconsistent-with-key-applicability': 'contradictory-observations',
  'context-declared-twice': 'contradictory-observations',
  'domain-for-determined-key': 'contradictory-observations',
  'domain-against-evidence': 'contradictory-observations',
  'object-owner-not-applicable': 'contradictory-observations',
  'network-evidence-contradicted': 'contradictory-observations',
  'key-grants-not-applicable': 'contradictory-observations',
  'document-mismatch': 'contradictory-observations',
  'partition-mismatch': 'contradictory-observations',
  'session-name-mismatch': 'contradictory-observations',
  'session-role-mismatch': 'contradictory-observations',
  'resource-account-mismatch': 'contradictory-observations',
  'history-not-established': 'unverifiable-state-change',
  'state-not-projected': 'unverifiable-state-change',
  'material-unknown-key': 'context-gap',
  'ignored-context-key': 'context-gap',
  'strict-residual': 'context-gap',
  'condition-not-attributable': 'context-gap',
  'several-positions-depend': 'context-gap',
  'cell-budget': 'budget-exhausted',
  'policy-budget': 'budget-exhausted',
  'history-cell-budget': 'budget-exhausted',
  'reasons-truncated': 'budget-exhausted',
  'policy-count-bound': 'budget-exhausted',
  'context-bound': 'budget-exhausted',
  'context-key-form': 'unsupported-semantics',
  'not-evaluated': 'evaluator-failure',
  'evaluator-attribution-inconsistent': 'evaluator-failure',
  'grant-attribution-unverified': 'evaluator-failure',
  'verification-fail': 'verification-failure',
  'verification-inconclusive': 'verification-failure',
  'no-request': 'input-mismatch',
  'request-malformed': 'input-mismatch',
  'request-mismatch': 'input-mismatch',
  'request-not-classified': 'input-mismatch',
  'action-resource-mismatch': 'input-mismatch',
  'resource-invalid': 'input-mismatch',
  // Codes of a path of one step.
  'candidate-not-found': 'input-mismatch',
  'candidate-input-error': 'input-mismatch',
  'candidate-binding': 'input-mismatch',
  'invalid-fixed-request': 'input-mismatch',
  'request-spec-rejected': 'input-mismatch',
  'conditions-not-declared': 'input-mismatch',
  'candidate-state-unmodelled': 'unsupported-semantics',
  'initial-state-not-established': 'unverifiable-state-change',
  'goal-not-reached': 'unverifiable-state-change',
  'deny-without-direct-basis': 'evaluator-failure',
  'denial-attribution-ambiguous': 'evaluator-failure',
});
/** The class of the codes a stage passes on from outside this table. */
const STAGE_CLASSES: Readonly<Record<string, UncertaintyClass>> = Object.freeze({ history: 'unverifiable-state-change', operational: 'evaluator-failure', evaluator: 'evaluator-failure', 'policy-validation': 'unsupported-semantics', 'request-error': 'evaluator-failure', unsupported: 'unsupported-semantics', 'precondition-unknown': 'incomplete-evidence', 'precondition-not-satisfied': 'contradictory-observations' });

export function uncertaintyClass(code: string): UncertaintyClass {
  const colon = code.indexOf(':');
  const own = code.slice(colon + 1);
  if (Object.hasOwn(UNCERTAINTY_CODES, own)) return UNCERTAINTY_CODES[own] ?? 'unclassified';
  const stage = colon < 0 ? '' : code.slice(0, colon);
  return Object.hasOwn(STAGE_CLASSES, stage) ? (STAGE_CLASSES[stage] ?? 'unclassified') : 'unclassified';
}

export const Uncertainty = z.strictObject({
  class: UncertaintyClass,
  code: z.string().min(1).max(128),
  subject: z.string().max(1024),
  source: z.string().max(1024),
  stage: z.string().max(32),
  /** The step of a history; null for the whole of it, and for a single request. */
  stepId: z.union([LocalId, z.null()]),
  /** `blocks`: the outcome is UNKNOWN with it. `recorded`: the outcome stands without what it is about. */
  bearing: z.enum(['blocks', 'recorded']),
});

export const UncertaintyReport = z
  .strictObject({
    schema: z.literal(UNCERTAINTY_REPORT_SCHEMA),
    scope: z.enum(['request', 'history']),
    classificationDigest: Sha256Hex,
    outcome: ExposedOutcome,
    /** Cells used and allowed; `reached` when a bound of any kind left something out. */
    cells: z.strictObject({ used: z.number().int().min(0), limit: z.number().int().min(1), reached: z.boolean() }),
    entries: z.array(Uncertainty).max(UNCERTAINTY_LIMITS.maxEntries),
    /** How many entries there are, listed or not. */
    total: z.number().int().min(0),
    /** Steps without a verified outcome of their own. */
    openSteps: z.array(LocalId).max(64),
  })
  .superRefine((r, ctx) => {
    const issue = (message: string, path: string): void => {
      ctx.addIssue({ code: 'custom', message, path: [path] });
    };
    if ((r.outcome === 'UNKNOWN') !== r.entries.some((e) => e.bearing === 'blocks')) issue('an unknown outcome, and only one, has something that blocks', 'entries');
    if (r.cells.reached && (r.outcome === 'VALIDATED' || r.outcome === 'CONDITIONAL')) issue('nothing is allowed after a bound was reached', 'cells');
    if (r.total < r.entries.length || (r.total > r.entries.length && r.entries.length < UNCERTAINTY_LIMITS.maxEntries)) issue('the entries left out are counted', 'total');
  });
export type Uncertainty = z.infer<typeof Uncertainty>;
export type UncertaintyReport = z.infer<typeof UncertaintyReport>;
