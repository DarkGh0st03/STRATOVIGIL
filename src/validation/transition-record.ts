// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The engine record of a checked transition history (M4a).
 *
 * `recordTransitionHistory` checks a supplied history with the history
 * checker and writes what it concluded, bound to the history, the
 * environment and the evidence state of the M1 adapter output, with its own
 * digest. The record is what the independent verifier reconstructs; it adds
 * nothing to the conclusion and drops nothing from it. A refused history is
 * recorded by its issue codes. Pure. See
 * docs/phase-08/m4a/HISTORY_VERIFICATION_MODEL.md.
 */
import { TRANSITION_HISTORY_RECORD_SCHEMA, TransitionHistory, type HistoryConclusion, type TransitionHistoryRecord } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import { OPERATION_CATALOG_VERSION } from '../transitions/index.js';
import { OPERATION_INTERPRETER_VERSION, type OperationContext } from './operational-transition.js';
import { TRANSITION_HISTORY_CHECKER_VERSION, checkTransitionHistory, type HistoryOutcome } from './transition-history.js';

export const TRANSITION_RECORD_VERSION = '0.1.0';

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

function digestOf(value: unknown): string {
  const d = canonicalDigest(value);
  if (!d.ok) throw new Error(`transition record: not canonicalizable: ${d.error}`);
  return d.value;
}

function conclusionOf(o: HistoryOutcome): HistoryConclusion {
  const base = { historyId: o.historyId, steps: o.steps.map((s) => (s.kind === 'operation' ? { ...s, undischarged: [...s.undischarged] } : s.kind === 'read-object' ? { ...s } : { ...s, principal: { ...s.principal, transitiveTagKeys: [...s.principal.transitiveTagKeys] } })) };
  switch (o.outcome) {
    case 'consistent':
      return { outcome: 'consistent', ...base, final: { principal: { ...o.final.principal, transitiveTagKeys: [...o.final.principal.transitiveTagKeys] }, overlayDigest: o.final.overlayDigest }, undischarged: [...o.undischarged], authority: 'hypothetical' };
    case 'constraint-violated':
      return { outcome: 'constraint-violated', ...base, violation: { ...o.violation, sources: [...o.violation.sources] }, unchecked: [...o.unchecked] };
    case 'unknown':
      return { outcome: 'unknown', ...base, reasons: o.reasons.map((r) => ({ stepId: r.stepId, reason: r.reason, detail: [...r.detail] })), unchecked: [...o.unchecked] };
  }
}

/** Checks a supplied history and records the conclusion. */
export function recordTransitionHistory(value: unknown, context: OperationContext): TransitionHistoryRecord {
  const parsed = TransitionHistory.safeParse(value);
  const historyDigest = parsed.success ? digestOf(parsed.data) : null;
  const r = checkTransitionHistory(value, context);
  const conclusion: HistoryConclusion = r.ok ? conclusionOf(r.value) : { outcome: 'refused', codes: [...new Set(r.issues.map((i) => (i.claimCode === null ? i.code : `${i.code}:${i.claimCode}`)))].sort() };
  const body = {
    schema: TRANSITION_HISTORY_RECORD_SCHEMA,
    historyDigest,
    environmentDigest: context.environment.environmentDigest,
    m1StateDigest: context.m1.state.stateDigest,
    versions: { catalog: OPERATION_CATALOG_VERSION, interpreter: OPERATION_INTERPRETER_VERSION, checker: TRANSITION_HISTORY_CHECKER_VERSION },
    conclusion,
  } as const;
  return deepFreeze({ ...body, recordDigest: digestOf(body) });
}
