// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The uncertainty report of an exposed classification (M4c; FR40): every
 * reason of the engine and of the verifier, with its class and its step. It
 * reads what was exposed and changes no outcome. A reason about conflicting
 * evidence is told from one about missing evidence by the conflicts the
 * snapshot records for a policy slot, and by the state the resolver gives for
 * an identity. Other conflicts have the class of missing evidence, because
 * their reason does not name what disagrees.
 */
import { UNCERTAINTY_LIMITS, UNCERTAINTY_REPORT_SCHEMA, UncertaintyReport, uncertaintyClass, type ClassificationReason, type Snapshot, type Uncertainty } from '../domain/index.js';
import type { ExposedHistoryClassification } from './history-classification.js';
import type { ExposedClassification } from './request-classification.js';

type Found = readonly [stepId: string | null, reason: ClassificationReason];
/** The conflicts of the snapshot the classification is about. */
export type EvidenceConflicts = Pick<Snapshot, 'conflicts'>;

function entry([stepId, r]: Found, blocks: boolean, { conflicts }: EvidenceConflicts): Uncertainty {
  const known = uncertaintyClass(r.code);
  const conflict = known === 'incomplete-evidence' && (/\(conflict,/u.test(`${r.subject} ${r.source}`) || conflicts.some((c) => r.source.startsWith(`${c.subject}: `)));
  return { class: conflict ? 'contradictory-observations' : known, code: r.code, subject: r.subject, source: r.source, stage: r.stage, stepId, bearing: blocks ? 'blocks' : 'recorded' };
}
const checked = (checks: readonly { readonly id: string; readonly status: string; readonly detail: string }[]): ClassificationReason[] =>
  checks.filter((c) => c.status !== 'pass').map((c) => ({ code: `verification-${c.status}`, subject: c.id, source: c.detail, stage: 'verification' }));

function report(p: Pick<UncertaintyReport, 'scope' | 'classificationDigest' | 'outcome' | 'openSteps'> & { readonly used: number; readonly limit: number }, found: readonly Found[], evidence: EvidenceConflicts): UncertaintyReport {
  const entries = found.map((f) => entry(f, p.outcome === 'UNKNOWN', evidence));
  return Object.freeze(
    UncertaintyReport.parse({
      schema: UNCERTAINTY_REPORT_SCHEMA,
      scope: p.scope,
      classificationDigest: p.classificationDigest,
      outcome: p.outcome,
      cells: { used: p.used, limit: p.limit, reached: entries.some((e) => e.class === 'budget-exhausted') },
      entries: entries.slice(0, UNCERTAINTY_LIMITS.maxEntries),
      total: entries.length,
      openSteps: p.openSteps,
    }),
  );
}

/** Why one supplied request has no stronger outcome. */
export function requestUncertainty(e: ExposedClassification, evidence: EvidenceConflicts): UncertaintyReport {
  return report({ scope: 'request', classificationDigest: e.verification.classificationDigest, outcome: e.outcome, openSteps: [], used: e.classification.cells.length, limit: e.classification.limits.maxCells }, e.reasons.map((r): Found => [null, r]), evidence);
}

/** Why a supplied history has no stronger outcome, by step. */
export function historyUncertainty(e: ExposedHistoryClassification, evidence: EvidenceConflicts): UncertaintyReport {
  const { classification: c, verification: v } = e;
  const found: Found[] = [
    // `position-unknown` only points at a position, whose own reasons follow.
    ...c.reasons.filter((r) => r.code !== 'position-unknown').map((r): Found => [null, r]),
    ...c.positions.flatMap((p) => [...p.reasons, ...(p.classification?.reasons ?? [])].map((r): Found => [p.stepId, r])),
    ...checked(v.checks).map((r): Found => [null, r]),
    ...v.positions.filter((p) => p.status !== 'VERIFIED').map((p): Found => [p.stepId, { code: p.status === 'FAILED' ? 'verification-fail' : 'verification-inconclusive', subject: p.stepId, source: p.detail, stage: 'verification' }]),
  ];
  if (v.verificationStatus === 'VERIFIED' && e.outcome === 'UNKNOWN' && c.engineStatus === 'depends-on-context') found.push([c.decidedBy, { code: 'condition-not-attributable', subject: 'depends-on-context', source: 'the decision does not depend on exactly one environmental key', stage: 'verification' }]);
  const open = c.positions.map((p) => p.stepId).filter((id) => (v.positions.find((p) => p.stepId === id)?.outcome ?? 'UNKNOWN') === 'UNKNOWN');
  return report({ scope: 'history', classificationDigest: v.classificationDigest, outcome: e.outcome, openSteps: open, used: c.cells, limit: c.limits.maxCells }, found, evidence);
}
