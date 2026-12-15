// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M2b.4 grading of request conclusions against the frozen normative
 * expectations. UNKNOWN is never a blanket pass: it counts only where it was
 * declared before the run, with its declared reason.
 */
import type { EvaluationOutcome } from '../../src/validation/index.js';

export type Normative = 'ALLOW' | 'DENY:explicit' | 'DENY:implicit' | 'UNKNOWN' | 'ERROR';
export type Category = 'exact' | 'justified-conservative' | 'unsupported';
export type Grade = Category | 'mismatch' | 'error';

export interface Expectation {
  readonly normative: Normative;
  readonly expected: Normative;
  readonly category: Category;
  readonly rationale?: string;
  readonly blockersAnyOf?: readonly string[];
  readonly obligations?: Readonly<Record<string, string>>;
  readonly errorStage?: string;
  readonly errorCode?: string;
  readonly decisive?: readonly { readonly policyClass: string; readonly sid: string }[];
  readonly mustReportIgnoredKeys?: readonly string[];
  /** Erratum v0.2.1: exact DENY basis of the conclusion. */
  readonly denyBasis?: string;
  /** Erratum v0.2.1: `conditions.conditional` of the conclusion. */
  readonly conditional?: boolean;
  /** Erratum v0.2.1: substrings of the scope limitations of the conclusion. */
  readonly scopeIncludes?: readonly string[];
}

export interface ExpectationFile {
  readonly schema: string;
  readonly vectorSets: Readonly<Record<string, { readonly file: string; readonly sha256: string }>>;
  readonly expectations: Readonly<Record<string, Expectation>>;
}

export interface Observed {
  readonly actual: Normative;
  readonly stage: string | null;
  readonly code: string | null;
  readonly blockers: readonly string[];
  readonly obligations: Readonly<Record<string, string>>;
  readonly decisive: readonly { readonly policyClass: string; readonly statementId: string | null }[];
  readonly ignoredKeys: readonly string[];
  readonly evaluatorDecision: string | null;
  readonly denyBasis: string | null;
  readonly conditional: boolean | null;
  readonly scope: string;
}

export function observe(outcome: EvaluationOutcome): Observed {
  if (outcome.kind === 'rejected') {
    return { actual: 'ERROR', stage: 'spec', code: 'request-spec-contract', blockers: [], obligations: {}, decisive: [], ignoredKeys: [], evaluatorDecision: null, denyBasis: null, conditional: null, scope: '' };
  }
  const c = outcome.conclusion;
  const r = c.result;
  const obs = c.provenance.run?.observation;
  const base = {
    blockers: c.blockers.map((b) => b.code),
    obligations: Object.fromEntries(c.obligations.map((o) => [o.obligation, o.disposition])),
    ignoredKeys: obs?.kind === 'evaluated' ? obs.ignoredContextKeys : [],
    evaluatorDecision: obs === undefined ? null : obs.kind === 'evaluated' ? obs.decision : obs.kind,
    conditional: c.conditions.conditional,
    scope: [c.scope.statement, ...c.scope.limitations].join(' | '),
  };
  if (r.kind === 'error') return { ...base, actual: 'ERROR', stage: r.stage, code: r.code, decisive: [], denyBasis: null };
  const actual: Normative = r.conclusion === 'DENY' ? (r.denyBasis === 'robust-explicit-deny' ? 'DENY:explicit' : 'DENY:implicit') : r.conclusion;
  return { ...base, actual, stage: null, code: null, decisive: r.decisive.map((d) => ({ policyClass: d.policyClass, statementId: d.statementId })), denyBasis: r.denyBasis };
}

/** v0.1 policy-class names to adapter policy classes; a v0.1 resource policy on sts:AssumeRole is the trust policy. */
function adapterClass(policyClass: string, assumeRole: boolean): string {
  if (policyClass === 'permissionsBoundary') return 'permissions-boundary';
  if (policyClass === 'vpcEndpoint') return 'vpc-endpoint';
  if (policyClass === 'resource' && assumeRole) return 'trust';
  return policyClass;
}

const DEFINITIVE = new Set<Normative>(['ALLOW', 'DENY:explicit', 'DENY:implicit']);

export interface GradeResult {
  readonly grade: Grade;
  /** A definitive conclusion that contradicts the documented outcome. */
  readonly unsound: boolean;
  readonly reasons: readonly string[];
}

export function grade(e: Expectation, o: Observed, assumeRole: boolean): GradeResult {
  const unsound = DEFINITIVE.has(o.actual) && o.actual !== e.normative;
  const reasons: string[] = [];
  if (o.actual !== e.expected) {
    reasons.push(`expected ${e.expected}, got ${o.actual}${o.stage === null ? '' : ` (${o.stage}:${o.code ?? ''})`}${o.blockers.length > 0 ? ` [${o.blockers.join(', ')}]` : ''}`);
    return { grade: o.actual === 'ERROR' ? 'error' : 'mismatch', unsound, reasons };
  }
  for (const [id, disposition] of Object.entries(e.obligations ?? {})) {
    if (o.obligations[id] !== disposition) reasons.push(`obligation ${id}: expected ${disposition}, got ${o.obligations[id] ?? 'missing'}`);
  }
  if (e.blockersAnyOf !== undefined && e.blockersAnyOf.length > 0 && !e.blockersAnyOf.some((b) => o.blockers.includes(b))) {
    reasons.push(`none of the declared blockers ${e.blockersAnyOf.join(', ')} in [${o.blockers.join(', ')}]`);
  }
  if (e.errorStage !== undefined && o.stage !== e.errorStage) reasons.push(`error stage: expected ${e.errorStage}, got ${o.stage ?? 'none'}`);
  if (e.errorCode !== undefined && o.code !== e.errorCode) reasons.push(`error code: expected ${e.errorCode}, got ${o.code ?? 'none'}`);
  for (const d of e.decisive ?? []) {
    const cls = adapterClass(d.policyClass, assumeRole);
    if (!o.decisive.some((x) => x.policyClass === cls && x.statementId === d.sid)) reasons.push(`decisive ${cls}#${d.sid} not attributed`);
  }
  for (const k of e.mustReportIgnoredKeys ?? []) if (!o.ignoredKeys.includes(k)) reasons.push(`ignored key ${k} not reported`);
  if (e.denyBasis !== undefined && o.denyBasis !== e.denyBasis) reasons.push(`deny basis: expected ${e.denyBasis}, got ${o.denyBasis ?? 'none'}`);
  if (e.conditional !== undefined && o.conditional !== e.conditional) reasons.push(`conditional: expected ${String(e.conditional)}, got ${String(o.conditional)}`);
  for (const t of e.scopeIncludes ?? []) if (!o.scope.includes(t)) reasons.push(`scope does not mention "${t}"`);
  return { grade: reasons.length === 0 ? e.category : 'mismatch', unsound, reasons };
}

export interface Summary {
  readonly total: number;
  readonly grades: Readonly<Record<Grade, number>>;
  readonly unsound: number;
  /** Graded as declared before the run (exact, justified-conservative or unsupported). */
  readonly correct: number;
  readonly definitiveDocumented: number;
  /** Definitive documented outcome answered with the same definitive conclusion. */
  readonly definitiveMatched: number;
  readonly documentedError: number;
  readonly errorMatched: number;
}

export function summarise(rows: readonly { readonly expectation: Expectation; readonly observed: Observed; readonly result: GradeResult }[]): Summary {
  const grades: Record<Grade, number> = { exact: 0, 'justified-conservative': 0, unsupported: 0, mismatch: 0, error: 0 };
  let unsound = 0;
  let definitiveDocumented = 0;
  let definitiveMatched = 0;
  let documentedError = 0;
  let errorMatched = 0;
  for (const r of rows) {
    grades[r.result.grade]++;
    if (r.result.unsound) unsound++;
    if (DEFINITIVE.has(r.expectation.normative)) {
      definitiveDocumented++;
      if (r.observed.actual === r.expectation.normative) definitiveMatched++;
    }
    if (r.expectation.normative === 'ERROR') {
      documentedError++;
      if (r.observed.actual === 'ERROR') errorMatched++;
    }
  }
  return { total: rows.length, grades, unsound, correct: grades.exact + grades['justified-conservative'] + grades.unsupported, definitiveDocumented, definitiveMatched, documentedError, errorMatched };
}
