// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Validation rules for the MC4 mutation corpus manifest (M0-R3).
 *
 * Categories become mandatory progressively, following the roadmap: the
 * verifier seed in M3 must already reject malformed certificates, and M4c
 * requires the corpus for region omission, incompleteness and every proof
 * type (M5 completes binding and presentation). The constants below are the
 * review-controlled ceiling: a manifest may make a category mandatory EARLIER,
 * never later, and may not reorder milestones, drop categories, mark an
 * active category as not run, or claim activity for an inactive one.
 */

/** Core milestone path of the project roadmap. */
export const CANONICAL_MILESTONE_ORDER = [
  'M0', 'M2a', 'M1', 'M2b', 'M3', 'M4a', 'M4b', 'M4c', 'M4d', 'M5', 'M6', 'M7b', 'F1', 'M7c', 'M8',
] as const;

/** Latest milestone from which each category must be populated. */
export const LATEST_REQUIRED_FROM: Readonly<Record<string, string>> = {
  'omitted-region': 'M4c',
  'wrong-context-justification': 'M4c',
  'dc-without-coverage': 'M4c',
  'hidden-truncation': 'M4c',
  'state-digest-mismatch': 'M4c',
  'malformed-structure': 'M3',
};

/** Milestone in which verifier source code first appears (verifier seed). */
export const VERIFIER_SEED_MILESTONE = 'M3';

export const ALLOWED_EXPECTED_VERDICTS = ['FAILED', 'INCONCLUSIVE'] as const;

export interface CorpusCategory {
  id: string;
  description: string;
  requiredFrom: string;
  status: string;
}

export interface CorpusEntry {
  id: string;
  category: string;
  artefact: string;
  expectedVerdict: string;
  description: string;
  /** The check of the verifier that has to notice the corruption (classification entries). */
  check?: string;
}

export interface CorpusManifest {
  schema: string;
  description: string;
  milestoneOrder: string[];
  currentMilestone: string;
  allowedExpectedVerdicts: string[];
  categories: CorpusCategory[];
  entries: CorpusEntry[];
}

export interface CorpusContext {
  /** True when src/verification contains source code. */
  verifierHasSource: boolean;
  /** Resolves an entry's artefact path; returns false when it escapes the corpus or does not exist. */
  artefactExists: (artefact: string) => boolean;
}

export type CategoryState = 'NOT_RUN' | 'REQUIRED';

const order = (milestone: string): number =>
  (CANONICAL_MILESTONE_ORDER as readonly string[]).indexOf(milestone);

/** Activation state of each category for the manifest's current milestone. */
export function categoryStates(manifest: CorpusManifest): Record<string, CategoryState> {
  const current = order(manifest.currentMilestone);
  return Object.fromEntries(
    manifest.categories.map((c) => [c.id, order(c.requiredFrom) <= current ? 'REQUIRED' : 'NOT_RUN']),
  );
}

/** Returns every rule violation (empty when the manifest is valid). */
export function evaluateCorpus(manifest: CorpusManifest, context: CorpusContext): string[] {
  const problems: string[] = [];
  if (JSON.stringify(manifest.milestoneOrder) !== JSON.stringify(CANONICAL_MILESTONE_ORDER)) {
    problems.push('milestoneOrder differs from the roadmap core path');
  }
  const current = order(manifest.currentMilestone);
  if (current < 0) problems.push(`unknown currentMilestone "${manifest.currentMilestone}"`);
  if (context.verifierHasSource && current < order(VERIFIER_SEED_MILESTONE)) {
    problems.push(
      `verifier source exists but currentMilestone "${manifest.currentMilestone}" precedes ${VERIFIER_SEED_MILESTONE}`,
    );
  }
  if (JSON.stringify([...manifest.allowedExpectedVerdicts].sort()) !== JSON.stringify([...ALLOWED_EXPECTED_VERDICTS])) {
    problems.push('allowedExpectedVerdicts must be exactly FAILED and INCONCLUSIVE');
  }
  const ids = manifest.categories.map((c) => c.id);
  if (JSON.stringify([...ids].sort()) !== JSON.stringify(Object.keys(LATEST_REQUIRED_FROM).sort())) {
    problems.push(`categories must be exactly ${Object.keys(LATEST_REQUIRED_FROM).join(', ')}`);
  }
  const states = categoryStates(manifest);
  const populated = new Map<string, number>();
  for (const e of manifest.entries) populated.set(e.category, (populated.get(e.category) ?? 0) + 1);
  for (const c of manifest.categories) {
    const ceiling = LATEST_REQUIRED_FROM[c.id];
    if (c.description.trim() === '') problems.push(`${c.id}: missing description`);
    if (order(c.requiredFrom) < 0) {
      problems.push(`${c.id}: unknown requiredFrom "${c.requiredFrom}"`);
      continue;
    }
    if (ceiling !== undefined && order(c.requiredFrom) > order(ceiling)) {
      problems.push(`${c.id}: requiredFrom ${c.requiredFrom} is later than the approved ${ceiling}`);
    }
    const expected = states[c.id];
    if (c.status !== expected) {
      problems.push(`${c.id}: status ${c.status} but the category is ${String(expected)} at ${manifest.currentMilestone}`);
    }
    if (expected === 'REQUIRED' && (populated.get(c.id) ?? 0) === 0) {
      problems.push(`${c.id}: mandatory since ${c.requiredFrom} but has no corpus entry`);
    }
  }
  const entryIds = new Set<string>();
  for (const e of manifest.entries) {
    if (entryIds.has(e.id)) problems.push(`${e.id}: duplicate entry id`);
    entryIds.add(e.id);
    if (!ids.includes(e.category)) problems.push(`${e.id}: unknown category "${e.category}"`);
    if (!(ALLOWED_EXPECTED_VERDICTS as readonly string[]).includes(e.expectedVerdict)) {
      problems.push(`${e.id}: expected verdict ${e.expectedVerdict} is not allowed`);
    }
    if (e.description.trim() === '') problems.push(`${e.id}: missing description`);
    if (!context.artefactExists(e.artefact)) problems.push(`${e.id}: artefact ${e.artefact} missing or outside the corpus`);
  }
  return problems;
}
