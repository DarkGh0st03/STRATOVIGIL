// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a benchmark runs (M7b, MC8b): a frozen scenario and the sorted set of
 * scenarios. Neither has a place for a label, an expected outcome, a reason or
 * a difficulty, and neither admits free text. See
 * docs/phase-08/m7b/BENCHMARK_CONTRACTS.md.
 */
import { z } from 'zod';
import { LocalId, Sha256Hex } from './primitives.js';
import type { ExposedOutcome } from './request-classification.js';

export const SCENARIO_SCHEMA = 'stratovigil.scenario/v0.1';
/** The file that makes a directory a scenario. */
export const SCENARIO_FILE = 'scenario.json';
export const SCENARIO_SET_SCHEMA = 'stratovigil.scenario-set/v0.1';
export const SCENARIO_LIMITS = Object.freeze({ maxScenarios: 256, maxPaths: 64, maxFiles: 4096 });

/** One file of a scenario: its name below the directory of its scenario and the digest of its bytes. */
export const ScenarioFile = z.strictObject({
  name: z.string().regex(/^(?!.*(?:^|\/)\.)[A-Za-z0-9._-]{1,128}(?:\/[A-Za-z0-9._-]{1,128}){0,7}$/, 'not a plain relative name'),
  sha256: Sha256Hex,
  size: z.number().int().min(0),
});

const names = (files: readonly { readonly name: string }[]): readonly string[] => files.map((f) => f.name);
const ascending = (list: readonly string[]): boolean => list.every((x, i) => i === 0 || (list[i - 1] ?? '') < x);
const Files = z.array(ScenarioFile).min(1).max(SCENARIO_LIMITS.maxFiles).refine((f) => ascending(names(f)), 'the files are sorted by name, each once');

export const Scenario = z.strictObject({
  schema: z.literal(SCENARIO_SCHEMA),
  scenarioId: LocalId,
  family: LocalId,
  variant: LocalId,
  origin: z.literal('synthetic'),
  /** The evidence bundle with its documents, and the configuration it is ingested with. */
  evidence: z.strictObject({ files: Files, config: ScenarioFile }),
  /** The group evidence with its documents and its configuration; null when there is none. */
  groups: z.union([z.strictObject({ files: Files, config: ScenarioFile }), z.null()]),
  /** The declared paths (`path-spec`): one for each value the scenario leaves to who acts. */
  paths: z.array(ScenarioFile).min(1).max(SCENARIO_LIMITS.maxPaths).refine((f) => ascending(names(f)), 'the paths are sorted by name, each once'),
  /** RFC 8785 digest of the evidence profile that was frozen with the scenario. */
  evidenceProfileDigest: Sha256Hex,
});

export const ScenarioSet = z.strictObject({
  schema: z.literal(SCENARIO_SET_SCHEMA),
  setId: LocalId,
  scenarios: z
    .array(z.strictObject({ scenarioId: LocalId, scenarioDigest: Sha256Hex, evidenceProfileDigest: Sha256Hex }))
    .min(1)
    .max(SCENARIO_LIMITS.maxScenarios)
    .refine((s) => ascending(s.map((x) => x.scenarioId)), 'the scenarios are sorted by id, each once'),
});

/** Names that say what a result should be. No configuration of a run may use one, whatever is written under it. */
const LABEL_FIELD = /^(?:labels?|expected.*|(?:ground)?truth|rationale|verdict|answers?|solution)$/;

/** The place of the first field with such a name at any depth, in any case and with any separators, or null. */
export function labelFieldIn(value: unknown, at = ''): string | null {
  if (typeof value !== 'object' || value === null) return null;
  for (const [key, inner] of Object.entries(value)) {
    const place = `${at}/${key}`;
    if (!Array.isArray(value) && LABEL_FIELD.test(key.toLowerCase().replaceAll(/[^a-z]/g, ''))) return place;
    const found = labelFieldIn(inner, place);
    if (found !== null) return found;
  }
  return null;
}

const TELLING: ReadonlySet<string> = new Set(['label', 'labels', 'expected', 'truth', 'verdict', 'answer', 'validated', 'conditional', 'rejected', 'unknown']);
/** The first name in a scenario, of itself or of a file, with a word that says what its result should be, or null. */
export function tellingNameIn({ scenarioId, family, variant, evidence, groups, paths }: Scenario): string | null {
  const files = [...evidence.files, evidence.config, ...(groups === null ? [] : [...groups.files, groups.config]), ...paths];
  return [scenarioId, family, variant, ...names(files)].find((name) => name.toLowerCase().split(/[^a-z]+/).some((word) => TELLING.has(word))) ?? null;
}

/**
 * The outcome of a scenario from those of its paths. The paths differ in what
 * who acts may choose, so one that holds is enough, and a refutation needs
 * all of them.
 */
export function outcomeOverPaths(paths: readonly ExposedOutcome[]): ExposedOutcome {
  for (const outcome of ['VALIDATED', 'CONDITIONAL'] as const) if (paths.includes(outcome)) return outcome;
  return paths.length > 0 && paths.every((o) => o === 'REJECTED') ? 'REJECTED' : 'UNKNOWN';
}

export type ScenarioFile = z.infer<typeof ScenarioFile>;
export type Scenario = z.infer<typeof Scenario>;
export type ScenarioSet = z.infer<typeof ScenarioSet>;
