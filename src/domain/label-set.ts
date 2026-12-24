// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The labels of a scenario set, frozen before any run (M7b, FR28, FR39, MC8b).
 * Only `scoring` reads one. The contract says who declares to have written
 * the labels; it cannot show that the declaration is true. See
 * docs/phase-08/m7b/BENCHMARK_CONTRACTS.md.
 */
import { z } from 'zod';
import { SCENARIO_LIMITS } from './benchmark-scenario.js';
import { LocalId, Sha256Hex, Timestamp } from './primitives.js';
import { ExposedOutcome } from './request-classification.js';

export const LABEL_SET_SCHEMA = 'stratovigil.label-set/v0.1';

/** Who wrote or checked labels, as declared. `project-member` is not independent of the product. */
export const LABEL_ORIGINS = ['human', 'ai-separate-context', 'project-member'] as const;
export const LabelOrigin = z.enum(LABEL_ORIGINS);

export const ScenarioLabel = z
  .strictObject({
    scenarioId: LocalId,
    label: ExposedOutcome,
    /** Not settled by its author or its reviewer: listed, and in no metric. */
    provisional: z.boolean(),
    /** The context key a CONDITIONAL label depends on, in lower case; null when the author names none that can be compared. */
    dependsOn: z.union([z.string().regex(/^[a-z0-9:/_.+=@-]{1,1024}$/), z.null()]),
    /** Digest of the text with the reasons, which stays with its author. */
    rationaleSha256: Sha256Hex,
    sources: z.array(z.strictObject({ url: z.string().regex(/^https:\/\/[^\s]{1,2040}$/), readAt: Timestamp })).max(64),
    assumptions: z.array(z.string().min(1).max(2048)).max(64),
  })
  .refine((l) => l.label === 'CONDITIONAL' || l.dependsOn === null, { error: 'only a conditional label depends on a key', path: ['dependsOn'] });

export const LabelSet = z.strictObject({
  schema: z.literal(LABEL_SET_SCHEMA),
  /** 32 random bytes: without them the digest of a small set could be found by trying every combination of labels. */
  nonce: Sha256Hex,
  /** RFC 8785 digest of the scenario set the labels are about. */
  scenarioSetDigest: Sha256Hex,
  author: LabelOrigin,
  /** A second reader, when there was one. */
  reviewer: z.union([LabelOrigin, z.null()]),
  labels: z.array(ScenarioLabel).min(1).max(SCENARIO_LIMITS.maxScenarios),
});

export type LabelOrigin = z.infer<typeof LabelOrigin>;
export type ScenarioLabel = z.infer<typeof ScenarioLabel>;
export type LabelSet = z.infer<typeof LabelSet>;
