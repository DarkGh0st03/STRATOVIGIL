// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Which evidence a scenario rests on (M7b, MC7): the profile its author
 * freezes with it, the evidence its paths may need as computed from the
 * catalog, and the decision whether the scenario can be evaluated on the
 * evidence that was found. None of the three has a result or a label. The
 * engine never receives a profile. See docs/phase-08/m7b/EVIDENCE_RELEVANCE.md.
 */
import { z } from 'zod';
import { GroupEvidenceClass } from './group-evidence.js';
import { LocalId } from './primitives.js';
import { EvidenceClass } from './snapshot.js';

export const EVIDENCE_PROFILE_SCHEMA = 'stratovigil.evidence-profile/v0.1';
export const EVIDENCE_PROFILE_LIMITS = Object.freeze({ maxGaps: 1024 });

/** One class of evidence of the snapshot or of the group evidence, as one name. */
export const EVIDENCE_KINDS: readonly string[] = Object.freeze([...EvidenceClass.options.map((c) => `snapshot:${c}`), ...GroupEvidenceClass.options.map((c) => `groups:${c}`)]);
export const EvidenceKind = z.string().refine((k) => EVIDENCE_KINDS.includes(k), 'not a class of evidence');
/** Of a gap whose class cannot be told: it counts as relevant to every scenario. */
export const UNDETERMINED_KIND = 'undetermined';

/** Something the evidence does not establish. */
export const EvidenceGap = z.strictObject({
  kind: z.union([EvidenceKind, z.literal(UNDETERMINED_KIND)]),
  /** The code of the normalizer. */
  code: z.string().regex(/^[a-z][a-z-]{0,63}$/),
  /** The key the normalizer has for what the gap is about. */
  subject: z.string().min(1).max(8192),
});

const ascending = (list: readonly string[]): boolean => list.every((x, i) => i === 0 || (list[i - 1] ?? '') < x);

export const EvidenceProfile = z.strictObject({
  schema: z.literal(EVIDENCE_PROFILE_SCHEMA),
  scenarioId: LocalId,
  /** The classes its author holds for relevant, and whether the evidence has any observation of each. */
  acquisition: z
    .array(z.strictObject({ kind: EvidenceKind, state: z.enum(['observed', 'not-observed']) }))
    .max(EVIDENCE_KINDS.length)
    .refine((a) => ascending(a.map((x) => x.kind)), 'the classes are sorted, each once'),
  /** What was left out or overridden on purpose: each gap by itself, with a code for the purpose. */
  deliberate: z.array(EvidenceGap.extend({ purpose: z.enum(['omission', 'override']), reasonCode: LocalId })).max(EVIDENCE_PROFILE_LIMITS.maxGaps),
});

export type EvidenceKind = z.infer<typeof EvidenceKind>;
export type EvidenceGap = z.infer<typeof EvidenceGap>;
export type EvidenceProfile = z.infer<typeof EvidenceProfile>;
