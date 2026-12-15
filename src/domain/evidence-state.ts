// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Versioned evidence-state contracts (M4a state foundation).
 *
 * A generic, immutable record of what was observed about abstract keys
 * (subject kind, subject, attribute), with explicit provenance, for
 * defensive offline review. It carries no authorization semantics, no IAM
 * operation, no transition effect and no path: a key is an opaque triple and
 * a value is a bounded JSON scalar.
 *
 * The contracts keep apart:
 *
 * - observed records: what a declared source reported, with the reference of
 *   the original evidence bytes (RawRef or CanonicalRef) and the time of the
 *   observation. Records are append-only: no update removes or rewrites one;
 * - review annotations: hypotheses of a declared reviewer about a key. They
 *   have authority `hypothetical`, cite only observed records as basis, may
 *   be withdrawn, and never contribute to an observed status, a conflict or
 *   the observed digest;
 * - derived content (conflicts and digests), recomputed from the body by
 *   every reader: a stored value that disagrees is an integrity error.
 *
 * "Unavailable" (the source could not obtain the value) is missing data,
 * distinct from "absent" (the source reported that the value does not
 * exist) and never a contradiction. A key without any present or absent
 * observation is unknown, never absent.
 *
 * A digest identifies content; it does not authenticate a source.
 *
 * Text and numbers (M4A-S-R1, contract 0.1.1). A string of a state is
 * accepted iff the foundation can both canonicalize it (RFC 8785: no lone
 * surrogate) and decode it again (bounded decoder, I-JSON: no lone surrogate,
 * no noncharacter, length in UTF-16 code units). A number is finite and not
 * negative zero (which the canonical form would change to 0). Anything else
 * is a schema issue; nothing is normalized. Construction, update and read
 * therefore accept the same values.
 */
import { z } from 'zod';
import { CanonicalRef, RawRef } from './refs.js';
import { LocalId, Sha256Hex, TimeOrUnknown } from './primitives.js';

export const EVIDENCE_STATE_CONTRACT_VERSION = '0.1.1';
export const EVIDENCE_STATE_SCHEMA = 'stratovigil.evidence-state/v0.1';
export const EVIDENCE_STATE_SEED_SCHEMA = 'stratovigil.evidence-state-seed/v0.1';
export const EVIDENCE_STATE_UPDATE_SCHEMA = 'stratovigil.evidence-state-update/v0.1';

/** Input and output bounds. Exceeding any of them is an explicit `bounds` issue, never a truncated state. */
export const EVIDENCE_STATE_LIMITS = Object.freeze({
  maxRecords: 4096,
  maxAnnotations: 1024,
  maxSources: 256,
  maxReviewers: 64,
  maxSubjectKinds: 64,
  maxRecordsPerUpdate: 1024,
  maxAnnotationsPerUpdate: 256,
  maxWithdrawalsPerUpdate: 256,
  maxBasis: 64,
  maxGeneration: 1024,
  maxSubjectLength: 256,
  maxTextLength: 1024,
  maxIssues: 64,
  maxViewRecords: 256,
  maxConflicts: 4096,
  /** Canonical size of one serialized state and of one decoded input document. */
  maxSerializedBytes: 8 * 1024 * 1024,
  maxDepth: 16,
});

const L = EVIDENCE_STATE_LIMITS;

const isNoncharacter = (cp: number): boolean => (cp >= 0xfdd0 && cp <= 0xfdef) || (cp & 0xfffe) === 0xfffe;

/**
 * Why `value` is not a JSON text of a state, or null if it is: the first lone
 * surrogate or noncharacter, by UTF-16 offset. The same rules as the
 * foundation canonicalizer and bounded decoder (M4A-S-R1).
 */
function jsonTextProblem(value: string): string | null {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    let cp = c;
    if (c >= 0xd800 && c <= 0xdbff) {
      const low = value.charCodeAt(i + 1);
      if (!(low >= 0xdc00 && low <= 0xdfff)) return `lone high surrogate at UTF-16 offset ${String(i)}`;
      cp = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00);
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return `lone low surrogate at UTF-16 offset ${String(i)}`;
    }
    if (isNoncharacter(cp)) return `noncharacter U+${cp.toString(16).toUpperCase().padStart(4, '0')} (outside I-JSON)`;
  }
  return null;
}

/**
 * A string of at most `max` UTF-16 code units (the unit of the bounded
 * decoder; zod measures code points) that the foundation can canonicalize
 * and decode.
 */
const jsonText = (max: number, min = 0) =>
  z.string().superRefine((value, ctx) => {
    if (value.length > max) ctx.addIssue({ code: 'too_big', origin: 'string', maximum: max, inclusive: true, message: `longer than ${String(max)} UTF-16 code units` });
    if (value.length < min) ctx.addIssue({ code: 'too_small', origin: 'string', minimum: min, inclusive: true, message: `shorter than ${String(min)} UTF-16 code units` });
    const problem = jsonTextProblem(value);
    if (problem !== null) ctx.addIssue({ code: 'custom', message: `not a JSON text of a state: ${problem}` });
  });

const Text = jsonText(L.maxTextLength);
/** A finite number other than negative zero (zod 4 rejects infinities and NaN). */
const StateNumber = z.number().refine((n) => !Object.is(n, -0), 'negative zero is not accepted (the canonical form would change it to 0)');

/** An abstract key. Printable ASCII only, so that ordering and comparison are byte-exact. */
export const StateKey = z.strictObject({
  subjectKind: LocalId,
  subject: z.string().regex(/^[\x20-\x7e]{1,256}$/, 'subject must be 1-256 printable ASCII characters'),
  attribute: LocalId,
});

/** A bounded JSON scalar value: a JSON text, a finite number other than negative zero, a boolean or null. */
export const StateScalar = z.union([Text, StateNumber, z.boolean(), z.null()]);

export const PresentValue = z.strictObject({ status: z.literal('present'), value: StateScalar });
export const AbsentValue = z.strictObject({ status: z.literal('absent') });
export const UnavailableValue = z.strictObject({ status: z.literal('unavailable'), reason: jsonText(L.maxTextLength, 1) });

/** What a source reported about a key. */
export const ObservedValue = z.discriminatedUnion('status', [PresentValue, AbsentValue, UnavailableValue]);
/** What a reviewer hypothesises about a key: a value or its absence, never "unavailable". */
export const Proposition = z.discriminatedUnion('status', [PresentValue, AbsentValue]);

export const RecordProvenance = z.strictObject({
  sourceId: LocalId,
  observedAt: TimeOrUnknown,
  /** The original evidence bytes this record was read from; kept, never replaced. */
  evidence: z.union([RawRef, CanonicalRef]),
});

export const ObservedRecord = z.strictObject({
  recordId: LocalId,
  key: StateKey,
  observation: ObservedValue,
  provenance: RecordProvenance,
});

export const ReviewAnnotation = z.strictObject({
  annotationId: LocalId,
  authority: z.literal('hypothetical'),
  key: StateKey,
  proposition: Proposition,
  author: LocalId,
  rationale: Text,
  /** Observed record ids this hypothesis refers to (sorted, unique). Never another annotation. */
  basis: z.array(LocalId).max(L.maxBasis),
});

/** Declared scope: every source, reviewer and subject kind a state may reference (each list sorted, unique). */
export const StateScope = z.strictObject({
  scopeId: LocalId,
  subjectKinds: z.array(LocalId).min(1).max(L.maxSubjectKinds),
  sources: z.array(LocalId).min(1).max(L.maxSources),
  reviewers: z.array(LocalId).max(L.maxReviewers),
});

/** One key with two or more different present/absent observations. Every disagreeing value is kept with its records. */
export const StateConflict = z.strictObject({
  key: StateKey,
  values: z
    .array(z.strictObject({ observation: Proposition, records: z.array(LocalId).min(1).max(L.maxRecords) }))
    .min(2)
    .max(L.maxRecords),
});

/** Content covered by the state digest. */
export const EvidenceStateBody = z.strictObject({
  schema: z.literal(EVIDENCE_STATE_SCHEMA),
  contractVersion: z.literal(EVIDENCE_STATE_CONTRACT_VERSION),
  scope: StateScope,
  /** Digest of the state this one was derived from; null for a seed state. */
  parent: z.union([Sha256Hex, z.null()]),
  generation: z.number().int().min(0).max(L.maxGeneration),
  records: z.array(ObservedRecord).max(L.maxRecords),
  annotations: z.array(ReviewAnnotation).max(L.maxAnnotations),
});

export const EvidenceState = z.strictObject({
  ...EvidenceStateBody.shape,
  /** Derived: every key with disagreeing observations. */
  conflicts: z.array(StateConflict).max(L.maxConflicts),
  /** Derived: digest of the scope and observed records only (annotations excluded). */
  observedDigest: Sha256Hex,
  /** Derived: digest of the body; also the identity of the state. */
  stateDigest: Sha256Hex,
});

export const EvidenceStateSeed = z.strictObject({
  schema: z.literal(EVIDENCE_STATE_SEED_SCHEMA),
  scope: StateScope,
  records: z.array(ObservedRecord).max(L.maxRecords),
  annotations: z.array(ReviewAnnotation).max(L.maxAnnotations),
});

/** An append-only update: new records and annotations, and withdrawals of annotations only. */
export const EvidenceStateUpdate = z.strictObject({
  schema: z.literal(EVIDENCE_STATE_UPDATE_SCHEMA),
  /** The state digest the update was prepared against; any other base is rejected. */
  base: Sha256Hex,
  records: z.array(ObservedRecord).max(L.maxRecordsPerUpdate),
  annotations: z.array(ReviewAnnotation).max(L.maxAnnotationsPerUpdate),
  withdrawAnnotations: z.array(LocalId).max(L.maxWithdrawalsPerUpdate),
});

export const STATE_ISSUE_CODES = [
  'decode',
  'malformed',
  'bounds',
  'duplicate-id',
  'record-exists',
  'annotation-exists',
  'out-of-scope-source',
  'out-of-scope-reviewer',
  'out-of-scope-subject-kind',
  'scope-overlap',
  'unknown-basis',
  'unknown-annotation',
  'base-mismatch',
  'generation-limit',
  'integrity-mismatch',
  /** M4A-S-R2: a state argument that this module did not validate (a copy, a hand-built or forged object). */
  'unvalidated-state',
] as const;

export const StateIssue = z.strictObject({
  code: z.enum(STATE_ISSUE_CODES),
  /** JSON Pointer of the offending value in the input document. */
  pointer: z.string().max(512),
  message: Text,
});

/**
 * Read view of one key. The status is derived from observed records only;
 * hypotheses are listed apart and never change it.
 */
export const StateView = z.strictObject({
  key: StateKey,
  status: z.enum(['observed', 'conflicting', 'unknown']),
  /** The agreed observation when observed; null otherwise. */
  value: z.union([Proposition, z.null()]),
  /** Why the key is unknown: no record at all, or only unavailable records. Null otherwise. */
  unknownReason: z.union([z.enum(['no-observation', 'unavailable']), z.null()]),
  /** Present/absent records of the key (sorted), at most maxViewRecords. */
  records: z.array(LocalId).max(L.maxViewRecords),
  /** Unavailable records of the key (sorted), at most maxViewRecords. */
  unavailable: z.array(LocalId).max(L.maxViewRecords),
  truncated: z.boolean(),
  hypotheses: z
    .array(z.strictObject({ annotationId: LocalId, authority: z.literal('hypothetical'), proposition: Proposition }))
    .max(L.maxAnnotations),
});

export type StateKey = z.infer<typeof StateKey>;
export type StateScalar = z.infer<typeof StateScalar>;
export type ObservedValue = z.infer<typeof ObservedValue>;
export type Proposition = z.infer<typeof Proposition>;
export type RecordProvenance = z.infer<typeof RecordProvenance>;
export type ObservedRecord = z.infer<typeof ObservedRecord>;
export type ReviewAnnotation = z.infer<typeof ReviewAnnotation>;
export type StateScope = z.infer<typeof StateScope>;
export type StateConflict = z.infer<typeof StateConflict>;
export type EvidenceStateBody = z.infer<typeof EvidenceStateBody>;
export type EvidenceState = z.infer<typeof EvidenceState>;
export type EvidenceStateSeed = z.infer<typeof EvidenceStateSeed>;
export type EvidenceStateUpdate = z.infer<typeof EvidenceStateUpdate>;
export type StateIssueCode = (typeof STATE_ISSUE_CODES)[number];
export type StateIssue = z.infer<typeof StateIssue>;
export type StateView = z.infer<typeof StateView>;
