// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Generic synthetic records for the evidence-state tests (M4a foundation).
 * Keys are abstract (`item`, `service` subjects with `colour`, `size`,
 * `enabled` attributes); nothing here models IAM, an operation or a path.
 */
import { EVIDENCE_STATE_SEED_SCHEMA, EVIDENCE_STATE_UPDATE_SCHEMA, type EvidenceState, type ObservedRecord, type ObservedValue, type Proposition, type RawRef, type ReviewAnnotation, type StateScalar, type StateScope } from '../../src/domain/index.js';
import { applyStateUpdate, createEvidenceState, type StateResult } from '../../src/evidence/index.js';
import { sha256Hex } from '../../src/foundation/index.js';

export const AT = '2026-12-01T00:00:00Z';

/** Frozen, so that no test can change the shared scope by accident. */
export const SCOPE: StateScope = Object.freeze({ scopeId: 'scope-a', subjectKinds: Object.freeze(['item', 'service']), sources: Object.freeze(['src-a', 'src-b']), reviewers: Object.freeze(['rev-1', 'rev-2']) }) as unknown as StateScope;

/** A raw reference to synthetic original evidence bytes. */
export function rawRef(label: string): RawRef {
  const bytes = new TextEncoder().encode(`synthetic evidence ${label}`);
  return { kind: 'raw', sha256: sha256Hex(bytes), size: bytes.length };
}

export const present = (value: StateScalar): { status: 'present'; value: StateScalar } => ({ status: 'present', value });
export const absent: { status: 'absent' } = { status: 'absent' };
export const unavailable = (reason = 'source timed out'): ObservedValue => ({ status: 'unavailable', reason });

export function rec(recordId: string, subject: string, attribute: string, observation: ObservedValue, opts: { source?: string; kind?: string; at?: string } = {}): ObservedRecord {
  return {
    recordId,
    key: { subjectKind: opts.kind ?? 'item', subject, attribute },
    observation,
    provenance: { sourceId: opts.source ?? 'src-a', observedAt: opts.at ?? AT, evidence: rawRef(recordId) },
  };
}

export function ann(annotationId: string, subject: string, attribute: string, proposition: Proposition, basis: string[] = [], opts: { author?: string; kind?: string } = {}): ReviewAnnotation {
  return { annotationId, authority: 'hypothetical', key: { subjectKind: opts.kind ?? 'item', subject, attribute }, proposition, author: opts.author ?? 'rev-1', rationale: 'synthetic review hypothesis', basis };
}

export const seedDoc = (records: unknown[], annotations: unknown[] = [], scope: unknown = SCOPE): Record<string, unknown> => ({ schema: EVIDENCE_STATE_SEED_SCHEMA, scope, records, annotations });

export const updateDoc = (base: string, parts: { records?: unknown[]; annotations?: unknown[]; withdraw?: unknown[] } = {}): Record<string, unknown> => ({
  schema: EVIDENCE_STATE_UPDATE_SCHEMA,
  base,
  records: parts.records ?? [],
  annotations: parts.annotations ?? [],
  withdrawAnnotations: parts.withdraw ?? [],
});

export function must<T>(r: StateResult<T>): T {
  if (!r.ok) throw new Error(`unexpected issues: ${JSON.stringify(r.issues)}`);
  return r.value;
}

export function codesOf<T>(r: StateResult<T>): string[] {
  if (r.ok) throw new Error('expected a rejection');
  return [...new Set(r.issues.map((i) => i.code))].sort();
}

export const seed = (records: unknown[], annotations: unknown[] = [], scope: unknown = SCOPE): EvidenceState => must(createEvidenceState(seedDoc(records, annotations, scope)));
export const update = (state: EvidenceState, parts: { records?: unknown[]; annotations?: unknown[]; withdraw?: unknown[] }): EvidenceState => must(applyStateUpdate(state, updateDoc(state.stateDigest, parts)));
