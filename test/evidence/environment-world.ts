// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Abstract histories for the variable-environment tests (M4a).
 * Facts have opaque names (`f-…`); slots are those of the generic overlay
 * world (`item` owners, classes `label` and `primary`). Nothing here models
 * IAM, an operation, a parameter or an effect.
 */
import type { DeclarationJustification, DomainMember, EnvironmentStep, EvidenceState, StateFreshnessAssessment, StateOverlay, SubjectReading, VariableDeclaration, VariableDomain, VariableEnvironment, VariableScope, VariableSubject } from '../../src/domain/index.js';
import { applyEnvironmentStep, createVariableEnvironment, listRequests, readSubject, type EnvironmentSupport, type VariableEnvironmentResult } from '../../src/evidence/index.js';
import { assess } from './freshness-world.js';
import { named, overlayOn, put, write } from './overlay-world.js';
import { absent, present, rec, seed, unavailable } from './state-world.js';

export interface EnvWorld {
  readonly state: EvidenceState;
  /** The seed overlay and a child of it with one hypothetical write. */
  readonly o0: StateOverlay;
  readonly o1: StateOverlay;
  readonly assessment: StateFreshnessAssessment;
  readonly support: EnvironmentSupport;
}

/** The records of the generic overlay world, and `r9`, observed more than a year before the analysis time. */
export function envState(): EvidenceState {
  return seed([
    rec('r1', 'a', 'label-x', present('red')),
    rec('r2', 'a', 'label-y', absent),
    rec('r3', 'a', 'label-z', present('blue')),
    rec('r4', 'a', 'label-z', present('green'), { source: 'src-b' }),
    rec('r5', 'a', 'primary', present('p1')),
    rec('r6', 'a', 'label-listing', present(true)),
    rec('r7', 'b', 'label-x', unavailable()),
    rec('r8', 's1', 'tag-q', present(1), { kind: 'service' }),
    rec('r9', 'c', 'note', present('old'), { at: '2025-06-01T00:00:00Z' }),
  ]);
}

export function envWorld(): EnvWorld {
  const state = envState();
  const o0 = overlayOn(state);
  const o1 = write(o0, 'w1', [put(named('a', 'label', 'w'), 'violet')]);
  const assessment = assess(state, { defaultMaxAgeSeconds: 365 * 86_400 });
  return { state, o0, o1, assessment, support: { state, overlays: [o0, o1], assessment } };
}

export const point = (o: StateOverlay): EnvironmentStep['overlay'] => ({ overlayDigest: o.overlayDigest, parent: o.parent, generation: o.generation });
export const rootOf = (w: EnvWorld, historyId = 'history-1'): Record<string, unknown> => ({ historyId, base: { stateDigest: w.state.stateDigest, observedDigest: w.state.observedDigest }, overlay: point(w.o0) });

export const fact = (name: string): VariableSubject => ({ kind: 'fact', fact: name });
export const val = (value: string | number | boolean | null): DomainMember => ({ kind: 'value', value });
export const ABSENT: DomainMember = { kind: 'absent' };

export const finite = (members: readonly DomainMember[], complete = true): VariableDomain => ({ kind: 'finite', members: [...members], completeness: complete ? { assumptionId: 'closed-list' } : null });
export const open = (known: readonly DomainMember[] = []): VariableDomain => ({ kind: 'open', known: [...known] });

const just = {
  assumption: { kind: 'declared-assumption', assumptionId: 'as-1' },
  choice: { kind: 'attacker-choice', rule: 'rule-a' },
  env: { kind: 'environment', rule: 'rule-v' },
  blocker: { kind: 'blocker', reason: 'nothing is known' },
  state: { kind: 'state' },
} as const satisfies Record<string, DeclarationJustification>;
export const J = just;

export const D = (subject: VariableSubject, value: DomainMember | null, justification: DeclarationJustification | null = just.assumption, sharing: { rule: string } | null = null, name = 'd'): VariableDeclaration => ({ classification: 'D', subject, name, justification, value, sharing });
export const A = (subject: VariableSubject, domain: VariableDomain, replaces: { variableId: string; rule: string } | null = null, justification: DeclarationJustification | null = just.choice, name = 'a'): VariableDeclaration => ({ classification: 'A', subject, name, justification, domain, replaces });
export const V = (subject: VariableSubject, domain: VariableDomain, scope: VariableScope = null, justification: DeclarationJustification | null = just.env, name = 'v'): VariableDeclaration => ({ classification: 'V', subject, name, justification, domain, scope });
export const U = (subject: VariableSubject, justification: DeclarationJustification | null = just.blocker, name = 'u'): VariableDeclaration => ({ classification: 'U', subject, name, justification, reason: 'not known' });

export const step = (overlay: StateOverlay, parts: Partial<EnvironmentStep> = {}): EnvironmentStep => ({ open: null, overlay: point(overlay), declarations: [], choices: [], conditions: [], ...parts });
export const opening = (overlay: StateOverlay, label: string, declarations: VariableDeclaration[] = [], parts: Partial<EnvironmentStep> = {}): EnvironmentStep => step(overlay, { open: { label }, declarations, ...parts });

export function got<T>(r: VariableEnvironmentResult<T>): T {
  if (!r.ok) throw new Error(`unexpected issues: ${JSON.stringify(r.issues.slice(0, 5))}`);
  return r.value;
}

export function codes<T>(r: VariableEnvironmentResult<T>): string[] {
  if (r.ok) throw new Error('expected a rejection');
  return [...new Set(r.issues.map((i) => i.code))].sort();
}

export const created = (w: EnvWorld, historyId?: string): VariableEnvironment => got(createVariableEnvironment(rootOf(w, historyId), w.support));
export const after = (w: EnvWorld, env: VariableEnvironment, ...steps: EnvironmentStep[]): VariableEnvironment => steps.reduce((e, s) => got(applyEnvironmentStep(e, s, w.support)), env);
export const run = (w: EnvWorld, ...steps: EnvironmentStep[]): VariableEnvironment => after(w, created(w), ...steps);

/** Request ids by ordinal (1-based). */
export const requests = (env: VariableEnvironment): string[] => got(listRequests(env)).map((r) => r.request);
export const req = (env: VariableEnvironment, ordinal: number): string => requests(env)[ordinal - 1] ?? 'none';

export const read = (w: EnvWorld, env: VariableEnvironment, ordinal: number, subject: VariableSubject): SubjectReading => got(readSubject(env, w.support, { request: req(env, ordinal), subject }));
/** The id of the variable in force for a subject at a request. */
export const idOf = (w: EnvWorld, env: VariableEnvironment, ordinal: number, subject: VariableSubject): string => read(w, env, ordinal, subject).variable?.variableId ?? 'none';
export const brief = (r: SubjectReading): unknown[] => [r.status, r.value, r.basis, r.unknownReason];
