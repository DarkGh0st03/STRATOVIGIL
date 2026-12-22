// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A synthetic history world (M4a): three overlays over the M1 seed of the
 * operation world, each the post-state of one documented operation on `app`,
 * and an environment with one request over each. Histories are written by
 * hand here; nothing builds, searches or executes them. The write set of
 * operation k is the one its claim names (`ws-t-k`).
 */
import { M1_ADAPTER_WRITER, TRANSITION_HISTORY_CONTRACT_VERSION, TRANSITION_HISTORY_SCHEMA, type StateOverlay, type VariableEnvironment } from '../../src/domain/index.js';
import { applyWriteSet } from '../../src/evidence/index.js';
import { D, J, V, after, created, fact, idOf, opening, open, val, type EnvWorld } from '../evidence/environment-world.js';
import { writeSetDoc } from '../evidence/overlay-world.js';
import { APP, BOB, BOUNDARY_ARN, DOC, F, M1, POLICY_ARN, assessment, claimDoc, removeOf, setOf, slotOf, transitionDoc } from './operation-world.js';

const inline = slotOf(APP, 'identity-inline', { by: 'name', name: 'added' });
const attachment = slotOf(APP, 'identity-managed-attachment', { by: 'policy-arn', policyArn: POLICY_ARN });
const boundary = slotOf(APP, 'permissions-boundary', { by: 'singleton' });

/** The writes of the three operations, in order: put an inline policy, detach POLICY_ARN, delete the boundary. */
const WRITES = [[{ op: 'put', slot: inline, value: DOC }], [{ op: 'remove', slot: attachment }], [{ op: 'remove', slot: boundary }]] as const;

/** The write set document of each operation, in order. */
export const WRITE_SETS: unknown[] = [];
function overlays(): StateOverlay[] {
  const out: StateOverlay[] = [M1.overlay];
  WRITES.forEach((w, i) => {
    const prev = out[i] as StateOverlay;
    const doc = writeSetDoc(prev.overlayDigest, `ws-t-${String(i + 1)}`, [...w], M1_ADAPTER_WRITER);
    WRITE_SETS.push(doc);
    const r = applyWriteSet(prev, doc);
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    out.push(r.value);
  });
  return out;
}
export const O = overlays();
export const HW: EnvWorld = { state: M1.state, o0: M1.overlay, o1: O[3] as StateOverlay, assessment, support: { state: M1.state, overlays: O, assessment } };

/** One request over each of the first three overlays; the first declares the document, every request declares its own copy. */
export function historyEnvironment(): VariableEnvironment {
  return after(
    HW,
    created(HW),
    opening(O[0] as StateOverlay, 'r1', [D(F.doc, val(DOC))]),
    opening(O[1] as StateOverlay, 'r2', [D(F.arn, val(POLICY_ARN))]),
    opening(O[2] as StateOverlay, 'r3', [D(F.bnd, val(BOUNDARY_ARN))]),
  );
}
export const HENV = historyEnvironment();
export const CTX = { environment: HENV, support: HW.support, m1: M1 };

/** Facts of the scoped environment: a document shared by a cited rule, one per request, and one of an open domain. */
export const SF = { shared: fact('shared-document'), own: fact('own-document'), open: fact('open-document') };

/**
 * Two requests over the seed overlay: the first declares the document three
 * ways, the second declares nothing. A per-request value is not in force at
 * the second; a shared one is; a value of an open domain is never determined.
 */
export function scopedEnvironment(): VariableEnvironment {
  return after(
    HW,
    created(HW),
    opening(O[0] as StateOverlay, 'r1', [D(SF.own, val(DOC)), D(SF.shared, val(DOC), J.assumption, { rule: 'same-history' }), V(SF.open, open([val(DOC)]), { kind: 'history-scoped', sharing: { rule: 'same-history' } })]),
    opening(O[0] as StateOverlay, 'r2'),
  );
}
export const SENV = scopedEnvironment();

/** The documented claim of operation k (1 to 3) at request `ordinal`, over overlay `base`; operation 1 reads `variable` when given. */
export function opClaim(k: 1 | 2 | 3, ordinal: number = k, base = O[k - 1] as StateOverlay, env = HENV, variable: string | null = null): Record<string, unknown> {
  const claimId = `c-${String(k)}`;
  const t = (effects: unknown[]) => transitionDoc(env, effects, [...(WRITES[k - 1] as readonly unknown[])], base, ordinal, `t-${String(k)}`);
  if (k === 1) {
    const v = variable ?? idOf(HW, env, ordinal, F.doc);
    return claimDoc('iam:PutRolePolicy', APP, { PolicyName: 'added' }, { PolicyDocument: v }, t([setOf('e-1', inline, v)]), { claimId });
  }
  if (k === 2) return claimDoc('iam:DetachRolePolicy', APP, { PolicyArn: POLICY_ARN }, {}, t([removeOf('e-1', attachment)]), { claimId });
  return claimDoc('iam:DeleteRolePermissionsBoundary', APP, {}, {}, t([removeOf('e-1', boundary)]), { claimId });
}

export const LONG_TERM = (identityId: string) => ({ identityId, session: null });
export const opStep = (stepId: string, actor: { identityId: string; session: string | null }, claim: unknown) => ({ kind: 'operation', stepId, actor, claim });
export interface Assume {
  readonly sourceIdentity?: string | null;
  readonly sessionTags?: string[];
  readonly transitiveTagKeys?: string[];
  readonly sessionPolicy?: boolean;
  readonly target?: string;
}
export const assumeStep = (stepId: string, actor: { identityId: string; session: string | null }, a: Assume = {}) => ({
  kind: 'assume-role',
  stepId,
  actor,
  target: { identityId: a.target ?? APP },
  sessionName: `session-${stepId}`,
  sourceIdentity: a.sourceIdentity ?? null,
  sessionTags: a.sessionTags ?? [],
  transitiveTagKeys: a.transitiveTagKeys ?? [],
  sessionPolicy: a.sessionPolicy ?? false,
});
export const historyDoc = (steps: unknown[], initial = BOB, extra: Record<string, unknown> = {}, env = HENV): Record<string, unknown> => ({
  schema: TRANSITION_HISTORY_SCHEMA,
  contractVersion: TRANSITION_HISTORY_CONTRACT_VERSION,
  historyId: 'h-1',
  pre: { environmentDigest: env.environmentDigest, overlayDigest: M1.overlay.overlayDigest },
  initial: { identityId: initial },
  steps,
  ...extra,
});

/** bob assumes `app` (session s1), then the three operations in order as that session. */
export const S1 = { identityId: APP, session: 's1' };
export const straight = (): Record<string, unknown> => historyDoc([assumeStep('s1', LONG_TERM(BOB)), opStep('o1', S1, opClaim(1)), opStep('o2', S1, opClaim(2)), opStep('o3', S1, opClaim(3))]);
