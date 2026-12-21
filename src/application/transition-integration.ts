// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Read-only assessment of a stored transition (M4a): joins the derivation
 * verifier of variable environments and the checker of abstract transitions.
 *
 * 1. The environment named by a derivation manifest is verified from the
 *    store; its evidence state, overlays and assessment are rebuilt there.
 * 2. The transition is read from the store by its canonical reference and
 *    checked against that rebuilt support. Nothing comes from the caller but
 *    the two references.
 * 3. The report keeps every unknown of both: the four statements of the
 *    derivation, the unresolved information of the environment, the seed
 *    coverage, and the transition outcome.
 *
 * The conclusion speaks of a modelled change only. It never says that a
 * change is possible, authorized or executed. The engine and the verifier do
 * not use this module. See docs/phase-08/m4a/TRANSITION_ASSESSMENT_MODEL.md.
 */
import { ABSTRACT_TRANSITION_LIMITS, type CanonicalRef } from '../domain/index.js';
import { readAbstractTransition, type TransitionOutcome } from '../evidence/index.js';
import { isSha256Hex, sha256Hex } from '../foundation/index.js';
import type { ArtifactStore } from '../ports/index.js';
import { verifyEnvironmentWithSupport, type EnvironmentDerivation } from './environment-derivation.js';

export const TRANSITION_ASSESSMENT_VERSION = '0.1.0';

export type TransitionAssessmentStatus = 'assessed' | 'inconsistent' | 'insufficient-evidence' | 'unsupported' | 'bounds';
type FailureStatus = Exclude<TransitionAssessmentStatus, 'assessed'>;

export interface TransitionAssessmentIssue {
  /** The part that failed: the request itself, the derivation of the environment, or the transition. */
  readonly component: 'request' | 'derivation' | 'transition';
  readonly code: string;
  /** The issue code of the component's own component, when it has one. */
  readonly componentCode: string | null;
  readonly message: string;
}

export interface TransitionAssessmentRequest {
  readonly store: ArtifactStore;
  /** Canonical reference of the derivation manifest of the environment. */
  readonly derivation: CanonicalRef;
  /** Canonical reference of the transition document. */
  readonly transition: CanonicalRef;
  readonly allowUnavailableDocuments?: boolean;
}

/**
 * - `modelled-change`: every effect is identified and supported, every value is known, and the write set gives the claimed post-state over a seed of complete coverage;
 * - `modelled-change-partial-coverage`: the same over a seed whose documents were not all retained;
 * - `unknown`: an effect is not identified, or a value is not known;
 * - `unsupported`: an effect has a kind this version does not support.
 */
export type TransitionConclusion = 'modelled-change' | 'modelled-change-partial-coverage' | 'unknown' | 'unsupported';

export interface TransitionAssessment {
  readonly status: 'assessed';
  readonly version: typeof TRANSITION_ASSESSMENT_VERSION;
  readonly derivation: EnvironmentDerivation;
  readonly transition: {
    readonly ref: CanonicalRef;
    readonly transitionId: string;
    readonly outcome: TransitionOutcome['outcome'];
    /** For `applied` only: the recomputed post-state. */
    readonly post: { readonly overlayDigest: string; readonly generation: number; readonly writes: number; readonly variablesRead: readonly string[] } | null;
    readonly unidentified: readonly string[];
    readonly unsupported: readonly string[];
    readonly undetermined: Extract<TransitionOutcome, { outcome: 'value-undetermined' }>['undetermined'];
  };
  readonly conclusion: TransitionConclusion;
  readonly authority: 'hypothetical';
}

export type TransitionAssessmentResult =
  | { readonly ok: true; readonly value: TransitionAssessment }
  | { readonly ok: false; readonly status: FailureStatus; readonly issues: readonly TransitionAssessmentIssue[] };

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

const failure = (status: FailureStatus, issue: TransitionAssessmentIssue): TransitionAssessmentResult => deepFreeze({ ok: false, status, issues: [issue] });

function refOf(value: unknown): CanonicalRef | null {
  const { kind, sha256, size } = (typeof value === 'object' && value !== null ? value : {}) as Partial<Record<'kind' | 'sha256' | 'size', unknown>>;
  if (kind !== 'canonical' || typeof sha256 !== 'string' || !isSha256Hex(sha256) || typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) return null;
  return { kind, sha256, size };
}

/** The status a transition issue keeps. */
function transitionStatus(code: string): FailureStatus {
  if (code === 'unsupported-version') return 'unsupported';
  if (code === 'bounds') return 'bounds';
  if (code === 'support-missing') return 'insufficient-evidence';
  return 'inconsistent';
}

function conclusionOf(outcome: TransitionOutcome, coverage: 'complete' | 'partial'): TransitionConclusion {
  switch (outcome.outcome) {
    case 'applied':
      return coverage === 'complete' ? 'modelled-change' : 'modelled-change-partial-coverage';
    case 'unknown-effect':
    case 'value-undetermined':
      return 'unknown';
    case 'unsupported-effect':
      return 'unsupported';
  }
}

/**
 * Assesses a stored transition against the environment a derivation manifest
 * names. Reads only. The same store content and request give the same result.
 */
export async function assessStoredTransition(request: TransitionAssessmentRequest): Promise<TransitionAssessmentResult> {
  if (typeof request !== 'object' || (request as unknown) === null) return failure('inconsistent', { component: 'request', code: 'invalid-request', componentCode: null, message: 'the request must be an object' });
  const ref = refOf(request.transition);
  if (ref === null) return failure('inconsistent', { component: 'request', code: 'invalid-request', componentCode: null, message: 'the transition must be a canonical reference' });
  if (ref.size > ABSTRACT_TRANSITION_LIMITS.maxSerializedBytes) return failure('bounds', { component: 'transition', code: 'limit', componentCode: null, message: `the transition exceeds ${String(ABSTRACT_TRANSITION_LIMITS.maxSerializedBytes)} bytes` });

  // 1. The environment and its support, from the store.
  const verified = await verifyEnvironmentWithSupport({ store: request.store, derivation: request.derivation, ...(request.allowUnavailableDocuments === undefined ? {} : { allowUnavailableDocuments: request.allowUnavailableDocuments }) });
  if (!verified.ok) {
    const first = verified.issues[0];
    return failure(verified.status, { component: 'derivation', code: first?.code ?? '', componentCode: first?.componentCode ?? null, message: first?.message ?? '' });
  }
  const { derivation, environment, support } = verified.value;

  // 2. The transition, from the store, checked against that support.
  const read = await request.store.read({ kind: 'canonical', sha256: ref.sha256, size: ref.size });
  if (!read.ok) {
    const missing = read.error.code === 'missing' || read.error.code === 'io';
    return failure(missing ? 'insufficient-evidence' : read.error.code === 'too-large' ? 'bounds' : 'inconsistent', { component: 'transition', code: missing ? 'transition-unavailable' : 'transition-mismatch', componentCode: null, message: read.error.message });
  }
  const bytes = Uint8Array.from(read.value);
  if (bytes.byteLength !== ref.size || sha256Hex(bytes) !== ref.sha256) return failure('inconsistent', { component: 'transition', code: 'transition-mismatch', componentCode: null, message: 'the store returned bytes that are not the referenced transition' });
  const checked = readAbstractTransition(bytes, { environment, support });
  if (!checked.ok) {
    const first = checked.issues[0];
    return failure(transitionStatus(first?.code ?? ''), { component: 'transition', code: 'transition-invalid', componentCode: first?.code ?? null, message: first?.message ?? '' });
  }
  const outcome = checked.value;

  // 3. The report: nothing resolved, nothing dropped.
  return deepFreeze({
    ok: true,
    value: {
      status: 'assessed',
      version: TRANSITION_ASSESSMENT_VERSION,
      derivation,
      transition: {
        ref,
        transitionId: outcome.transitionId,
        outcome: outcome.outcome,
        post: outcome.outcome === 'applied' ? { overlayDigest: outcome.post.overlayDigest, generation: outcome.post.generation, writes: outcome.writes, variablesRead: [...outcome.variablesRead] } : null,
        unidentified: outcome.outcome === 'unknown-effect' ? [...outcome.unidentified] : [],
        unsupported: outcome.outcome === 'unknown-effect' || outcome.outcome === 'unsupported-effect' ? [...outcome.unsupported] : [],
        undetermined: outcome.outcome === 'value-undetermined' ? outcome.undetermined.map((u) => ({ ...u })) : [],
      },
      conclusion: conclusionOf(outcome, derivation.overlays.seedCoverage),
      authority: 'hypothetical',
    },
  });
}
