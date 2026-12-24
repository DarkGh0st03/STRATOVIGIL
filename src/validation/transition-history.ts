// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Checking supplied transition histories (M4a; FR15).
 *
 * A history is a caller's claim: an ordered list of operation claims and role
 * assumptions over one variable environment, from one principal. This module
 * checks its structure and never builds, extends, orders or searches one.
 *
 * - **Bindings.** The history starts at an overlay the environment names
 *   (its root overlay or the overlay of one of its requests), and its
 *   identities are read from an M1 adapter output over the evidence state of
 *   the environment, with or without operations (checker 0.2.0). The adapter
 *   output and the support of the environment must have been validated by
 *   their modules, also when no step reads them (checker 0.3.0). The first
 *   operation starts from the overlay the history names; every later operation starts from the post-state of the operation
 *   before it. A substituted, reordered or dropped step breaks a binding.
 *   Requests follow: the environment opens a request over the overlay of the
 *   request before it or over a child of it, so an operation bound to a later
 *   overlay is at a later request.
 * - **Principal and session.** The history starts from a user with its
 *   long-term credentials, or in a session of a role that is there already and
 *   whose properties the caller declares (checker 0.4.0). Every step acts as
 *   the current principal and session. A role assumption makes a session of
 *   the target role current. The launch of an instance makes the session of
 *   that instance current, which carries nothing on (checker 0.5.0). The
 *   reading of an object changes nothing (checker 0.6.0).
 * - **Persistent constraints** (STS AssumeRole, IAM source identity pages):
 *   a source identity, once set, is inherited by chained sessions and a
 *   chained assumption with another value is denied; transitive session tags
 *   are inherited and a session tag with an inherited key (not case sensitive)
 *   makes the call fail. Whether session policies persist into chained
 *   sessions is not documented: such a step is unknown.
 * - **Variables.** Every operation is checked by the operation checker at its
 *   own request: per-request variables of one request are not in force at
 *   another; history-scoped and monotone variables follow their declarations.
 *
 * A step whose outcome is not established (an unknown or unsupported
 * operation, a target that is not established) stops the check: later steps
 * cannot be bound to a state that is not known. `consistent` is a statement
 * about structure only, by the engine alone: a consumer that needs a
 * verified history asks the independent verifier. It never says that the history is authorized,
 * possible or executed. Pure and deterministic.
 * See docs/phase-08/m4a/TRANSITION_HISTORY_MODEL.md.
 */
import {
  AssumeRoleStep,
  INITIAL_SESSION,
  LaunchInstanceStep,
  ReadObjectStep,
  OperationStep,
  TRANSITION_HISTORY_CONTRACT_VERSION,
  TRANSITION_HISTORY_LIMITS,
  TRANSITION_HISTORY_SCHEMA,
  TransitionHistory,
  type TransitionHistoryIssue,
  type TransitionHistoryIssueCode,
} from '../domain/index.js';
import { checkEnvironmentSupport, isValidatedM1AdapterOutput, isValidatedVariableEnvironment } from '../evidence/index.js';
import { canonicalDigest, decodeJson, type JsonLimits } from '../foundation/index.js';
import { OPERATION_CATALOG_VERSION, type OperationSource, type UndischargedPrecondition } from '../transitions/index.js';
import { checkOperationClaim, type OperationContext, type OperationUnknownReason } from './operational-transition.js';

export const TRANSITION_HISTORY_CHECKER_VERSION = '0.6.0';

const L = TRANSITION_HISTORY_LIMITS;

/** The principal acting after a step: an identity and its session (null: long-term credentials) with what the session carries. */
export interface HistoryPrincipal {
  readonly identityId: string;
  readonly session: string | null;
  readonly sourceIdentity: string | null;
  /** Transitive tag keys carried into chained sessions, sorted. */
  readonly transitiveTagKeys: readonly string[];
  /** Whether this session, or one it was chained from, passed session policies. */
  readonly sessionPolicy: boolean;
}

export type HistoryStepSummary =
  | { readonly stepId: string; readonly kind: 'operation'; readonly operation: string; readonly request: string; readonly preOverlay: string; readonly postOverlay: string; readonly undischarged: readonly UndischargedPrecondition[] }
  | { readonly stepId: string; readonly kind: 'assume-role'; readonly principal: HistoryPrincipal; readonly chained: boolean }
  | { readonly stepId: string; readonly kind: 'launch-instance'; readonly principal: HistoryPrincipal }
  | { readonly stepId: string; readonly kind: 'read-object' };

export type HistoryUnknownReason =
  | { readonly stepId: string; readonly reason: 'operation-unknown'; readonly detail: readonly OperationUnknownReason[] }
  | { readonly stepId: string; readonly reason: 'operation-unsupported'; readonly detail: readonly string[] }
  /** The initial principal or an assumed role is not current, has no unique id, or is not resolved. */
  | { readonly stepId: string | null; readonly reason: 'principal-not-established'; readonly detail: readonly string[] }
  /** The source identities differ only by case; the pages do not say how they compare. */
  | { readonly stepId: string; readonly reason: 'source-identity-case'; readonly detail: readonly string[] }
  /** A chained assumption from a session with session policies: their persistence is not documented. */
  | { readonly stepId: string; readonly reason: 'session-policy-persistence'; readonly detail: readonly string[] };

export interface ConstraintViolation {
  readonly stepId: string;
  readonly constraint: 'source-identity' | 'transitive-tag-key';
  readonly inherited: string;
  readonly requested: string;
  readonly sources: readonly OperationSource[];
}

interface Common {
  readonly historyId: string;
  /** RFC 8785 digest of the history document. */
  readonly historyDigest: string;
  readonly checkerVersion: typeof TRANSITION_HISTORY_CHECKER_VERSION;
  readonly catalogVersion: typeof OPERATION_CATALOG_VERSION;
  /** The steps checked, in order. */
  readonly steps: readonly HistoryStepSummary[];
}

export type HistoryOutcome =
  | (Common & { readonly outcome: 'consistent'; readonly final: { readonly principal: HistoryPrincipal; readonly overlayDigest: string }; readonly undischarged: readonly UndischargedPrecondition[]; readonly authority: 'hypothetical' })
  | (Common & { readonly outcome: 'constraint-violated'; readonly violation: ConstraintViolation; readonly unchecked: readonly string[] })
  | (Common & { readonly outcome: 'unknown'; readonly reasons: readonly HistoryUnknownReason[]; readonly unchecked: readonly string[] });

export type HistoryResult = { readonly ok: true; readonly value: HistoryOutcome } | { readonly ok: false; readonly issues: readonly TransitionHistoryIssue[] };

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

const issue = (code: TransitionHistoryIssueCode, pointer: string, message: string, claimCode: string | null = null): TransitionHistoryIssue => ({ code, pointer: pointer.slice(0, 512), message: message.slice(0, 1024), claimCode });
const refuse = (...issues: TransitionHistoryIssue[]): HistoryResult => ({ ok: false, issues: issues.slice(0, L.maxIssues) });
const pointerOf = (path: readonly PropertyKey[]): string => path.map((p) => `/${String(p).replace(/~/g, '~0').replace(/\//g, '~1')}`).join('');
const sorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort();

/** The entity type of a complete M1 identity id. */
const entityTypeOf = (identityId: string): string | undefined => identityId.split(':')[4];
function hasUniqueId(identityId: string): boolean {
  const i = identityId.lastIndexOf('#');
  return i >= 0 && i < identityId.length - 1 && identityId.slice(i + 1) !== 'unknown';
}

const STEPS = { operation: OperationStep, 'assume-role': AssumeRoleStep, 'launch-instance': LaunchInstanceStep, 'read-object': ReadObjectStep } as const;
type Step = OperationStep | AssumeRoleStep | LaunchInstanceStep | ReadObjectStep;

/** Why an identity of the M1 adapter output does not establish a principal, or null when it does. Undefined when it is not a subject. */
function principalProblem(context: OperationContext, identityId: string, type: readonly string[]): string | null | undefined {
  const subject = context.m1.subjects.find((x) => x.owner === identityId);
  if (subject === undefined) return undefined;
  if (subject.existence === 'unresolved') return 'unresolved';
  if (!type.includes(entityTypeOf(identityId) ?? '')) return undefined;
  if (subject.existence !== 'current') return 'not-current';
  if (!hasUniqueId(identityId)) return 'without-unique-id';
  return null;
}

/**
 * Checks a supplied history against a validated environment, its support and
 * the M1 adapter output of its evidence state.
 */
export function checkTransitionHistory(value: unknown, context: OperationContext): HistoryResult {
  // 1. Form, version, bounds.
  const field = (k: string): unknown => (typeof value === 'object' && value !== null ? (value as Record<string, unknown>)[k] : undefined);
  const schema = field('schema');
  const family = TRANSITION_HISTORY_SCHEMA.slice(0, TRANSITION_HISTORY_SCHEMA.lastIndexOf('/') + 1);
  if (typeof schema === 'string' && schema !== TRANSITION_HISTORY_SCHEMA && schema.startsWith(family)) return refuse(issue('unsupported-version', '/schema', `${schema.slice(0, 80)} is not supported (supported: ${TRANSITION_HISTORY_SCHEMA})`));
  const contract = field('contractVersion');
  if (schema === TRANSITION_HISTORY_SCHEMA && typeof contract === 'string' && contract !== TRANSITION_HISTORY_CONTRACT_VERSION) return refuse(issue('unsupported-version', '/contractVersion', `contract version ${contract.slice(0, 80)} is not supported (supported: ${TRANSITION_HISTORY_CONTRACT_VERSION})`));
  const stepsField = field('steps');
  if (Array.isArray(stepsField) && stepsField.length > L.maxSteps) return refuse(issue('bounds', '/steps', `${String(stepsField.length)} steps; at most ${String(L.maxSteps)}`));
  const parsed = TransitionHistory.safeParse(value);
  if (!parsed.success) return refuse(...parsed.error.issues.map((i) => issue('malformed', pointerOf(i.path), i.message)));
  const h = parsed.data;
  const steps: Step[] = [];
  const problems: TransitionHistoryIssue[] = [];
  // The session the history begins in has a name of its own among the steps.
  const ids = new Set<string>(h.initial.session === undefined ? [] : [INITIAL_SESSION]);
  for (const [i, raw] of h.steps.entries()) {
    const kind = typeof raw === 'object' && raw !== null ? (raw as Record<string, unknown>)['kind'] : undefined;
    const r = typeof kind === 'string' && Object.hasOwn(STEPS, kind) ? STEPS[kind as keyof typeof STEPS].safeParse(raw) : null;
    if (r === null) {
      problems.push(issue('malformed', `/steps/${String(i)}/kind`, 'a step is an operation, an assume-role, a launch-instance or a read-object'));
      continue;
    }
    if (!r.success) {
      problems.push(...r.error.issues.slice(0, 4).map((x) => issue('malformed', `/steps/${String(i)}${pointerOf(x.path)}`, x.message)));
      continue;
    }
    const s = r.data;
    if (ids.has(s.stepId)) problems.push(issue('duplicate-step', `/steps/${String(i)}/stepId`, `step ${s.stepId} is named twice`));
    ids.add(s.stepId);
    steps.push(s);
  }
  if (problems.length > 0) return refuse(...problems);
  const digest = canonicalDigest(h);
  if (!digest.ok) return refuse(issue('malformed', '', 'the history is not canonicalizable'));

  // 2. The environment and the initial principal.
  if (h.pre.environmentDigest !== context.environment.environmentDigest) return refuse(issue('pre-mismatch', '/pre/environmentDigest', 'the environment is not the claimed one'));
  if (!isValidatedVariableEnvironment(context.environment)) return refuse(issue('pre-mismatch', '/pre/environmentDigest', 'the environment was not built or validated by its module'));
  if (!isValidatedM1AdapterOutput(context.m1)) return refuse(issue('unvalidated-support', '/context/m1', 'the M1 adapter output was not built or validated by its module'));
  const support = checkEnvironmentSupport(context.environment, context.support);
  if (!support.ok) return refuse(issue('unvalidated-support', '/context/support', `${support.issues[0]?.code ?? ''}: ${support.issues[0]?.message ?? ''}`));
  const { root } = context.environment;
  if (context.m1.state.stateDigest !== root.base.stateDigest) return refuse(issue('pre-mismatch', '/pre/environmentDigest', 'the M1 adapter output is not over the evidence state of the environment'));
  if (h.pre.overlayDigest !== root.overlay.overlayDigest && !context.environment.steps.some((x) => x.overlay.overlayDigest === h.pre.overlayDigest)) return refuse(issue('pre-mismatch', '/pre/overlayDigest', 'the history does not start at an overlay of the environment'));
  const { session: held } = h.initial;
  const initial = principalProblem(context, h.initial.identityId, [held === undefined ? 'user' : 'role']);
  if (initial === undefined) return refuse(issue('target-invalid', '/initial/identityId', `the initial principal is not a ${held === undefined ? 'user' : 'role'} of the M1 adapter output`));

  const common = { historyId: h.historyId, historyDigest: digest.value, checkerVersion: TRANSITION_HISTORY_CHECKER_VERSION, catalogVersion: OPERATION_CATALOG_VERSION } as const;
  const summaries: HistoryStepSummary[] = [];
  const reasons: HistoryUnknownReason[] = [];
  const undischarged = new Set<UndischargedPrecondition>();
  const rest = (i: number): string[] => steps.slice(i + 1).map((x) => x.stepId);
  const unknown = (i: number): HistoryResult => ({ ok: true, value: deepFreeze({ ...common, outcome: 'unknown', steps: summaries, reasons, unchecked: rest(i) }) });
  if (initial !== null) {
    reasons.push({ stepId: null, reason: 'principal-not-established', detail: [initial] });
    return unknown(-1);
  }

  let current: HistoryPrincipal = held === undefined ? { identityId: h.initial.identityId, session: null, sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false } : { identityId: h.initial.identityId, session: INITIAL_SESSION, sourceIdentity: held.sourceIdentity, transitiveTagKeys: sorted(held.transitiveTagKeys), sessionPolicy: held.sessionPolicy };
  let overlay = h.pre.overlayDigest;

  // 3. Steps, in order.
  for (const [i, s] of steps.entries()) {
    const at = `/steps/${String(i)}`;
    const { actor } = s;
    if (actor.identityId !== current.identityId || actor.session !== current.session) return refuse(issue('actor-mismatch', `${at}/actor`, `step ${s.stepId} acts as another principal or session than the current one`));

    if (s.kind === 'operation') {
      const r = checkOperationClaim(s.claim, context);
      if (!r.ok) return refuse(...r.issues.map((x) => issue('claim-invalid', `${at}/claim${x.pointer}`, x.message, x.code)));
      const o = r.value;
      if (o.outcome === 'unsupported') {
        reasons.push({ stepId: s.stepId, reason: 'operation-unsupported', detail: [o.operation, o.reason] });
        return unknown(i);
      }
      const t = (s.claim as { readonly transition: { readonly pre: { readonly request: string; readonly overlay: { readonly overlayDigest: string } } } }).transition;
      if (t.pre.overlay.overlayDigest !== overlay) return refuse(issue('binding-mismatch', `${at}/claim/transition/pre/overlay`, `step ${s.stepId} does not start from the post-state of the step before it`));
      if (o.outcome === 'unknown') {
        reasons.push({ stepId: s.stepId, reason: 'operation-unknown', detail: o.reasons });
        return unknown(i);
      }
      for (const u of o.undischarged) undischarged.add(u);
      summaries.push({ stepId: s.stepId, kind: 'operation', operation: o.operation, request: t.pre.request, preOverlay: overlay, postOverlay: o.post.overlayDigest, undischarged: o.undischarged });
      overlay = o.post.overlayDigest;
      continue;
    }

    if (s.kind === 'read-object') {
      undischarged.add('authorization');
      undischarged.add('call-succeeds');
      summaries.push({ stepId: s.stepId, kind: 'read-object' });
      continue;
    }

    // Role assumption, or a launch with a role.
    const target = principalProblem(context, s.target.identityId, ['role']);
    if (target === undefined) return refuse(issue('target-invalid', `${at}/target/identityId`, 'the target is not a role of the M1 adapter output'));
    if (target !== null) {
      reasons.push({ stepId: s.stepId, reason: 'principal-not-established', detail: [target] });
      return unknown(i);
    }
    if (s.kind === 'launch-instance') {
      // Amazon EC2 opens the session of the instance: neither what the caller passes on nor its session policy goes with it.
      current = { identityId: s.target.identityId, session: s.stepId, sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false };
      undischarged.add('authorization');
      undischarged.add('call-succeeds');
      summaries.push({ stepId: s.stepId, kind: 'launch-instance', principal: current });
      continue;
    }
    const chained = current.session !== null;
    const inheritedSource = chained ? current.sourceIdentity : null;
    const inheritedTags = chained ? current.transitiveTagKeys : [];
    if (inheritedSource !== null && s.sourceIdentity !== null && s.sourceIdentity !== inheritedSource) {
      if (s.sourceIdentity.toLowerCase() === inheritedSource.toLowerCase()) {
        reasons.push({ stepId: s.stepId, reason: 'source-identity-case', detail: [inheritedSource, s.sourceIdentity] });
        return unknown(i);
      }
      return { ok: true, value: deepFreeze({ ...common, outcome: 'constraint-violated', steps: summaries, violation: { stepId: s.stepId, constraint: 'source-identity', inherited: inheritedSource, requested: s.sourceIdentity, sources: ['IAM-SI', 'STS-AR'] }, unchecked: rest(i) }) };
    }
    const clash = s.sessionTags.find((k) => inheritedTags.some((t) => t.toLowerCase() === k.toLowerCase()));
    if (clash !== undefined) {
      const inherited = inheritedTags.find((t) => t.toLowerCase() === clash.toLowerCase()) ?? clash;
      return { ok: true, value: deepFreeze({ ...common, outcome: 'constraint-violated', steps: summaries, violation: { stepId: s.stepId, constraint: 'transitive-tag-key', inherited, requested: clash, sources: ['STS-AR'] }, unchecked: rest(i) }) };
    }
    if (chained && current.sessionPolicy) reasons.push({ stepId: s.stepId, reason: 'session-policy-persistence', detail: [current.session ?? ''] });
    current = {
      identityId: s.target.identityId,
      session: s.stepId,
      sourceIdentity: s.sourceIdentity ?? inheritedSource,
      transitiveTagKeys: sorted([...inheritedTags, ...s.transitiveTagKeys]),
      sessionPolicy: s.sessionPolicy || (chained && current.sessionPolicy),
    };
    undischarged.add('authorization');
    undischarged.add('call-succeeds');
    summaries.push({ stepId: s.stepId, kind: 'assume-role', principal: current, chained });
  }

  if (reasons.length > 0) return unknown(steps.length - 1);
  return { ok: true, value: deepFreeze({ ...common, outcome: 'consistent', steps: summaries, final: { principal: current, overlayDigest: overlay }, undischarged: sorted(undischarged) as UndischargedPrecondition[], authority: 'hypothetical' }) };
}

const JSON_LIMITS: JsonLimits = { maxBytes: L.maxSerializedBytes, maxDepth: 24, maxStringLength: 4096, maxMembers: 64, maxElements: 1024, maxNodes: 2_000_000, maxNumberLength: 64 };

/** Reads a serialized history under the read bounds and checks it. */
export function readTransitionHistory(bytes: Uint8Array, context: OperationContext): HistoryResult {
  const d = decodeJson(bytes, JSON_LIMITS);
  if (!d.ok) return refuse(issue(d.error.category === 'out-of-bound' ? 'bounds' : 'decode', d.error.pointer ?? '', d.error.message));
  return checkTransitionHistory(d.value, context);
}
