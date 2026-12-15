// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Single-step path validation (M3.2; MC1, MC2, MC6, FR11, FR36).
 *
 * One candidate, one AssumeRole transition with a fixed concrete request.
 * Pipeline: candidate binding → explicit initial state (declared capability
 * checked against evidence) → operation preconditions of the fixed request →
 * the IAM request through the production M2b pipeline (resolver, context
 * builder, worker evaluator, conclusion rules) → abstract effect, applied only
 * after a justified ALLOW → goal → MC1 classification → records and
 * certificate.
 *
 * Classification (MC1, restricted to the singleton fixed domain):
 *
 * - INPUT_ERROR: the candidate or the specification cannot be bound, the
 *   fixed request violates the documented request grammar, or the request
 *   conclusion is an input or policy-validation error;
 * - VALIDATED: every state and operation precondition satisfied, request
 *   conclusion ALLOW whose conditions are exactly declared assumptions and
 *   fixed request parameters, effect applied, goal satisfied;
 * - REJECTED: every state and operation precondition satisfied, request
 *   conclusion DENY with one of the M2b direct bases (robust explicit Deny,
 *   required resource grant absent, complete filter, complete grant sources)
 *   under declared conditions. The claim is about this candidate and its
 *   fixed request only, never about the goal in general;
 * - UNKNOWN otherwise, with blockers: missing or contradicting evidence,
 *   unsupported parameters, evaluator or operational errors (timeouts),
 *   unknown request conclusions, an unreached goal.
 *
 * An evaluator ALLOW is not a VALIDATED path and a DENY is not a REJECTED
 * path by themselves. CONDITIONAL is never produced (reserved, M4). The
 * engine does not verify its own certificate: the result is PENDING.
 */
import {
  EVALUATION_CONTRACT_VERSION,
  EVALUATION_RECORD_SCHEMA,
  PATH_CERTIFICATE_SCHEMA,
  PATH_CONTRACT_VERSION,
  PATH_RESULT_SCHEMA,
  PATH_STATE_SCHEMA,
  REQUEST_SPEC_SCHEMA,
  TRANSITION_RECORD_SCHEMA,
  EvaluationRecord as EvaluationRecordSchema,
  PathCertificate as PathCertificateSchema,
  PathResult as PathResultSchema,
  PathState as PathStateSchema,
  TransitionRecord as TransitionRecordSchema,
  exposedLabelOf,
  type CandidatePath,
  type CandidateRecord,
  type CanonicalRef,
  type ComponentVersions,
  type EngineLabel,
  type EvaluationRecord,
  type PathBlocker,
  type PathCertificate,
  type PathResult,
  type PathState,
  type PolicyClass,
  type PreconditionRecord,
  type RawRef,
  type RefutationKind,
  type RequestConclusion,
  type RequestSpec,
  type SessionDescriptor,
  type Snapshot,
  type TransitionRecord,
  type ValidationSpec,
} from '../domain/index.js';
import { canonicalBytes, canonicalDigest, sha256Hex, PRODUCT_NAME, PRODUCT_VERSION } from '../foundation/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import {
  ASSUME_ROLE_EFFECT,
  CATALOG_VERSION,
  KEY_APPLICABILITY_VERSION,
  REGISTRY_VERSION,
  applyAssumeRoleEffect,
  checkAssumeRoleRequest,
  checkSessionWindow,
  familyById,
  sessionArnOf,
} from '../transitions/index.js';
import { evaluateRequest } from './evaluate.js';

export const PATH_ENGINE_VERSION = '0.1.1';

export interface PathBindings {
  readonly ingestRunSemantic: string;
  readonly snapshot: CanonicalRef;
  readonly candidateRecords: CanonicalRef;
  readonly spec: RawRef;
  readonly ingestSemanticConfigDigest: string;
}

export interface ValidatePathInput {
  /** Snapshot of a verified ingest run (integrity is the caller's responsibility). */
  readonly snapshot: Snapshot;
  readonly bindings: PathBindings;
  /** Candidate records of the ingest run and the stored candidate objects by id. */
  readonly candidateRecords: readonly CandidateRecord[];
  readonly candidates: ReadonlyMap<string, { readonly ref: CanonicalRef; readonly candidate: CandidatePath }>;
  readonly spec: ValidationSpec;
  readonly store: ArtifactStore;
  readonly evaluator: Evaluator;
  readonly evaluatorIdentity: { readonly evaluator: ComponentVersions['evaluator']; readonly adapter: ComponentVersions['adapter'] };
}

/** Everything the engine produces; the caller stores each object and publishes the run. */
export interface PathArtefacts {
  readonly result: PathResult;
  readonly certificate: PathCertificate | null;
  readonly initialState: PathState | null;
  readonly transition: TransitionRecord | null;
  readonly evaluation: EvaluationRecord | null;
  readonly finalState: PathState | null;
}

/** Content reference of a canonical object (the store must return the same reference). */
export function canonicalRefOf(value: unknown): CanonicalRef {
  const bytes = canonicalBytes(value);
  if (!bytes.ok) throw new Error(`internal: not canonicalisable: ${bytes.error}`);
  return { kind: 'canonical', sha256: sha256Hex(bytes.value), size: bytes.value.byteLength };
}

function digestOf(value: unknown): string {
  const d = canonicalDigest(value);
  if (!d.ok) throw new Error(`internal: ${d.error}`);
  return d.value;
}

const clip = (s: string): string => (s.length <= 1024 ? s : `${s.slice(0, 1021)}...`);
const blocker = (code: string, message: string, evidence: readonly string[] = []): PathBlocker => ({ code: code.slice(0, 128), message: clip(message), evidence: evidence.slice(0, 64).map((e) => e.slice(0, 4096)) });
const rec = (preconditionId: string, kind: PreconditionRecord['kind'], status: PreconditionRecord['status'], detail: string, evidence: readonly string[] = []): PreconditionRecord => ({
  preconditionId,
  kind,
  status,
  detail: clip(detail),
  evidence: evidence.slice(0, 64).map((e) => e.slice(0, 4096)),
});
const sorted = (items: Iterable<string>): string[] => [...new Set(items)].sort();

// ---------------------------------------------------------------------------
// Evidence lookups (engine side; the verifier has its own)

class Evidence {
  private readonly aliases: Map<string, Snapshot['aliases'][number]>;
  private readonly identities: Map<string, Snapshot['identities'][number]>;
  private readonly effective: Map<string, Snapshot['effective'][number]>;
  private readonly observations: Map<string, Snapshot['observations'][number]>;
  readonly snapshot: Snapshot;
  constructor(snapshot: Snapshot) {
    this.snapshot = snapshot;
    this.aliases = new Map(snapshot.aliases.map((a) => [a.alias, a]));
    this.identities = new Map(snapshot.identities.map((i) => [i.identityId, i]));
    this.effective = new Map(snapshot.effective.map((e) => [`${e.subject}\u0000${e.predicate}`, e]));
    this.observations = new Map(snapshot.observations.map((o) => [o.observationId, o]));
  }
  current(kind: 'principal' | 'session', nativeId: string): { identity: Snapshot['identities'][number] | null; reason: string } {
    const alias = this.aliases.get(`${this.snapshot.scope.partition}:${kind}:${nativeId}`);
    if (alias === undefined) return { identity: null, reason: `${kind} ${nativeId} is not in the snapshot` };
    if (alias.current === null) return { identity: null, reason: `${kind} ${nativeId} is not current (${alias.resolution}, existence ${alias.existence})` };
    return { identity: this.identities.get(alias.current) ?? null, reason: 'current' };
  }
  value(subject: string, predicate: string): string | null {
    const e = this.effective.get(`${subject}\u0000${predicate}`);
    if (e === undefined || e.basis === 'not-fresh' || e.basis === 'conflict-unresolved' || e.value.state !== 'present') return null;
    return typeof e.value.value === 'string' ? e.value.value : null;
  }
  observedAt(observationId: string): string | null {
    const o = this.observations.get(observationId);
    return o === undefined || o.observedAt === 'unknown' ? null : o.observedAt;
  }
}

const accountOf = (arn: string): string => arn.split(':')[4] ?? '';

// ---------------------------------------------------------------------------
// Candidate binding

/** Abstract candidate state the M3 engine models: the name of the declared initial session. */
const ENGINE_MODELLED_STATE = 'initial-session-name';

/**
 * Binds the specification to the ingested candidate (input boundary). A
 * specification that does not instantiate exactly the candidate is an input
 * error (M3 final corrections, O-R1): foothold and role-session capability,
 * initial session name, one step-1 AssumeRole transition with its actor,
 * target and unrepeated fixed parameters, goal, no free choice, bounds,
 * accounts and service inside the candidate domain, and every assumption the
 * specification declares also declared by the candidate. Abstract state the
 * engine does not model leaves the result UNKNOWN (`unmodelled`).
 */
function bindCandidate(input: ValidatePathInput): { ok: true; ref: CanonicalRef; candidate: CandidatePath; unmodelled: string[] } | { ok: false; blocker: PathBlocker } {
  const { spec } = input;
  const record = input.candidateRecords.find((r) => r.candidateId === spec.candidateId);
  if (record === undefined) return { ok: false, blocker: blocker('candidate-not-found', `candidate ${spec.candidateId} is not in the candidate records of the ingest run`) };
  if (record.structure !== 'well-formed') return { ok: false, blocker: blocker('candidate-input-error', `candidate ${spec.candidateId} is structurally invalid (M1 record)`, record.issues.map((i) => i.code)) };
  const stored = input.candidates.get(spec.candidateId);
  if (stored === undefined) return { ok: false, blocker: blocker('candidate-not-found', `candidate object ${spec.candidateId} not available`) };
  const c = stored.candidate;
  const problems: string[] = [];
  if (c.transitions.length !== 1) problems.push(`${String(c.transitions.length)} transitions; M3 validates exactly one`);
  const t = c.transitions[0];
  if (t !== undefined) {
    if (t.family !== 'assume-role') problems.push(`family ${t.family} is not assume-role`);
    if (t.actor.kind !== 'principal' || t.actor.arn !== spec.initialState.session.roleArn) problems.push('transition actor is not the role of the initial session');
    if (t.target.kind !== 'principal' || t.target.arn !== spec.transition.request.roleArn) problems.push('transition target is not the requested role');
    const a = [...t.parameters].map((p) => `${p.name}=${p.value}`).sort();
    const b = [...spec.transition.request.parameters].map((p) => `${p.name}=${p.value}`).sort();
    if (JSON.stringify(a) !== JSON.stringify(b)) problems.push('candidate parameters differ from the fixed request parameters');
    if (new Set(t.parameters.map((p) => p.name)).size !== t.parameters.length) problems.push('candidate parameter repeated');
    if (t.step !== 1) problems.push(`candidate transition is step ${String(t.step)}, not step 1`);
    if (t.family !== spec.transition.family) problems.push(`candidate family ${t.family} differs from the specification family ${spec.transition.family}`);
  }
  if (c.initialState.foothold.kind !== 'principal' || c.initialState.foothold.arn !== spec.initialState.session.roleArn) problems.push('candidate foothold is not the role of the initial session');
  if (!c.initialState.capabilities.includes('role-session')) problems.push('candidate foothold declares no role-session capability');
  const unmodelled: string[] = [];
  for (const st of c.initialState.abstractState) {
    if (st.name !== ENGINE_MODELLED_STATE) unmodelled.push(st.name);
    else if (st.value !== spec.initialState.session.sessionName) problems.push(`candidate initial session name ${st.value} is not the declared session ${spec.initialState.session.sessionName}`);
  }
  const candidateAssumptions = new Set(c.assumptions.map((x) => x.assumptionId));
  const undeclared = spec.assumptions.map((x) => x.assumptionId).filter((id) => !candidateAssumptions.has(id));
  if (undeclared.length > 0) problems.push(`assumptions not declared by the candidate: ${undeclared.join(', ')}`);
  if (c.bounds.maxSteps < 1 || c.bounds.maxEvaluations < 1 || c.bounds.maxBranches < 1) problems.push('candidate bounds exclude one step');
  const outside = [accountOf(spec.initialState.session.roleArn), accountOf(spec.transition.request.roleArn)].filter((acc) => !c.domain.accountIds.includes(acc));
  if (outside.length > 0) problems.push(`accounts outside the candidate domain: ${outside.join(', ')}`);
  if (!c.domain.services.includes('sts')) problems.push('service sts outside the candidate domain');
  if (c.controlledParameters.length > 0) problems.push('controlled parameters (free choices) are outside the M3 fixed domain');
  // Candidate set v0.1 encodes the goal as sts:AssumeRole on the role (T1 consistency check N6).
  if (c.goal.action !== 'sts:AssumeRole' || c.goal.resource.kind !== 'principal' || c.goal.resource.arn !== spec.goal.roleArn) problems.push('candidate goal does not name the goal role of the specification');
  if (problems.length > 0) return { ok: false, blocker: blocker('candidate-binding', `candidate ${c.candidateId} does not match the validation specification: ${problems.join('; ')}`) };
  return { ok: true, ref: stored.ref, candidate: c, unmodelled };
}

// ---------------------------------------------------------------------------
// Initial state

function initialState(ev: Evidence, spec: ValidationSpec, snapshotRef: CanonicalRef): { preconditions: PreconditionRecord[]; state: PathState | null; actor: SessionDescriptor | null } {
  const s = spec.initialState.session;
  const pre: PreconditionRecord[] = [];
  const partition = ev.snapshot.scope.partition;
  pre.push(rec('state:possession', 'state', 'satisfied', `possession of the initial session is the declared assumption ${spec.initialState.possession.assumptionId} (abstract capability, no credential)`, [`assumption:${spec.initialState.possession.assumptionId}`]));
  const expectedArn = sessionArnOf(partition, accountOf(s.roleArn), s.roleArn, s.sessionName);
  pre.push(
    expectedArn === s.sessionArn
      ? rec('state:session-arn', 'state', 'satisfied', 'session ARN matches the role and session name')
      : rec('state:session-arn', 'state', 'not-satisfied', `session ARN ${s.sessionArn} is not the session ${s.sessionName} of ${s.roleArn}`),
  );
  const session = ev.current('session', s.sessionArn);
  let sessionEvidence: string[] = [];
  if (session.identity === null) {
    pre.push(rec('state:session-evidenced', 'state', 'unknown', `initial session not established by current evidence: ${session.reason}`));
  } else {
    sessionEvidence = [...session.identity.evidence];
    const role = ev.value(session.identity.identityId, 'sts.roleArn');
    const name = ev.value(session.identity.identityId, 'sts.sessionName');
    if (role !== s.roleArn || name !== s.sessionName) {
      pre.push(rec('state:session-evidenced', 'state', 'not-satisfied', `session evidence names role ${role ?? 'unknown'} and session ${name ?? 'unknown'}, not the declared ones`, sessionEvidence));
    } else {
      pre.push(rec('state:session-evidenced', 'state', 'satisfied', 'current session evidence names the declared role and session name', sessionEvidence));
    }
    const times = sessionEvidence.map((o) => ev.observedAt(o));
    const inWindow = times.length > 0 && times.every((t) => t !== null && t >= s.issuedAt && t < s.expiresAt && t <= ev.snapshot.analysisAsOf);
    pre.push(
      inWindow
        ? rec('state:session-observed-in-window', 'state', 'satisfied', 'every session observation lies inside the declared validity window and before the analysis time', sessionEvidence)
        : rec('state:session-observed-in-window', 'state', 'not-satisfied', 'a session observation lies outside the declared validity window, after the analysis time, or has no time', sessionEvidence),
    );
  }
  pre.push(checkSessionWindow(s, ev.snapshot.analysisAsOf));
  const role = ev.current('principal', s.roleArn);
  let actor: SessionDescriptor | null = null;
  if (role.identity === null) {
    pre.push(rec('state:role-incarnation', 'state', 'unknown', `role of the initial session not current: ${role.reason}`));
  } else if (role.identity.uniqueId === 'unknown' || role.identity.uniqueId === 'not-applicable') {
    pre.push(rec('state:role-incarnation', 'state', 'unknown', 'unique id of the current role incarnation not evidenced', role.identity.evidence));
  } else if (role.identity.uniqueId !== s.roleUniqueId || role.identity.lifecycle !== 'observed') {
    pre.push(rec('state:role-incarnation', 'state', 'not-satisfied', `declared role unique id ${s.roleUniqueId} is not the current incarnation (${role.identity.uniqueId}, ${role.identity.lifecycle})`, role.identity.evidence));
  } else {
    pre.push(rec('state:role-incarnation', 'state', 'satisfied', `session bound to the current incarnation ${s.roleUniqueId} of ${s.roleArn}`, role.identity.evidence));
    actor = {
      sessionRef: 'S0',
      kind: 'role-session',
      principalArn: s.sessionArn,
      roleArn: s.roleArn,
      accountId: accountOf(s.roleArn),
      roleIdentity: role.identity.identityId,
      roleUniqueId: s.roleUniqueId,
      sessionName: s.sessionName,
      validity: { issuedAt: s.issuedAt, expiresAt: s.expiresAt },
      sessionPolicy: s.sessionPolicy,
      sessionTags: s.sessionTags,
      sourceIdentity: s.sourceIdentity,
      chained: false,
      origin: {
        kind: 'declared-initial',
        possessionAssumption: spec.initialState.possession.assumptionId,
        attributesAssumption: s.attributesAssumption,
        evidence: sorted([...sessionEvidence, ...role.identity.evidence]).slice(0, 64),
      },
    };
  }
  if (actor === null) return { preconditions: pre, state: null, actor: null };
  const assumptions = [spec.initialState.possession.assumptionId, s.attributesAssumption];
  if (spec.transition.network.state === 'not-via-vpc-endpoint') assumptions.push(spec.transition.network.assumptionId);
  const state: PathState = { schema: PATH_STATE_SCHEMA, stateId: 's0', step: 0, snapshot: snapshotRef, analysisAsOf: ev.snapshot.analysisAsOf, sessions: [actor], assumptions: sorted(assumptions) };
  return { preconditions: pre, state: PathStateSchema.parse(state), actor };
}

// ---------------------------------------------------------------------------
// Classification helpers

const REFUTATION_OF: Readonly<Record<string, RefutationKind>> = {
  'robust-explicit-deny': 'robust-explicit-deny',
  'implicit-deny-required-resource-grant': 'required-resource-grant-absent',
  'implicit-deny-complete-filter': 'complete-filter',
  'implicit-deny-complete-grant-sources': 'complete-grant-sources',
};

/** The conclusion's conditions must be declared assumptions and the fixed request parameters only. */
function conditionsProblems(conclusion: RequestConclusion, spec: ValidationSpec): string[] {
  const declared = new Set(spec.assumptions.map((a) => a.assumptionId));
  const problems: string[] = [];
  for (const a of conclusion.conditions.assumptions) if (!declared.has(a.assumptionId)) problems.push(`assumption ${a.assumptionId} (${a.subject}) is not declared`);
  const name = spec.transition.request.parameters.find((p) => p.name === 'RoleSessionName');
  for (const c of conclusion.conditions.attackerChoices) {
    if (c.key.toLowerCase() !== 'sts:rolesessionname' || c.variable !== 'role-session-name' || name === undefined) problems.push(`attacker choice ${c.key} is not a fixed request parameter`);
  }
  return problems;
}

function denyingClasses(conclusion: RequestConclusion, resolved: EvaluationRecord['resolved'], kind: RefutationKind): PolicyClass[] {
  const run = conclusion.provenance.run;
  // O-R2: only an implicit denial attributed to a class itself counts; `class:no-policy` (no policy of the class seen
  // by the evaluator) or any other qualified entry is not an attribution to that class's grant condition.
  const reporting = run?.observation.kind === 'evaluated' ? run.observation.implicitDenials.filter((d) => !d.includes(':')) : [];
  const complete = (c: (typeof resolved.coverage)[number]): boolean => c.applicability === 'applicable' && c.completeness === 'complete';
  switch (kind) {
    case 'robust-explicit-deny':
      return [];
    case 'required-resource-grant-absent':
      return resolved.coverage.filter((c) => (c.policyClass === 'trust' || c.policyClass === 'resource') && reporting.includes(c.policyClass) && complete(c)).map((c) => c.policyClass);
    case 'complete-filter':
      return resolved.coverage.filter((c) => (c.policyClass === 'scp' || c.policyClass === 'rcp') && reporting.includes(c.policyClass) && complete(c)).map((c) => c.policyClass);
    case 'complete-grant-sources':
      return resolved.coverage.filter((c) => c.capability.grant && c.applicability === 'applicable').map((c) => c.policyClass);
  }
}

// ---------------------------------------------------------------------------
// Engine

export async function validatePath(input: ValidatePathInput): Promise<PathArtefacts> {
  const { spec, snapshot } = input;
  const ev = new Evidence(snapshot);
  const versions: ComponentVersions = {
    product: `${PRODUCT_NAME}@${PRODUCT_VERSION}`,
    pathContract: PATH_CONTRACT_VERSION,
    evaluationContract: EVALUATION_CONTRACT_VERSION,
    catalog: CATALOG_VERSION,
    registry: REGISTRY_VERSION,
    keyApplicability: KEY_APPLICABILITY_VERSION,
    evaluator: input.evaluatorIdentity.evaluator,
    adapter: input.evaluatorIdentity.adapter,
  };
  const scopeStatement =
    `single-step candidate ${spec.candidateId}: one sts:AssumeRole request with the fixed parameters, from the declared initial session, under the listed assumptions; ` +
    'IAM authorization and modelled preconditions only, not the operational success of the API call, and no claim about other paths to the goal';
  let limitations: string[] = [];
  const blockers: PathBlocker[] = [];
  const inputErrors: PathBlocker[] = [];

  const bound = bindCandidate(input);
  const candidateRef = bound.ok ? bound.ref : (input.candidates.get(spec.candidateId)?.ref ?? null);
  if (!bound.ok) inputErrors.push(bound.blocker);
  else if (bound.unmodelled.length > 0) blockers.push(blocker('candidate-state-unmodelled', `candidate abstract state not modelled by the M3 engine: ${bound.unmodelled.join(', ')}`));
  const family = familyById('assume-role');

  // Initial state and the fixed request.
  const init = initialState(ev, spec, input.bindings.snapshot);
  const request = checkAssumeRoleRequest(spec.transition.request.parameters, true);
  const preconditions: PreconditionRecord[] = [...init.preconditions, ...request.preconditions];
  if (family === null || family.status !== 'request-context') preconditions.push(rec('operation:family-supported', 'operation', 'unknown', 'assume-role family not supported by the catalog'));
  else preconditions.push(rec('operation:family-supported', 'operation', 'satisfied', `catalog ${CATALOG_VERSION} family assume-role ${family.version} (${family.status})`));
  const targetArn = spec.transition.request.roleArn;
  const target = ev.current('principal', targetArn);
  const targetIncarnation = target.identity !== null && target.identity.uniqueId !== 'unknown' && target.identity.uniqueId !== 'not-applicable' && target.identity.lifecycle === 'observed' ? target.identity : null;
  preconditions.push(
    targetIncarnation === null
      ? rec('operation:target-role-current', 'operation', 'unknown', target.identity === null ? `target role not current: ${target.reason}` : 'unique id or lifecycle of the target role incarnation not established', target.identity?.evidence ?? [])
      : rec('operation:target-role-current', 'operation', 'satisfied', `target role ${targetArn} current, incarnation ${targetIncarnation.uniqueId}`, targetIncarnation.evidence),
  );
  if (request.invalid.length > 0 || request.preconditions.some((p) => p.status === 'not-satisfied')) {
    inputErrors.push(blocker('invalid-fixed-request', `the fixed request violates the documented AssumeRole request grammar: ${request.preconditions.filter((p) => p.status === 'not-satisfied').map((p) => p.detail).join('; ')}`));
  }

  // The IAM request (M2b production pipeline), only for a well-formed fixed request.
  let evaluation: EvaluationRecord | null = null;
  let conclusion: RequestConclusion | null = null;
  if (inputErrors.length === 0 && request.sessionName !== null) {
    const requestSpec: RequestSpec = {
      schema: REQUEST_SPEC_SCHEMA,
      requestId: `${spec.specId}.step-1`.slice(0, 128),
      principalArn: spec.initialState.session.sessionArn,
      action: 'sts:AssumeRole',
      resourceArn: targetArn,
      resourceAccountId: accountOf(targetArn),
      sessionPolicy: { state: 'none', assumptionId: spec.initialState.session.attributesAssumption },
      network: spec.transition.network,
      declaredContext: [{ key: 'sts:RoleSessionName', value: { state: 'present', value: request.sessionName }, justification: { kind: 'attacker-choice', variable: 'role-session-name' } }],
    };
    const outcome = await evaluateRequest({ snapshot, spec: requestSpec, store: input.store, evaluator: input.evaluator });
    if (outcome.kind === 'rejected') {
      inputErrors.push(blocker('request-spec-rejected', `request specification rejected: ${outcome.issues.join('; ')}`));
    } else {
      conclusion = outcome.conclusion;
      limitations = [...conclusion.scope.limitations];
      evaluation = EvaluationRecordSchema.parse({
        schema: EVALUATION_RECORD_SCHEMA,
        step: 1,
        requestSpec,
        specDigest: digestOf(requestSpec),
        resolved: outcome.resolved,
        call: outcome.call,
        callDigest: outcome.call === null ? null : digestOf(outcome.call),
        conclusion,
        counters: { evaluatorCalls: conclusion.provenance.run === null ? 0 : 1 },
      } satisfies EvaluationRecord);
    }
  }

  const stateUnmet = preconditions.filter((p) => p.kind === 'state' && p.status !== 'satisfied');
  const operationUnknown = preconditions.filter((p) => p.kind === 'operation' && p.status === 'unknown');
  const preconditionsMet = stateUnmet.length === 0 && operationUnknown.length === 0 && init.state !== null && targetIncarnation !== null;

  let label: EngineLabel = 'UNKNOWN';
  let finalState: PathState | null = null;
  let refutation: { kind: RefutationKind; classes: PolicyClass[] } | null = null;
  let iamPrecondition: PreconditionRecord | null = null;
  if (inputErrors.length > 0) {
    label = 'INPUT_ERROR';
  } else if (conclusion !== null && evaluation !== null) {
    const r = conclusion.result;
    if (r.kind === 'error') {
      iamPrecondition = rec('iam:sts-assume-role', 'iam-decision', 'unknown', `request conclusion ERROR (${r.stage}: ${r.code})`);
      if (r.stage === 'input' || r.stage === 'policy-validation') {
        label = 'INPUT_ERROR';
        inputErrors.push(blocker(`request-error:${r.code}`, `${r.stage}: ${r.message}`));
      } else {
        blockers.push(blocker(`request-error:${r.code}`, `${r.stage} error: ${r.message}; an error is never a refutation`));
      }
    } else {
      const condProblems = conditionsProblems(conclusion, spec);
      if (condProblems.length > 0) blockers.push(blocker('conditions-not-declared', condProblems.join('; ')));
      if (!preconditionsMet) {
        for (const p of [...stateUnmet, ...operationUnknown]) blockers.push(blocker(`precondition-${p.status}:${p.preconditionId}`, p.detail, p.evidence));
        if (init.state === null && stateUnmet.length === 0) blockers.push(blocker('initial-state-not-established', 'the initial state could not be built from the evidence'));
      }
      if (r.conclusion === 'UNKNOWN') {
        iamPrecondition = rec('iam:sts-assume-role', 'iam-decision', 'unknown', 'request conclusion UNKNOWN');
        blockers.push(blocker('request-unknown', 'the IAM request conclusion is UNKNOWN', conclusion.blockers.map((b) => b.code)));
        for (const b of conclusion.blockers) blockers.push(blocker(b.code, b.message, b.evidence));
      } else if (r.conclusion === 'ALLOW') {
        iamPrecondition = rec('iam:sts-assume-role', 'iam-decision', 'satisfied', 'request conclusion ALLOW with verified grants and complete deny-capable coverage', r.decisive.map((a) => `${a.policyClass}:${a.policyName ?? ''}#${String(a.statementIndex)}`));
        if (blockers.length === 0 && init.state !== null && init.actor !== null && targetIncarnation !== null && request.sessionName !== null && request.durationSeconds !== null) {
          finalState = PathStateSchema.parse(
            applyAssumeRoleEffect({
              from: init.state,
              actor: init.actor,
              target: { roleArn: targetArn, accountId: accountOf(targetArn), roleIdentity: targetIncarnation.identityId, roleUniqueId: targetIncarnation.uniqueId },
              sessionName: request.sessionName,
              durationSeconds: request.durationSeconds,
              partition: snapshot.scope.partition,
              sessionRef: 'S1',
              stateId: 's1',
            }),
          );
          // Goal: the session created by this transition (S1) is a session of the goal role, bound to its current
          // incarnation and valid at the analysis time. A session already held in s0 never satisfies the goal of
          // the path (M3 finding F-M3-02): the certificate names S1 as the witness.
          const goalRole = ev.current('principal', spec.goal.roleArn);
          const created = finalState.sessions.find((s) => s.sessionRef === 'S1');
          const reached =
            created !== undefined &&
            created.roleArn === spec.goal.roleArn &&
            goalRole.identity !== null &&
            created.roleIdentity === goalRole.identity.identityId &&
            created.validity.issuedAt <= snapshot.analysisAsOf &&
            snapshot.analysisAsOf < created.validity.expiresAt;
          if (reached) label = 'VALIDATED';
          else blockers.push(blocker('goal-not-reached', `the successor state holds no current session of the goal role ${spec.goal.roleArn}`));
        }
      } else {
        iamPrecondition = rec('iam:sts-assume-role', 'iam-decision', 'not-satisfied', `request conclusion DENY (${r.denyBasis ?? 'no basis'})`, r.decisive.map((a) => `${a.policyClass}:${a.policyName ?? ''}#${String(a.statementIndex)}`));
        const kind = r.denyBasis === null ? undefined : REFUTATION_OF[r.denyBasis];
        if (kind === undefined) blockers.push(blocker('deny-without-direct-basis', 'the DENY has no direct refutation basis'));
        const classes = kind === undefined ? [] : denyingClasses(conclusion, evaluation.resolved, kind);
        // O-R2: an implicit refutation needs a denying class the evaluator attributes unambiguously; otherwise UNKNOWN.
        const observed = conclusion.provenance.run?.observation;
        const qualified = observed?.kind === 'evaluated' ? observed.implicitDenials.filter((d) => d.includes(':')) : [];
        if (kind !== undefined && kind !== 'robust-explicit-deny' && (classes.length === 0 || qualified.length > 0)) {
          blockers.push(blocker('denial-attribution-ambiguous', `the ${kind} refutation rests on an implicit denial the evaluator does not attribute unambiguously${qualified.length > 0 ? ` (${qualified.join(', ')})` : ''}`));
        }
        if (blockers.length === 0 && kind !== undefined) {
          refutation = { kind, classes };
          label = 'REJECTED';
        }
      }
    }
  } else if (inputErrors.length === 0) {
    blockers.push(blocker('not-evaluated', 'the request was not evaluated'));
  }
  if (iamPrecondition !== null) preconditions.push(iamPrecondition);
  if (label === 'INPUT_ERROR') blockers.splice(0, blockers.length, ...inputErrors);

  // Records.
  const transition: TransitionRecord | null =
    init.state === null || init.actor === null
      ? null
      : TransitionRecordSchema.parse({
          schema: TRANSITION_RECORD_SCHEMA,
          step: 1,
          family: 'assume-role',
          familyVersion: family?.version ?? 'unknown',
          catalogVersion: CATALOG_VERSION,
          actor: init.actor.sessionRef,
          fromState: digestOf(init.state),
          request: { action: 'sts:AssumeRole', principalArn: init.actor.principalArn, resourceArn: targetArn, resourceAccountId: accountOf(targetArn), parameters: spec.transition.request.parameters },
          preconditions,
          effect: finalState === null ? { state: 'not-applied', reason: label === 'VALIDATED' ? 'internal' : `no justified ALLOW with satisfied preconditions (${label})` } : { state: 'applied', effect: ASSUME_ROLE_EFFECT, sessionRef: 'S1', toState: digestOf(finalState) },
        } satisfies TransitionRecord);
  if (label === 'VALIDATED' && transition === null) throw new Error('internal: VALIDATED without a transition record');

  const conditions = {
    assumptions: sorted([...(init.state?.assumptions ?? []), ...(conclusion?.conditions.assumptions.map((a) => a.assumptionId) ?? [])]),
    fixedParameters: [...spec.transition.request.parameters].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
  };
  const scope = { statement: clip(scopeStatement), limitations: limitations.slice(0, 32) };

  let certificate: PathCertificate | null = null;
  if ((label === 'VALIDATED' || label === 'REJECTED') && init.state !== null && transition !== null && evaluation !== null && conclusion?.result.kind === 'conclusion') {
    const base = {
      schema: PATH_CERTIFICATE_SCHEMA,
      candidateId: spec.candidateId,
      specId: spec.specId,
      snapshot: input.bindings.snapshot,
      initialState: canonicalRefOf(init.state),
      transition: canonicalRefOf(transition),
      evaluation: canonicalRefOf(evaluation),
      conditions,
      scope,
      versions,
    } as const;
    certificate =
      label === 'VALIDATED' && finalState !== null
        ? PathCertificateSchema.parse({ ...base, kind: 'witness', finalState: canonicalRefOf(finalState), goal: { kind: 'role-session', roleArn: spec.goal.roleArn, satisfiedBy: 'S1' }, decisive: conclusion.result.decisive })
        : PathCertificateSchema.parse({ ...base, kind: 'direct-refutation', refutation: { kind: refutation?.kind, decisive: conclusion.result.decisive, denyingClasses: refutation?.classes ?? [] } });
  }

  const result: PathResult = PathResultSchema.parse({
    schema: PATH_RESULT_SCHEMA,
    candidateId: spec.candidateId,
    specId: spec.specId,
    engineLabel: label,
    verificationStatus: 'PENDING',
    exposed: exposedLabelOf(label, 'PENDING'),
    blockers: label === 'VALIDATED' || label === 'REJECTED' ? [] : dedupe(blockers).slice(0, 64),
    certificate: certificate === null ? null : canonicalRefOf(certificate),
    records: {
      initialState: init.state === null ? null : canonicalRefOf(init.state),
      transition: transition === null ? null : canonicalRefOf(transition),
      evaluation: evaluation === null ? null : canonicalRefOf(evaluation),
      finalState: finalState === null ? null : canonicalRefOf(finalState),
    },
    bindings: { ...input.bindings, candidate: candidateRef },
    conditions,
    scope,
    counters: { steps: finalState === null ? 0 : 1, maxSteps: 1, evaluations: evaluation?.counters.evaluatorCalls ?? 0, maxEvaluations: 1, truncated: false },
    versions,
  } satisfies PathResult);
  return { result, certificate, initialState: init.state, transition, evaluation, finalState };
}

function dedupe(list: readonly PathBlocker[]): PathBlocker[] {
  const seen = new Set<string>();
  const out: PathBlocker[] = [];
  for (const b of list) {
    const key = `${b.code}\u0000${b.message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(b);
  }
  return out;
}
