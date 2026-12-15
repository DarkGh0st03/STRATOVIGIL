// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * AssumeRole family model for M3 (catalog data, operation preconditions and
 * abstract effect; MC4 declared TCB, shared by the engine and the verifier).
 *
 * Pure functions over explicit inputs: they never read evidence. Whether the
 * initial session and the roles exist, and which incarnation they are, is
 * established separately by the engine and by the verifier from the snapshot.
 *
 * Operation preconditions describe the validity of the fixed request
 * (STS-AR request parameters, role chaining limit) and of the initial session
 * window. They are not the IAM decision and do not show that the API call
 * would succeed (quotas, service availability, MaxSessionDuration of the
 * role beyond the documented floor are not modelled).
 *
 * The effect creates an abstract session of the target role: identity,
 * incarnation, name and validity window. It holds no credential. It is
 * applied only after a justified ALLOW and satisfied preconditions.
 */
import type { NameValue, PathState, PreconditionRecord, SessionDescriptor } from '../domain/index.js';
import { ATTACKER_CHOICE_RULES, inChoiceDomain } from './catalog.js';

export const ASSUME_ROLE_MODEL_VERSION = '0.1.0';
export const ASSUME_ROLE_EFFECT = 'assume-role/create-role-session';

/** Every AssumeRole request parameter (STS-AR); `RoleArn` is the transition target, not a parameter here. */
export const ASSUME_ROLE_PARAMETERS: readonly string[] = Object.freeze([
  'RoleSessionName',
  'DurationSeconds',
  'Policy',
  'PolicyArns',
  'Tags',
  'TransitiveTagKeys',
  'ExternalId',
  'SerialNumber',
  'TokenCode',
  'SourceIdentity',
  'ProvidedContexts',
]);

/** Parameters the M3 model represents; any other documented parameter is unsupported (UNKNOWN). */
export const MODELLED_PARAMETERS: readonly string[] = Object.freeze(['RoleSessionName', 'DurationSeconds']);

/** STS-AR: DurationSeconds 900–43200; role chaining limits the session to one hour. */
export const DURATION_BOUNDS = Object.freeze({ min: 900, max: 43_200, chainedMax: 3_600, roleMaxSessionFloor: 3_600 });

/** Bounds of the declared initial session window (STS: 900 s minimum, 43200 s maximum session). */
export const SESSION_WINDOW_BOUNDS = Object.freeze({ minSeconds: 900, maxSeconds: 43_200 });

const rec = (preconditionId: string, kind: PreconditionRecord['kind'], status: PreconditionRecord['status'], detail: string, evidence: string[] = []): PreconditionRecord => ({
  preconditionId,
  kind,
  status,
  detail: detail.slice(0, 1024),
  evidence,
});

const seconds = (iso: string): number => Date.parse(iso) / 1000;

/** ISO instant without milliseconds when they are zero (stable canonical form). */
export function instantPlus(iso: string, addSeconds: number): string {
  return new Date(Date.parse(iso) + addSeconds * 1000).toISOString().replace('.000Z', 'Z');
}

export function sessionArnOf(partition: string, accountId: string, roleArn: string, sessionName: string): string {
  const roleName = roleArn.slice(roleArn.lastIndexOf('/') + 1);
  return `arn:${partition}:sts::${accountId}:assumed-role/${roleName}/${sessionName}`;
}

/** State precondition: the declared window is well formed, bounded and contains the analysis time. */
export function checkSessionWindow(window: { readonly issuedAt: string; readonly expiresAt: string }, analysisAsOf: string): PreconditionRecord {
  const issued = seconds(window.issuedAt);
  const expires = seconds(window.expiresAt);
  const now = seconds(analysisAsOf);
  const length = expires - issued;
  if (!(length >= SESSION_WINDOW_BOUNDS.minSeconds && length <= SESSION_WINDOW_BOUNDS.maxSeconds)) {
    return rec('state:session-window-bounded', 'state', 'not-satisfied', `validity window of ${String(length)} s outside ${String(SESSION_WINDOW_BOUNDS.minSeconds)}–${String(SESSION_WINDOW_BOUNDS.maxSeconds)} s`);
  }
  if (!(issued <= now && now < expires)) {
    return rec('state:session-window-bounded', 'state', 'not-satisfied', `analysis time ${analysisAsOf} is outside the validity window ${window.issuedAt} – ${window.expiresAt}`);
  }
  return rec('state:session-window-bounded', 'state', 'satisfied', `analysis time inside the validity window ${window.issuedAt} – ${window.expiresAt} (${String(length)} s)`);
}

export interface RequestCheck {
  readonly preconditions: readonly PreconditionRecord[];
  /** Names that are not AssumeRole parameters at all: an invalid candidate (INPUT_ERROR). */
  readonly invalid: readonly string[];
  /** Documented parameters the model does not represent: UNKNOWN. */
  readonly unsupported: readonly string[];
  readonly sessionName: string | null;
  readonly durationSeconds: number | null;
}

/** Operation preconditions of the fixed request (STS-AR); `chained` when the caller is a role session. */
export function checkAssumeRoleRequest(parameters: readonly NameValue[], chained: boolean): RequestCheck {
  const out: PreconditionRecord[] = [];
  const invalid = parameters.map((p) => p.name).filter((n) => !ASSUME_ROLE_PARAMETERS.includes(n));
  const unsupported = parameters.map((p) => p.name).filter((n) => ASSUME_ROLE_PARAMETERS.includes(n) && !MODELLED_PARAMETERS.includes(n));
  out.push(
    invalid.length > 0
      ? rec('operation:parameters-known', 'operation', 'not-satisfied', `not AssumeRole request parameters: ${invalid.join(', ')}`)
      : rec('operation:parameters-known', 'operation', 'satisfied', 'every parameter is an AssumeRole request parameter (STS-AR)'),
  );
  out.push(
    unsupported.length > 0
      ? rec('operation:parameters-modelled', 'operation', 'unknown', `parameters not modelled in M3: ${unsupported.join(', ')}`)
      : rec('operation:parameters-modelled', 'operation', 'satisfied', `only modelled parameters (${MODELLED_PARAMETERS.join(', ')})`),
  );
  const nameParam = parameters.find((p) => p.name === 'RoleSessionName');
  const rule = ATTACKER_CHOICE_RULES.find((r) => r.ruleId === 'assume-role/role-session-name');
  let sessionName: string | null = null;
  if (nameParam === undefined) out.push(rec('operation:role-session-name', 'operation', 'not-satisfied', 'RoleSessionName is required (STS-AR)'));
  else if (rule === undefined || !inChoiceDomain(rule, nameParam.value)) out.push(rec('operation:role-session-name', 'operation', 'not-satisfied', 'RoleSessionName outside its documented domain (2–64 characters, [\\w+=,.@-])'));
  else {
    sessionName = nameParam.value;
    out.push(rec('operation:role-session-name', 'operation', 'satisfied', `RoleSessionName ${nameParam.value} within its documented domain (rule ${rule.ruleId})`));
  }
  const durationParam = parameters.find((p) => p.name === 'DurationSeconds');
  let durationSeconds: number | null = null;
  const max = chained ? DURATION_BOUNDS.chainedMax : DURATION_BOUNDS.max;
  if (durationParam === undefined) out.push(rec('operation:duration-seconds', 'operation', 'not-satisfied', 'the fixed request must state DurationSeconds'));
  else if (!/^[0-9]{1,6}$/.test(durationParam.value)) out.push(rec('operation:duration-seconds', 'operation', 'not-satisfied', 'DurationSeconds is not an integer'));
  else {
    const d = Number(durationParam.value);
    if (d < DURATION_BOUNDS.min || d > max) {
      out.push(rec('operation:duration-seconds', 'operation', 'not-satisfied', `DurationSeconds ${String(d)} outside ${String(DURATION_BOUNDS.min)}–${String(max)} s${chained ? ' (role chaining: at most one hour)' : ''}`));
    } else if (d > DURATION_BOUNDS.roleMaxSessionFloor) {
      out.push(rec('operation:duration-seconds', 'operation', 'unknown', `DurationSeconds ${String(d)} above ${String(DURATION_BOUNDS.roleMaxSessionFloor)} s depends on the role's MaxSessionDuration, which is not evidenced`));
    } else {
      durationSeconds = d;
      out.push(rec('operation:duration-seconds', 'operation', 'satisfied', `DurationSeconds ${String(d)} within ${String(DURATION_BOUNDS.min)}–${String(Math.min(max, DURATION_BOUNDS.roleMaxSessionFloor))} s${chained ? ' (role chaining)' : ''}`));
    }
  }
  return { preconditions: out, invalid, unsupported, sessionName, durationSeconds };
}

export interface EffectInput {
  readonly from: PathState;
  readonly actor: SessionDescriptor;
  readonly target: { readonly roleArn: string; readonly accountId: string; readonly roleIdentity: string; readonly roleUniqueId: string };
  readonly sessionName: string;
  readonly durationSeconds: number;
  readonly partition: string;
  readonly sessionRef: string;
  readonly stateId: string;
}

/** Abstract deterministic effect: the successor state with a new session of the target role. The base snapshot is unchanged. */
export function applyAssumeRoleEffect(input: EffectInput): PathState {
  const issuedAt = input.from.analysisAsOf;
  const session: SessionDescriptor = {
    sessionRef: input.sessionRef,
    kind: 'role-session',
    principalArn: sessionArnOf(input.partition, input.target.accountId, input.target.roleArn, input.sessionName),
    roleArn: input.target.roleArn,
    accountId: input.target.accountId,
    roleIdentity: input.target.roleIdentity,
    roleUniqueId: input.target.roleUniqueId,
    sessionName: input.sessionName,
    validity: { issuedAt, expiresAt: instantPlus(issuedAt, input.durationSeconds) },
    // No Policy, Tags or SourceIdentity in the fixed request, and none on the caller session.
    sessionPolicy: 'none',
    sessionTags: 'none',
    sourceIdentity: input.actor.sourceIdentity,
    // The caller is always a role session in M3 (the only SessionDescriptor kind): role chaining.
    chained: true,
    origin: { kind: 'transition-effect', step: 1, effect: ASSUME_ROLE_EFFECT, fromSession: input.actor.sessionRef },
  };
  return {
    schema: input.from.schema,
    stateId: input.stateId,
    step: input.from.step + 1,
    snapshot: input.from.snapshot,
    analysisAsOf: input.from.analysisAsOf,
    sessions: [...input.from.sessions, session],
    assumptions: [...input.from.assumptions],
  };
}
