// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The baseline of isolated steps (M7b): every request of a declared path
 * asked on its own, with the same request classifier as the product and on
 * the initial snapshot. No step sees what another does: neither a changed
 * policy, nor what a session carries, nor a condition of another step. What
 * the comparison with the product shows is then the part of composition.
 *
 * A session does not exist before the step that opens it. The request of a
 * session is therefore asked for the role as the initial snapshot has it, and
 * only the identity of the session is added. A principal that the initial
 * snapshot does not have leaves the step unknown and never denied.
 *
 * What a request says of the call of its own step is no composition: a request
 * that says something else than its step is not the act of the step, here as in
 * the product, and leaves the step unknown.
 *
 * What the baseline is not meant to see is not repaired and not counted as a
 * step: that the candidate and its history differ, that a session has another
 * name than the step that opens it, that two conditions exclude each other.
 */
import { DeclaredKeyDomain, RequestSpec, projectedSession, type BaselineReason, type ClassificationStatus, type EntityRef, type ExposedOutcome, type PathSpec, type RequestClassification, type Snapshot } from '../domain/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import { classifyRequest, normalizeKey, type GroupSources } from '../validation/index.js';

export const ISOLATED_STEP_BASELINE_VERSION = '0.4.0';

type PathStep = PathSpec['steps'][number];

/** One request to ask, or why it is not asked. */
export type IsolatedQuestion =
  | { readonly ask: true; readonly spec: RequestSpec; readonly domains: readonly unknown[]; readonly snapshot: Snapshot; readonly sessionAdded: boolean }
  | { readonly ask: false; readonly reason: BaselineReason };
export interface IsolatedStep {
  readonly position: number;
  readonly step: PathStep | null;
  /** What the path supplies as the request of the step. */
  readonly request: PathSpec['requests'][number] | null;
  readonly question: IsolatedQuestion;
}

const no = (code: string): IsolatedQuestion => ({ ask: false, reason: { code, stage: 'input' } });

/** The one current identity that an ARN names in a snapshot, or null. */
function currentPrincipal(snapshot: Snapshot, arn: string): Snapshot['identities'][number] | null {
  const found = snapshot.identities.filter((i) => i.arn === arn && i.existence === 'current');
  const [identity] = found;
  if (identity === undefined || found.length > 1) return null;
  return snapshot.aliases.find((a) => a.alias === `${identity.partition}:principal:${arn}`)?.current === identity.identityId ? identity : null;
}

/** The name of the session when an ARN is one of a session of this role, or null. */
function sessionOf(role: Snapshot['identities'][number], arn: string): string | null {
  if (role.entityType !== 'role' || role.arn === null) return null;
  const opened = `arn:${role.partition}:sts::${role.accountId ?? ''}:assumed-role/${role.arn.slice(role.arn.lastIndexOf('/') + 1)}/`;
  const name = arn.startsWith(opened) ? arn.slice(opened.length) : '';
  return name === '' || name.includes('/') ? null : name;
}

/** The keys that the call of a role assumption settles, and what this step gives each. */
const PASSED: readonly (readonly [string, (s: Extract<PathStep, { readonly kind: 'assume-role' }>) => readonly string[]])[] = [
  ['sts:rolesessionname', (s) => [s.sessionName]],
  ['sts:sourceidentity', (s) => (s.sourceIdentity === null ? [] : [s.sourceIdentity])],
  ['aws:tagkeys', (s) => s.sessionTags],
  ['sts:transitivetagkeys', (s) => s.transitiveTagKeys],
];
const REQUEST_TAG = 'aws:requesttag/';

/**
 * Whether a request says of its own step, or of the credentials of a user,
 * what is not so, or gives a domain where the step gives the value. What a
 * session has from an earlier step is not looked at. A session hands its
 * source identity on, so when the step names none, the request of a session is
 * right to have one: the step alone cannot say which.
 */
function saysOtherwise(step: PathStep, spec: RequestSpec, domains: readonly unknown[], byUser: boolean, bySession: boolean): boolean {
  const handedOn = (key: string): boolean => bySession && key === 'sts:sourceidentity' && step.kind === 'assume-role' && step.sourceIdentity === null;
  const settled = [...(byUser ? ['aws:tokenissuetime'] : []), ...(step.kind === 'assume-role' ? PASSED.map(([key]) => key).filter((key) => !handedOn(key)) : [])];
  const isTag = (key: string): boolean => step.kind === 'assume-role' && key.startsWith(REQUEST_TAG);
  // Malformed domains are refused where the request is classified.
  const open = domains.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []).map((d) => normalizeKey(d.key));
  if (open.some((key) => settled.includes(key) || isTag(key))) return true;
  return spec.declaredContext.some((d) => {
    const key = normalizeKey(d.key);
    const { value: v } = d;
    if (byUser && key === 'aws:tokenissuetime') return v.state === 'present';
    if (step.kind !== 'assume-role' || handedOn(key)) return false;
    if (isTag(key)) return step.sessionTags.some((t) => t.toLowerCase() === key.slice(REQUEST_TAG.length)) !== (v.state === 'present');
    const passed = PASSED.find(([name]) => name === key)?.[1](step);
    if (passed === undefined) return false;
    const said: readonly string[] = v.state !== 'present' ? [] : typeof v.value === 'string' ? [v.value] : v.value;
    return !(said.every((x) => passed.includes(x)) && passed.every((x) => said.includes(x)));
  });
}

const arnOf = (e: EntityRef): string | null => (e.kind === 'principal' ? e.arn : null);
const objectOf = (e: EntityRef): string | null => (e.kind === 'resource' ? e.arn : null);

function questionOf(transition: PathSpec['candidate']['transitions'][number] | undefined, step: PathStep | undefined, request: PathSpec['requests'][number] | null, snapshot: Snapshot): IsolatedQuestion {
  if (transition === undefined || step === undefined) return no('no-step');
  if (request === null) return no('no-request');
  const parsed = RequestSpec.safeParse(request.spec);
  if (!parsed.success) return no('request-malformed');
  const spec = parsed.data;
  const [actorArn, target] = [arnOf(transition.actor), step.kind === 'read-object' ? objectOf(transition.target) : arnOf(transition.target)];
  const [action, resource] = step.kind === 'operation' ? [step.operation, step.targetArn] : step.kind === 'read-object' ? ['s3:GetObject', step.objectArn] : [step.kind === 'assume-role' ? 'sts:AssumeRole' : 'iam:PassRole', step.roleArn];
  if (actorArn === null || spec.action !== action || spec.resourceArn !== resource || target !== resource) return no('request-mismatch');
  const actor = currentPrincipal(snapshot, actorArn);
  if (actor === null || (step.kind !== 'read-object' && currentPrincipal(snapshot, resource) === null)) return no('absent-in-initial-snapshot');
  if (saysOtherwise(step, spec, request.domains, actor.entityType === 'user', spec.principalArn !== actorArn)) return no('request-mismatch');
  const ask = (asked: Snapshot): IsolatedQuestion => ({ ask: true, spec, domains: request.domains, snapshot: asked, sessionAdded: asked !== snapshot });
  if (spec.principalArn === actorArn) return ask(snapshot);
  const sessionName = sessionOf(actor, spec.principalArn);
  if (sessionName === null) return no('request-mismatch');
  const session = projectedSession({ role: actor, roleArn: actorArn, sessionArn: spec.principalArn, sessionName, stepId: step.stepId });
  // A session that the evidence already has is asked as the evidence has it.
  if (snapshot.aliases.some((a) => a.alias === session.alias.alias)) return ask(snapshot);
  return ask({ ...snapshot, identities: [...snapshot.identities, session.identity], aliases: [...snapshot.aliases, session.alias], effective: [...snapshot.effective, ...session.effective] });
}

/** Every step of a path as a question of its own. Each one depends on its own step and on the initial snapshot only. */
export function isolatedSteps(path: PathSpec, snapshot: Snapshot): IsolatedStep[] {
  const { transitions } = path.candidate;
  return Array.from({ length: Math.max(transitions.length, path.steps.length) }, (_, i): IsolatedStep => {
    const step = path.steps[i];
    const request = path.requests.find((r) => r.stepId === step?.stepId) ?? null;
    return { position: i + 1, step: step ?? null, request, question: questionOf(transitions[i], step, request, snapshot) };
  });
}

const OUTCOME: Readonly<Record<ClassificationStatus, ExposedOutcome>> = Object.freeze({ 'allowed-in-every-region': 'VALIDATED', 'denied-in-every-region': 'REJECTED', 'depends-on-context': 'CONDITIONAL', unknown: 'UNKNOWN' });

/**
 * Whether the call of a step needs a permission beside its action
 * (`sts:SetSourceIdentity`, `sts:TagSession`) for what the step itself
 * passes. What it inherits from an earlier session is composition. A launch
 * needs `ec2:RunInstances` for each resource, and a role that the service can
 * assume; the reading of an object that a key encrypts needs `kms:Decrypt`.
 */
export const needsMore = (step: PathStep | null): boolean => step?.kind === 'launch-instance' || (step?.kind === 'read-object' && step.encryption.state === 'kms') || (step?.kind === 'assume-role' && (step.sourceIdentity !== null || step.sessionTags.length + step.transitiveTagKeys.length > 0));

export type IsolatedClaim = { readonly ok: true; readonly classification: RequestClassification; readonly outcome: ExposedOutcome } | { readonly ok: false; readonly reason: BaselineReason };

/** The claim of the engine for one question. The group evidence is about users: a session inherits no policy of a group. */
export async function claimOf(question: Extract<IsolatedQuestion, { readonly ask: true }>, use: { readonly store: ArtifactStore; readonly evaluator: Evaluator; readonly groups: GroupSources | undefined }): Promise<IsolatedClaim> {
  const { spec, domains, snapshot, sessionAdded } = question;
  const c = await classifyRequest({ snapshot, spec, domains, store: use.store, evaluator: use.evaluator, groups: sessionAdded ? undefined : use.groups });
  return c.ok ? { ok: true, classification: c.value, outcome: OUTCOME[c.value.engineStatus] } : { ok: false, reason: { code: 'request-not-classified', stage: 'input' } };
}
