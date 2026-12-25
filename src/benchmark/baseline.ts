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
import { DeclaredKeyDomain, RequestSpec, STEP_PARTS, decryptPartId, launchPartId, partId, projectedSession, type BaselineReason, type ClassificationStatus, type EntityRef, type ExposedOutcome, type PathSpec, type RequestClassification, type Snapshot } from '../domain/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import { FOR_A_RESOURCE, LAUNCH_KEYS, OF_A_CALLING_SERVICE, apartFrom, classifyRequest, inBoth, normalizeKey, ofOtherCredentials, regionOfStep, sentElsewhere, serviceTrustOpen, unlikeChange, unlikeDecrypt, unlikeLaunch, type GroupSources } from '../validation/index.js';

export const ISOLATED_STEP_BASELINE_VERSION = '0.5.0';

type PathStep = PathSpec['steps'][number];

/** One request to ask, or why it is not asked. */
export type IsolatedQuestion =
  | { readonly ask: true; readonly spec: RequestSpec; readonly domains: readonly unknown[]; readonly snapshot: Snapshot; readonly sessionAdded: boolean }
  | { readonly ask: false; readonly reason: BaselineReason };
/** A permission that a step needs beside its action. */
export interface IsolatedPart {
  readonly stepId: string;
  readonly action: string;
  readonly resource: string;
  /** AWS says that the call needs the permission. Of tags that a session only hands on it does not: a denial then says nothing. */
  readonly documented: boolean;
}
export interface IsolatedStep {
  readonly position: number;
  readonly step: PathStep | null;
  /** Null for the action of the step. */
  readonly part: IsolatedPart | null;
  /** The permissions beside the action that are asked for next to it. */
  readonly apart: readonly string[];
  /** What the path supplies as the request of the step, or of the part. */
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
/** Only temporary credentials have an issue time and, except in a role assumption, which can pass a code of its own, a second factor. */
const NOT_OF_A_USER = ['aws:tokenissuetime', 'aws:multifactorauthpresent', 'aws:multifactorauthage'];

/**
 * Whether a request says of its own step, or of the credentials of a user,
 * what is not so, or gives a domain where the step gives the value. What a
 * session has from an earlier step is not looked at. A session hands its
 * source identity on, so when the step names none, the request of a session is
 * right to have one: the step alone cannot say which.
 */
function saysOtherwise(step: PathStep, spec: RequestSpec, domains: readonly unknown[], byUser: boolean, bySession: boolean): boolean {
  const handedOn = (key: string): boolean => bySession && key === 'sts:sourceidentity' && step.kind === 'assume-role' && step.sourceIdentity === null;
  // Nor has a user what only a service or an identity provider puts in the credentials of a role. No step is the call of a service, for a resource or for somebody.
  const notOfUser = step.kind === 'assume-role' ? NOT_OF_A_USER.slice(0, 1) : NOT_OF_A_USER;
  const without = (key: string): boolean => FOR_A_RESOURCE.includes(key) || (step.kind === 'assume-role' && OF_A_CALLING_SERVICE.includes(key)) || (byUser && (notOfUser.includes(key) || ofOtherCredentials(key)));
  const region = regionOfStep(step);
  const overTls = 'aws:securetransport';
  const settled = [...(region === null ? [] : ['aws:requestedregion', overTls]), ...(step.kind === 'launch-instance' ? LAUNCH_KEYS : []), ...(step.kind === 'assume-role' ? PASSED.map(([key]) => key).filter((key) => !handedOn(key)) : [])];
  const isTag = (key: string): boolean => step.kind !== 'operation' && key.startsWith(REQUEST_TAG);
  // Malformed domains are refused where the request is classified.
  const open = domains.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []).map((d) => ({ key: normalizeKey(d.key), values: d.values }));
  // The request of a user can have a second factor of its own. It does not say that it has none.
  const noFactor = (key: string, said: readonly string[]): boolean => byUser && key === 'aws:multifactorauthpresent' && said.includes('false');
  if (sentElsewhere(step, spec) || open.some(({ key, values }) => without(key) || settled.includes(key) || isTag(key) || noFactor(key, values))) return true;
  return spec.declaredContext.some((d) => {
    const key = normalizeKey(d.key);
    const { value: v } = d;
    if (without(key)) return d.justification.kind === 'environment' || (v.state === 'present' && !(key === 'aws:viaawsservice' && v.value === 'false'));
    if (byUser && key === 'aws:multifactorauthpresent' && (d.justification.kind === 'environment' || noFactor(key, v.state === 'present' ? [v.value].flat() : []))) return true;
    // What a session hands on has one value too, whichever it is.
    if ((settled.includes(key) || handedOn(key) || isTag(key)) && d.justification.kind === 'environment') return true;
    if (key === 'aws:requestedregion' && region !== null) return v.state !== 'present' || v.value !== region;
    // Amazon S3 returns an object that a key encrypts only over TLS.
    if (key === overTls && region !== null) return v.state !== 'present' || v.value !== 'true';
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

/** Why a request is not about what its step does, or null: for a part also next to the requests of the same call before it. */
function unlikeStep(step: PathStep, part: IsolatedPart | null, spec: RequestSpec, domains: readonly unknown[]): string | null {
  if (step.kind === 'operation') return unlikeChange(spec, [...domains], step.parameters);
  if (step.kind === 'launch-instance') return unlikeLaunch(spec, step);
  return step.kind === 'read-object' && part !== null ? unlikeDecrypt(spec, [...domains], step) : null;
}

/** The action of a step and what it is done to. */
const actOf = (step: PathStep): readonly [action: string, resource: string] => (step.kind === 'operation' ? [step.operation, step.targetArn] : step.kind === 'read-object' ? ['s3:GetObject', step.objectArn] : [step.kind === 'assume-role' ? 'sts:AssumeRole' : 'iam:PassRole', step.roleArn]);

/** What a step needs beside its action, as far as the step says it, and what else the path has a request for. */
function partsOf(step: PathStep, supplied: ReadonlySet<string>): readonly IsolatedPart[] {
  if (step.kind === 'launch-instance') return step.resources.map((resource, i) => ({ stepId: launchPartId(step.stepId, i + 1), action: 'ec2:RunInstances', resource, documented: true }));
  if (step.kind === 'read-object') return step.encryption.state === 'kms' ? [{ stepId: decryptPartId(step.stepId), action: 'kms:Decrypt', resource: step.encryption.keyArn, documented: true }] : [];
  if (step.kind === 'operation') return [];
  // A session hands on what it has: then only the path has a request for the permission, and the step does not say why.
  const passes = { 'set-source-identity': step.sourceIdentity !== null, 'tag-session': step.sessionTags.length + step.transitiveTagKeys.length > 0 };
  const names = (['set-source-identity', 'tag-session'] as const).filter((name) => passes[name] || supplied.has(partId(step.stepId, name)));
  return names.map((name) => ({ stepId: partId(step.stepId, name), action: STEP_PARTS[name], resource: step.roleArn, documented: name === 'set-source-identity' || passes[name] }));
}

type Supplied = PathSpec['requests'][number];
function questionOf(transition: PathSpec['candidate']['transitions'][number] | undefined, step: PathStep | undefined, part: IsolatedPart | null, request: Supplied | null, before: readonly Supplied[], snapshot: Snapshot): IsolatedQuestion {
  if (transition === undefined || step === undefined) return no('no-step');
  if (request === null) return no('no-request');
  const parsed = RequestSpec.safeParse(request.spec);
  if (!parsed.success) return no('request-malformed');
  const spec = parsed.data;
  const [actorArn, target] = [arnOf(transition.actor), step.kind === 'read-object' ? objectOf(transition.target) : arnOf(transition.target)];
  const [action, resource] = actOf(step);
  if (actorArn === null || spec.action !== (part?.action ?? action) || spec.resourceArn !== (part?.resource ?? resource) || target !== resource) return no('request-mismatch');
  const actor = currentPrincipal(snapshot, actorArn);
  if (actor === null || (step.kind !== 'read-object' && currentPrincipal(snapshot, resource) === null)) return no('absent-in-initial-snapshot');
  if (saysOtherwise(step, spec, request.domains, actor.entityType === 'user', spec.principalArn !== actorArn) || unlikeStep(step, part, spec, request.domains) !== null) return no('request-mismatch');
  // The requests of one call are made together, by one session and over one network.
  const others = before.flatMap((r) => { const other = RequestSpec.safeParse(r.spec); return other.success ? [{ spec: other.data, domains: r.domains }] : []; });
  if (others.some((o) => spec.principalArn !== o.spec.principalArn || apartFrom(spec, request.domains, o.spec, o.domains, step.kind, snapshot) !== null)) return no('request-mismatch');
  const ask = (asked: Snapshot): IsolatedQuestion => ({ ask: true, spec, domains: request.domains, snapshot: asked, sessionAdded: asked !== snapshot });
  if (spec.principalArn === actorArn) return ask(snapshot);
  const sessionName = sessionOf(actor, spec.principalArn);
  if (sessionName === null) return no('request-mismatch');
  const session = projectedSession({ role: actor, roleArn: actorArn, sessionArn: spec.principalArn, sessionName, stepId: step.stepId });
  // A session that the evidence already has is asked as the evidence has it.
  if (snapshot.aliases.some((a) => a.alias === session.alias.alias)) return ask(snapshot);
  return ask({ ...snapshot, identities: [...snapshot.identities, session.identity], aliases: [...snapshot.aliases, session.alias], effective: [...snapshot.effective, ...session.effective] });
}

/** Every step of a path as a question of its own, and after it those for what its call needs beside its action. Each one depends on its own step and on the initial snapshot only. */
export function isolatedSteps(path: PathSpec, snapshot: Snapshot): IsolatedStep[] {
  const { transitions } = path.candidate;
  const supplied = new Set(path.requests.map((r) => r.stepId));
  const asked: IsolatedStep[] = [];
  for (let i = 0; i < Math.max(transitions.length, path.steps.length); i++) {
    const step = path.steps[i];
    const parts = step === undefined ? [] : partsOf(step, supplied);
    const before: Supplied[] = [];
    for (const part of [null, ...parts]) {
      const request = path.requests.find((r) => r.stepId === (part ?? step)?.stepId) ?? null;
      asked.push({ position: asked.length + 1, step: step ?? null, part, apart: part === null && step?.kind === 'assume-role' ? parts.map((p) => p.action) : [], request, question: questionOf(transitions[i], step, part, request, before, snapshot) });
      if (request !== null) before.push(request);
    }
  }
  return asked;
}

const OUTCOME: Readonly<Record<ClassificationStatus, ExposedOutcome>> = Object.freeze({ 'allowed-in-every-region': 'VALIDATED', 'denied-in-every-region': 'REJECTED', 'depends-on-context': 'CONDITIONAL', unknown: 'UNKNOWN' });

/** Why an answer cannot be used although the request has one, or null. */
async function openOf({ step, part }: Pick<IsolatedStep, 'step' | 'part'>, spec: RequestSpec, snapshot: Snapshot, c: RequestClassification, store: ArtifactStore): Promise<BaselineReason | null> {
  if (part !== null && step?.kind === 'assume-role') {
    if (!part.documented && c.engineStatus !== 'allowed-in-every-region' && c.engineStatus !== 'unknown') return { code: 'permission-not-documented', stage: 'evaluation' };
    // AWS asks for these in a policy of the caller and in the trust policy.
    return inBoth(c) ? null : { code: 'permission-in-one-policy', stage: 'evaluation' };
  }
  // A role that the service cannot assume gives the instance no credentials.
  if (part !== null || step?.kind !== 'launch-instance' || c.engineStatus === 'denied-in-every-region') return null;
  return (await serviceTrustOpen({ snapshot, passes: spec, store })) === null ? null : { code: 'service-trust-not-established', stage: 'sources' };
}

/** The claim of the engine; `open` is why it has no outcome in its step all the same. */
export type IsolatedClaim = { readonly ok: true; readonly classification: RequestClassification; readonly outcome: ExposedOutcome; readonly open: BaselineReason | null } | { readonly ok: false; readonly reason: BaselineReason };

/** The claim of the engine for one question. The group evidence is about users: a session inherits no policy of a group. */
export async function claimOf(asked: Pick<IsolatedStep, 'step' | 'part' | 'apart'>, question: Extract<IsolatedQuestion, { readonly ask: true }>, use: { readonly store: ArtifactStore; readonly evaluator: Evaluator; readonly groups: GroupSources | undefined }): Promise<IsolatedClaim> {
  const { spec, domains, snapshot, sessionAdded } = question;
  const c = await classifyRequest({ snapshot, spec, domains, store: use.store, evaluator: use.evaluator, groups: sessionAdded ? undefined : use.groups, apart: asked.apart });
  if (!c.ok) return { ok: false, reason: { code: 'request-not-classified', stage: 'input' } };
  const open = await openOf(asked, spec, snapshot, c.value, use.store);
  return { ok: true, classification: c.value, outcome: open === null ? OUTCOME[c.value.engineStatus] : 'UNKNOWN', open };
}
