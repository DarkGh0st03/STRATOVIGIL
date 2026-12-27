// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Classifies a supplied, verified history: every supplied request on the
 * state before its own step (M4c, FR11, FR14, FR15).
 *
 * The history and its checked record come from the caller, who has required
 * their verification. Nothing here makes, extends, reorders or searches a
 * history or a request. A step without a request, a request that is not the
 * act of its step, and a state that cannot be projected leave the position
 * unknown. The positions are not independent questions: each is asked under
 * the supposed effects of the steps before it, and one unknown position
 * keeps the whole from being allowed. An established denial does not need
 * the other positions.
 */
import {
  DeclaredKeyDomain,
  HISTORY_CLASSIFICATION_LIMITS,
  HISTORY_CLASSIFICATION_SCHEMA,
  HistoryClassification,
  INITIAL_SESSION,
  LAUNCHED_SESSION_NAME,
  LaunchInstanceStep,
  ReadObjectStep,
  OperationClaim,
  OperationStep,
  AssumeRoleStep,
  PositionRequest,
  REQUEST_CLASSIFICATION_LIMITS,
  RequestSpec,
  STEP_PARTS,
  WrittenDocument,
  decryptPartId,
  launchPartId,
  partId,
  type ClassificationReason,
  type HistoryConclusion,
  type HistoryPosition,
  type HistoryPrincipalRecord,
  type InitialSession,
  type M1OverlayAdapterOutput,
  type RequestClassification,
  type SlotKey,
  type Snapshot,
  type StateOverlay,
  type StepPart,
  type TransitionHistory,
} from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import { operationEntry, slotKeyOf } from '../transitions/index.js';
import { normalizeKey, parseIsoDate } from './atoms.js';
import { apartTogether } from './context.js';
import { fragmentProfile, fragmentProfileDigest } from './fragment-profile.js';
import type { GroupSources } from './group-sources.js';
import { deriveNetwork } from './network.js';
import { projectPosition } from './position-state.js';
import { classifyRequest } from './request-classification.js';
import { LIFE, originOf } from './request-values.js';
import { digestOf } from './resolver.js';
import { serviceTrustOpen } from './service-trust.js';

export const HISTORY_CLASSIFIER_VERSION = '0.14.0';

export interface ClassifyHistoryInput {
  readonly history: TransitionHistory;
  /** The conclusion of the verified record of this history. */
  readonly conclusion: HistoryConclusion;
  readonly references: Pick<HistoryClassification['binding'], 'suppliedHistory' | 'historyVerification'>;
  readonly m1: M1OverlayAdapterOutput;
  /** The overlays of the verified environment. */
  readonly overlays: readonly StateOverlay[];
  /** The snapshot the adapter output was made from. */
  readonly snapshot: Snapshot;
  readonly requests: readonly unknown[];
  readonly documents: readonly unknown[];
  readonly store: ArtifactStore;
  readonly evaluator: Evaluator;
  /**
   * The group policies of users, joined to the base snapshot. No operation of
   * the catalogue changes a membership or a policy of a group, so they are the
   * same at every position.
   */
  readonly groups?: GroupSources | undefined;
  /** Lower bounds than the declared ones. */
  readonly limits?: { readonly maxCells: number };
}
export type ClassifyHistoryResult = { readonly ok: true; readonly value: HistoryClassification } | { readonly ok: false; readonly issues: readonly string[] };

const L = HISTORY_CLASSIFICATION_LIMITS;
const reason = (code: string, stage: ClassificationReason['stage'], subject: string, source: string): ClassificationReason => ({ code, stage, subject: subject.slice(0, 1024), source: source.slice(0, 1024) });

type Step = OperationStep | AssumeRoleStep | LaunchInstanceStep | ReadObjectStep;
const claimOf = (s: OperationStep): OperationClaim | null => {
  const c = OperationClaim.safeParse(s.claim);
  return c.success ? c.data : null;
};

/** What a declaration of the request says of a key: undefined when nothing. */
function declared(spec: Pick<RequestSpec, 'declaredContext'>, key: string): string | readonly string[] | null | undefined {
  const d = spec.declaredContext.find((e) => normalizeKey(e.key) === key);
  if (d === undefined) return undefined;
  return d.value.state === 'present' ? d.value.value : null;
}
const sameSet = (a: readonly string[], b: readonly string[]): boolean => new Set([...a, ...b]).size === new Set(a).size && new Set(a).size === new Set(b).size;

/**
 * Whether only credentials of another origin carry a key: those a service or
 * an identity provider gave to a role (IAM-KEYS, the availability of each). In
 * a history the credentials are long-term, or those of an `sts:AssumeRole`,
 * or those that Amazon EC2 gave to an instance: the one the history begins
 * on, or one that a step launches.
 */
const OTHER_CREDENTIALS: readonly string[] = ['aws:signinsessionarn', 'identitystore:userid', 'identitystore:identitystorearn'];
export const ofOtherCredentials = (key: string): boolean => OTHER_CREDENTIALS.includes(key) || originOf(key) !== null || key.startsWith('aws:originidentity/');
/** What only a service that calls for one of its resources says of that resource. The caller of a step is a user or a session. */
export const FOR_A_RESOURCE: readonly string[] = ['aws:sourcearn', 'aws:sourceaccount', 'aws:sourceorgid', 'aws:sourceorgpaths'];
const USER_ARN = /^arn:[^:]*:iam::[0-9]+:user\//u;
const SECOND_FACTOR = ['aws:multifactorauthpresent', 'aws:multifactorauthage'] as const;
/** What a service says when it makes the call. The credentials of a role assumption would then be given to that service. */
export const OF_A_CALLING_SERVICE: readonly string[] = ['aws:viaawsservice', 'aws:calledvia', 'aws:calledviafirst', 'aws:calledvialast'];

/**
 * What a request with the credentials of an instance can have for the keys
 * that the history leaves open, beside the ARN of the instance: where the
 * instance is, how the credentials reached it, and no second factor, as no
 * person signed in for them. `values` null: any one text.
 */
export const OF_AN_INSTANCE: ReadonlyMap<string, { readonly values: readonly string[] | null; readonly absent: boolean }> = new Map([
  ['aws:ec2instancesourcevpc', { values: null, absent: false }],
  ['aws:ec2instancesourceprivateipv4', { values: null, absent: false }],
  ['ec2:roledelivery', { values: ['1.0', '2.0'], absent: false }],
  ['aws:multifactorauthpresent', { values: ['false'], absent: true }],
]);

/** The instance that holds the credentials of a caller. Without an ARN when a step launches it: the id comes only then. */
interface Instance {
  readonly arn: string | null;
}

/** Why a declaration cannot be about credentials that this instance holds, or null. */
export function unlikeInstance(spec: Pick<RequestSpec, 'declaredContext'>, domains: PositionRequest['domains'], instance: Instance): string | null {
  const arn = declared(spec, 'ec2:sourceinstancearn');
  if (arn !== undefined && (arn === null || arn !== instance.arn)) return 'the instance is not the one that holds the credentials';
  for (const d of spec.declaredContext) {
    const can = OF_AN_INSTANCE.get(normalizeKey(d.key));
    if (can === undefined) continue;
    const value = d.value.state === 'present' ? d.value.value : null;
    const possible = value === null ? can.absent : typeof value === 'string' && (can.values?.includes(value) ?? true);
    if (d.justification.kind === 'environment' || !possible) return `${d.key} is declared as the credentials of an instance never have it`;
  }
  for (const d of domains.flatMap((x) => DeclaredKeyDomain.safeParse(x).data ?? [])) {
    const can = OF_AN_INSTANCE.get(normalizeKey(d.key));
    if (can !== undefined && ((d.absent && !can.absent) || d.empty || d.values.some((v) => can.values?.includes(v) === false))) return `the domain of ${d.key} has a state that the credentials of an instance never have`;
  }
  return null;
}

/** The call of a step, and the resource that its request names. */
function actOf(step: Step, arnOf: (identityId: string) => string | null): readonly [action: string | undefined, resource: string | null] {
  if (step.kind === 'read-object') return ['s3:GetObject', step.objectArn];
  if (step.kind === 'operation') return [claimOf(step)?.operation, arnOf(claimOf(step)?.target.identityId ?? '')];
  return [step.kind === 'assume-role' ? 'sts:AssumeRole' : 'iam:PassRole', arnOf(step.target.identityId)];
}

/** The region that a reading is sent to, where the step says it: that of the key of the object, which is in the region of the bucket. */
export function regionOfStep(step: { readonly kind: Exclude<Step['kind'], 'read-object'> } | Pick<ReadObjectStep, 'kind' | 'encryption'>): string | null {
  return step.kind === 'read-object' && step.encryption.state === 'kms' ? (step.encryption.keyArn.split(':')[3] ?? null) : null;
}

/** Whether a reading leaves a subnet of another region than that of the key of the object: its regional name is of the subnet's region. */
export function sentElsewhere(step: Parameters<typeof regionOfStep>[0], { network }: Pick<RequestSpec, 'network'>): boolean {
  const region = regionOfStep(step);
  return region !== null && network.state === 'from-vpc-subnet' && network.subnetArn.split(':')[3] !== region;
}

/** What keeps a request from being the act of a step by this caller, or null. `part` is a permission it needs beside its action. */
function mismatch(spec: RequestSpec, domains: PositionRequest['domains'], step: Step, caller: HistoryPrincipalRecord, callerArn: string, arnOf: (identityId: string) => string | null, instance: Instance | null, part: Part | null): string | null {
  if (spec.principalArn !== callerArn) return 'the principal is not the caller of the position';
  const [action, resource] = actOf(step, arnOf);
  if (spec.resourceArn !== (part === null ? resource : (part.resource ?? resource))) return 'the resource is not the target of the step';
  if (spec.action !== (part?.action ?? action)) return 'the action is not that of the step';
  if (caller.session !== null) {
    if (caller.sessionPolicy ? spec.sessionPolicy.state === 'none' : spec.sessionPolicy.state === 'declared') return 'the session policy is not that of the session';
    const source = declared(spec, 'aws:sourceidentity');
    if (source !== undefined && source !== caller.sourceIdentity) return 'the source identity is not that of the session';
    // AWS STS puts nothing about a second factor in the credentials of a role assumption, also when the call had one.
    if (instance === null && (![undefined, null, 'false'].includes(declared(spec, SECOND_FACTOR[0]) as string | null | undefined) || (declared(spec, SECOND_FACTOR[1]) ?? null) !== null)) return 'a second factor is declared for the credentials of a role assumption';
  }
  // The history says what these keys hold: they do not vary, and a domain could only leave the true value out.
  // Only temporary credentials carry a second factor, except for a role assumption, which can pass a code of its own.
  const without = caller.session !== null ? [] : ['aws:tokenissuetime', ...(step.kind === 'assume-role' ? [] : SECOND_FACTOR)];
  if (without.some((key) => (declared(spec, key) ?? null) !== null)) return 'an issue time or a second factor is declared for long-term credentials';
  if (caller.session === null && USER_ARN.test(callerArn)) {
    // A second factor can be used in the call itself; that none was used is not in a request with these credentials.
    const inDomains = domains.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []).filter((d) => normalizeKey(d.key) === SECOND_FACTOR[0]);
    if ([declared(spec, SECOND_FACTOR[0]) ?? [], ...inDomains.map((d) => d.values)].flat().includes('false')) return 'long-term credentials do not say that no second factor was used';
    if (spec.declaredContext.some((d) => d.justification.kind === 'environment' && normalizeKey(d.key) === SECOND_FACTOR[0])) return `${SECOND_FACTOR[0]} is said to vary, and long-term credentials leave it only some values`;
  }
  const present = spec.declaredContext.filter((d) => d.value.state === 'present').map((d) => normalizeKey(d.key));
  const unlike = instance === null ? null : unlikeInstance(spec, domains, instance);
  if (unlike !== null) return unlike;
  const ofOthers = (key: string): boolean => ofOtherCredentials(key) && (instance === null || (key !== 'ec2:sourceinstancearn' && !OF_AN_INSTANCE.has(key)));
  const other = present.find(ofOthers);
  if (instance !== null && present.includes(SECOND_FACTOR[1])) return 'the age of a second factor is declared for the credentials of an instance';
  if (other !== undefined) return `${other} is declared, which the credentials of the history do not carry`;
  const calledFor = present.find((k) => FOR_A_RESOURCE.includes(k));
  if (calledFor !== undefined) return `${calledFor} is declared, which only the request of a service has`;
  const service = step.kind === 'assume-role' ? present.find((k) => OF_A_CALLING_SERVICE.includes(k) && !(k === 'aws:viaawsservice' && declared(spec, k) === 'false')) : undefined;
  if (service !== undefined) return `${service} says that a service makes the call, and the credentials would not be given to the caller`;
  const determined = [...FOR_A_RESOURCE, ...(instance === null ? [] : ['ec2:sourceinstancearn', SECOND_FACTOR[1]]), ...(caller.session === null ? without : ['aws:sourceidentity', ...(instance === null ? SECOND_FACTOR : [])]), ...(step.kind === 'assume-role' ? [...OF_A_CALLING_SERVICE, 'sts:sourceidentity', 'sts:rolesessionname', 'aws:tagkeys', 'sts:transitivetagkeys'] : []), ...(step.kind === 'launch-instance' ? LAUNCH_KEYS : []), ...(regionOfStep(step) === null ? [] : ['aws:requestedregion', 'aws:securetransport'])];
  const region = regionOfStep(step);
  if (region !== null && ![undefined, 'true'].includes(declared(spec, 'aws:securetransport') as string | undefined)) return 'Amazon S3 returns an object that a key encrypts only over TLS';
  if (sentElsewhere(step, spec)) return 'the region of the subnet is not that of the step';
  if (region !== null && declared(spec, 'aws:requestedregion') !== undefined && declared(spec, 'aws:requestedregion') !== region) return 'the region of the request is not that of the step';
  // Malformed domains are refused where the request is classified.
  const fixed = (d: { readonly key: string }): boolean => determined.includes(normalizeKey(d.key)) || ofOthers(normalizeKey(d.key)) || (step.kind !== 'operation' && normalizeKey(d.key).startsWith('aws:requesttag/'));
  const given = domains.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []).find(fixed);
  if (given !== undefined) return `a domain is declared for ${given.key}, which the history determines`;
  const varying = spec.declaredContext.find((d) => d.justification.kind === 'environment' && fixed(d));
  if (varying !== undefined) return `${varying.key} is said to vary, and the history determines it`;
  if (step.kind === 'read-object') return part === null ? null : unlikeDecrypt(spec, domains, step);
  if (step.kind === 'operation') return unlikeChange(spec, domains, claimOf(step)?.parameters ?? {});
  if (step.kind === 'launch-instance') return unlikeLaunch(spec, step);
  const passed = declared(spec, 'sts:sourceidentity');
  // A session hands its source identity on, whether or not the step names it again.
  if (passed !== undefined && passed !== (step.sourceIdentity ?? caller.sourceIdentity)) return 'the source identity is not the one the call has';
  const name = declared(spec, 'sts:rolesessionname');
  if (name !== undefined && name !== step.sessionName) return 'the session name is not that of the step';
  for (const [key, keys] of [['aws:tagkeys', step.sessionTags], ['sts:transitivetagkeys', step.transitiveTagKeys]] as const) {
    const given = declared(spec, key);
    if (given === undefined) continue;
    if (caller.transitiveTagKeys.length > 0) return `whether ${key} holds the tags that the session hands on is not documented`;
    const list = given === null ? [] : typeof given === 'string' ? [given] : given;
    if (!sameSet(list, keys)) return `the declared ${key} are not those of the step`;
  }
  const tags = new Set(step.sessionTags.map((t) => t.toLowerCase()));
  const inherited = new Set(caller.transitiveTagKeys.map((t) => t.toLowerCase()));
  for (const d of spec.declaredContext) {
    const key = d.key.toLowerCase();
    if (key.startsWith('aws:requesttag/') && inherited.has(key.slice('aws:requesttag/'.length))) return `whether ${d.key} is there for a tag that the session hands on is not documented`;
    if (key.startsWith('aws:requesttag/') && tags.has(key.slice('aws:requesttag/'.length)) !== (d.value.state === 'present')) return `the declared ${d.key} is not what the step passes`;
  }
  return null;
}

/** What a launch says of the keys of its requests: the service that gets the role, the instance profile, and that it uses no template and gives no tags. */
export const LAUNCH_KEYS: readonly string[] = ['iam:passedtoservice', 'ec2:instanceprofile', 'ec2:launchtemplate', 'aws:tagkeys'];
export function unlikeLaunch(spec: RequestSpec, step: Pick<LaunchInstanceStep, 'instanceProfile'>): string | null {
  const says = new Map<string, string | null>([['iam:passedtoservice', 'ec2.amazonaws.com'], ['ec2:instanceprofile', step.instanceProfile.arn], ['ec2:launchtemplate', null]]);
  for (const [key, value] of says) {
    const given = declared(spec, key);
    if (given !== undefined && given !== value) return `${key} is not declared as the launch has it`;
  }
  const tag = spec.declaredContext.find((d) => (normalizeKey(d.key) === 'aws:tagkeys' || normalizeKey(d.key).startsWith('aws:requesttag/')) && d.value.state === 'present' && d.value.value.length > 0);
  return tag === undefined ? null : `${tag.key} is declared, and the launch gives no tags`;
}

/** Why a request does not name the policy that the step attaches, detaches or sets as a boundary, or null. */
export function unlikeChange(spec: RequestSpec, domains: PositionRequest['domains'], parameters: Readonly<Record<string, string>>): string | null {
  for (const [key, value] of [['iam:policyarn', parameters['PolicyArn']], ['iam:permissionsboundary', parameters['PermissionsBoundary']]] as const) {
    if (value === undefined) continue;
    const given = spec.declaredContext.filter((d) => normalizeKey(d.key) === key);
    if (given.some((d) => d.justification.kind === 'environment' || d.value.state !== 'present' || d.value.value !== value) || domains.some((d) => normalizeKey(DeclaredKeyDomain.safeParse(d).data?.key ?? '') === key)) return `${key} is not the policy of the step`;
  }
  return null;
}

/** What requests say of the session that makes them, from one step to the next. */
export class SaidBefore {
  private readonly ofSession = new Map<string, string>();

  /** Every key, in small letters, by which a request cannot be of the session of those before it. `renewed`: the credentials are those of an instance, which gets new ones while it runs. */
  apart(caller: Pick<HistoryPrincipalRecord, 'session'>, renewed: boolean, spec: RequestSpec, domains: PositionRequest['domains']): readonly { readonly key: string; readonly why: string }[] {
    const found: { readonly key: string; readonly why: string }[] = [];
    const shared = sharedDeclarations(spec, domains);
    // The credentials of another session were issued once, and what is said of a second factor is the same.
    for (const key of caller.session === null ? [] : [...(renewed ? [] : ['aws:tokenissuetime']), 'aws:multifactorauthpresent']) {
      const [name, now] = [`${caller.session ?? ''} ${key}`, shared.get(key)];
      if (now === undefined) continue;
      if ((this.ofSession.get(name) ?? now) !== now) found.push({ key, why: `${key} is not declared as in another request of the session` });
      else if (found.length === 0) this.ofSession.set(name, now);
    }
    return found;
  }
}

/** Why a request is not the call that Amazon S3 makes to read the key of this object, or null. */
export function unlikeDecrypt(spec: RequestSpec, domains: PositionRequest['domains'], step: Pick<ReadObjectStep, 'objectArn'>): string | null {
  if (spec.network.state !== 'by-amazon-s3') return 'the call with the key is not said to be made by Amazon S3';
  // The object, or its bucket when Amazon S3 uses a key of the bucket.
  const can = [step.objectArn, step.objectArn.slice(0, step.objectArn.indexOf('/'))];
  const about = (d: { readonly key: string }): boolean => normalizeKey(d.key) === 'kms:encryptioncontext:aws:s3:arn';
  const said = spec.declaredContext.filter(about).every((d) => d.justification.kind !== 'environment' && d.value.state === 'present' && typeof d.value.value === 'string' && can.includes(d.value.value));
  const open = domains.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []).filter(about).every((d) => !d.absent && !d.empty && d.values.every((v) => can.includes(v)));
  return said && open ? null : 'the encryption context is not that of the object or of its bucket';
}

/** A permission that a step needs beside its action, with the name of its place. `certain` is false when AWS does not say whether it does. */
interface Part {
  readonly id: string;
  readonly action: string;
  /** The resource it is about; null: that of the step. */
  readonly resource: string | null;
  readonly certain: boolean;
}

/**
 * The permissions the act of a step needs beside its action. For a role
 * assumption they come from what the step passes or the acting session hands
 * on; whether transitive tags that are only handed on need `sts:TagSession`
 * is not documented. A launch needs one for each of its resources, and the
 * reading of an object one for the key that encrypts it.
 */
function partsOf(step: Step, caller: HistoryPrincipalRecord): Part[] {
  if (step.kind === 'operation') return [];
  if (step.kind === 'read-object') return step.encryption.state === 'kms' ? [{ id: decryptPartId(step.stepId), action: 'kms:Decrypt', resource: step.encryption.keyArn, certain: true }] : [];
  if (step.kind === 'launch-instance') return step.resources.map((resource, i) => ({ id: launchPartId(step.stepId, i + 1), action: 'ec2:RunInstances', resource, certain: true }));
  const passes = step.sessionTags.length + step.transitiveTagKeys.length > 0;
  const part = (name: StepPart, certain: boolean): Part => ({ id: partId(step.stepId, name), action: STEP_PARTS[name], resource: null, certain });
  return [...(step.sourceIdentity !== null || caller.sourceIdentity !== null ? [part('set-source-identity', true)] : []), ...(passes || caller.transitiveTagKeys.length > 0 ? [part('tag-session', passes)] : [])];
}

/** The names a step can have for its places, whatever its caller. */
const namesOf = (s: Step): string[] => [s.stepId, ...(s.kind === 'assume-role' ? (Object.keys(STEP_PARTS) as StepPart[]).map((p) => partId(s.stepId, p)) : s.kind === 'launch-instance' ? s.resources.map((_r, i) => launchPartId(s.stepId, i + 1)) : s.kind === 'read-object' && s.encryption.state === 'kms' ? [decryptPartId(s.stepId)] : [])];

/**
 * Everything a request declares of a key that every request of one call has
 * alike: those of the caller, of the network and of the call, and not those
 * of a resource. Of the keys of Amazon EC2, tags, owners, names and ids are
 * of a resource, but the id of an availability zone is not. `oneResource`:
 * the requests are about the same one, and share its keys too.
 */
function sharedDeclarations(spec: RequestSpec, domains: PositionRequest['domains'], oneResource = false): Map<string, string> {
  const shared = (key: string): boolean => (oneResource ? /^(?:aws|sts|iam):/u.test(key) : /^(?:aws|sts|ec2):/u.test(key) && !/^(?:aws:resource|ec2:(?!availabilityzoneid$)(?:resourcetag\/|owner$|.*(?:id|name)$))/u.test(key));
  const said = new Map<string, string[]>();
  const add = (named: string, what: unknown): void => {
    // The time of a request has two names, and so has a tag of a role.
    const key = normalizeKey(named).replace(/^aws:epochtime$/u, 'aws:currenttime').replace(/^iam:resourcetag\//u, 'aws:resourcetag/');
    if (shared(key)) said.set(key, [...(said.get(key) ?? []), digestOf(what)]);
  };
  for (const { key, value, justification } of spec.declaredContext) add(key, [value, justification]);
  for (const { key: _key, ...states } of domains.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? [])) add(_key, states);
  return new Map([...said].map(([key, what]) => [key, [...new Set(what)].sort().join()]));
}

/**
 * Why the call that a service makes for the caller cannot come from the
 * request before it, or null. After a request to a public endpoint it has the
 * same source address (IAM-FAS), and so it may (`keepsAddress`) when the way
 * of that request is not known. It names the services from the first one on,
 * and here the caller asks Amazon S3 without another between them.
 */
function notServed(a: RequestSpec, da: PositionRequest['domains'], b: RequestSpec, db: PositionRequest['domains'], keepsAddress: boolean): string | null {
  const domainsOf = (raw: PositionRequest['domains']): DeclaredKeyDomain[] => raw.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []);
  if (keepsAddress) {
    const without = a.declaredContext.some((d) => normalizeKey(d.key) === 'aws:sourceip' && (d.value.state !== 'present' || d.justification.kind === 'environment')) || domainsOf(da).some((d) => normalizeKey(d.key) === 'aws:sourceip' && d.absent);
    const [mine, other] = [sharedDeclarations(a, da), sharedDeclarations(b, db)].map((m) => m.get('aws:sourceip'));
    if (without || (mine !== undefined && other !== undefined && mine !== other)) return 'the source address is not that of the request before it';
  }
  const direct = b.declaredContext.every((d) => !SERVED.test(normalizeKey(d.key)) || (d.justification.kind !== 'environment' && (d.value.state !== 'present' || d.value.value === 'false'))) && domainsOf(db).every((d) => !SERVED.test(normalizeKey(d.key)));
  return direct ? null : 'the request before it is said to come from a service';
}
const SERVED = /^aws:(?:viaawsservice|calledvia(?:first|last)?)$/u;

/** What a call that a service makes for the caller does not have from the first one: how it came, and through what. */
const OF_THE_CONNECTION = /^aws:(?:source(?:ip|vpc|vpce|vpcarn)|vpcsourceip|vpce(?:account|orgid|orgpaths)|securetransport|useragent|referer|viaawsservice|calledvia(?:first|last)?)$/u;

/** In what two requests of one step contradict each other, or null. For a reading a service makes the first one because of the other. */
export function apartFrom(a: RequestSpec, da: PositionRequest['domains'], b: RequestSpec, db: PositionRequest['domains'], step: Step['kind'], snapshot: Snapshot): string | null {
  const [byService, oneResource] = [step === 'read-object', step === 'assume-role'];
  if (digestOf([a.sessionPolicy, byService ? null : a.network]) !== digestOf([b.sessionPolicy, byService ? null : b.network])) return 'the session policy or the network is not that of the other request of the step';
  const unserved = byService ? notServed(a, da, b, db, b.network.state === 'not-via-vpc-endpoint' || (b.network.state === 'from-vpc-subnet' && deriveNetwork(snapshot, b.network, b.resourceArn).state !== 'gateway')) : null;
  if (unserved !== null) return unserved;
  const other = sharedDeclarations(b, db, oneResource);
  for (const [key, what] of sharedDeclarations(a, da, oneResource)) if (!(byService && OF_THE_CONNECTION.test(key)) && other.has(key) && other.get(key) !== what) return `${key} is not declared as in the other request of the step`;
  const read = (raw: PositionRequest['domains']): DeclaredKeyDomain[] => raw.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []);
  return apartTogether({ spec: a, domains: read(da) }, { spec: b, domains: read(db) }, (key) => !(byService && OF_THE_CONNECTION.test(key)));
}

/**
 * Whether every Allow rests on a policy of the caller and on the trust policy: AWS asks for the permission in both.
 * A trust policy that names the session, or the user, grants past a boundary that does not allow. AWS does not say
 * that this holds for the permission of the caller too, so a boundary, when there is one, has to allow as well.
 */
export function inBoth(c: RequestClassification): boolean {
  const classes = (cell: RequestClassification['cells'][number]): (string | undefined)[] => cell.decisive.map((d) => c.policies[d.policy]?.policyClass);
  const bounded = c.policies.some((p) => p.policyClass === 'permissions-boundary');
  return c.cells.filter((cell) => cell.decision === 'allow').every((cell) => classes(cell).includes('trust') && classes(cell).some((x) => x === 'identity' || x === 'identity-group') && (!bounded || classes(cell).includes('permissions-boundary')));
}

/** Every time that a request may have in these keys by what it declares, with the key that says it: those that are certain and those of a domain. `at` is null for a text that is not read as a time. */
function timesOf(keys: readonly string[], spec: RequestSpec, domains: PositionRequest['domains']): readonly { readonly key: string; readonly at: number | null }[] {
  return [
    ...spec.declaredContext.flatMap((d) => (d.justification.kind === 'environment' || d.value.state !== 'present' ? [] : [d.value.value].flat().map((v) => [d.key, v] as const))),
    ...domains.flatMap((raw) => DeclaredKeyDomain.safeParse(raw).data ?? []).flatMap((d) => d.values.map((v) => [d.key, v] as const)),
  ].flatMap(([key, value]) => (keys.includes(normalizeKey(key)) ? [{ key, at: /^[0-9]+$/u.test(value) ? Number(value) * 1000 : parseIsoDate(value) }] : []));
}

/** What the requests of a history say of the time, from one step to the next. */
export class TimeSoFar {
  /** The last time that a request, or the issue of its credentials, has said. */
  private latest = -Infinity;
  private ofStep: number[] = [];
  /** The credentials that act now: what had been said when a step gave them, and the first and the last time of a request that they make. */
  private given = -Infinity;
  private used: readonly [number, number] = [Infinity, -Infinity];
  /** When they can have been issued, in whole seconds, and how long they last. Long-term ones never end. */
  private issued: readonly [number, number] = [-Infinity, Infinity];
  private life = Infinity;
  /** An instance is given new credentials while it runs: another step can have those of another issue. */
  private renewed = false;

  constructor(begins: 'user' | 'session' | 'instance') {
    if (begins !== 'user') this.life = 1000 * LIFE.role;
    this.renewed = begins === 'instance';
  }

  /** Why a request cannot come after those of the steps before it, with the key that says so, null when only others of its step do, or null. */
  apart(spec: RequestSpec, domains: PositionRequest['domains']): { readonly key: string | null; readonly why: string } | null {
    const own = timesOf(['aws:currenttime', 'aws:epochtime'], spec, domains);
    const issued = timesOf(['aws:tokenissuetime'], spec, domains);
    const unread = [...own, ...issued].find((t) => t.at === null);
    if (unread !== undefined) return { key: unread.key, why: `the value of ${unread.key} is not read as a time` };
    const [times, issues] = [own.map((t) => t.at ?? 0), issued.map(({ key, at }) => ({ key, at: second(at ?? 0) }))];
    const early = own.find((t) => (t.at ?? 0) < this.latest);
    const at = issues.map((t) => t.at);
    this.used = [Math.min(this.used[0], ...times), Math.max(this.used[1], ...times)];
    // The requests of one step have one time, which is compared with that of the step before.
    this.ofStep.push(...times, ...at);
    const [from, to] = this.issued;
    // All the requests of a session, or of one step of an instance, have the credentials of one issue.
    if (issues.length > 0) this.issued = [Math.max(from, ...at), Math.min(to, ...at)];
    if (early !== undefined) return { key: early.key, why: `${early.key} is before the time of an earlier request` };
    const before = issues.find((t) => t.at < second(this.given));
    if (before !== undefined) return { key: before.key, why: 'aws:tokenissuetime is before the step that gives the credentials' };
    const said = (issues[0] ?? own[0])?.key ?? null;
    // Also when another request of the step says one of the two.
    if (this.issued[0] > this.used[0]) return { key: said, why: 'aws:tokenissuetime is after a request that the credentials make' };
    const other = issues.find((t) => t.at < from || t.at > to);
    if (other !== undefined) return { key: other.key, why: 'aws:tokenissuetime is not the time of the step that gives the credentials' };
    // An issue that is said here is held to every use so far, and to what the steps before this one say. A request that says nothing adds nothing.
    const last = Math.max(...times, ...(issues.length > 0 ? [this.used[1], this.latest] : []));
    return second(last) > this.issued[1] + this.life ? { key: said, why: 'it is not established that the credentials are still valid at the time of a request that they make' } : null;
  }

  /** The requests that come now are those of the next step. */
  next(): void {
    this.latest = Math.max(this.latest, ...this.ofStep);
    this.ofStep = [];
    if (this.renewed) [this.issued, this.used] = [[second(this.given), Infinity], [Infinity, -Infinity]];
    // What a session has already done, it did after its credentials were issued.
    else this.issued = [this.issued[0], Math.min(this.issued[1], second(this.used[0]))];
  }

  /** The step gives the credentials of the next ones, at the time that its requests say or, when they say none, before its own credentials end. */
  gives(requests: readonly PositionRequest[], bySession: boolean): void {
    this.latest = Math.max(this.latest, ...this.ofStep);
    const said = requests.flatMap(({ spec: raw, domains }) => {
      const spec = RequestSpec.safeParse(raw);
      return spec.success ? timesOf(['aws:currenttime', 'aws:epochtime'], spec.data, domains).flatMap((t) => (t.at === null ? [] : [second(t.at)])) : [];
    });
    this.issued = said.length > 0 ? [Math.max(...said), Math.min(...said)] : [second(this.latest), this.issued[1] + this.life];
    // The hour of a role that a role asks for does not hold for the applications of an instance.
    this.life = 1000 * (bySession && !this.renewed ? LIFE.chained : LIFE.role);
    [this.given, this.used, this.renewed] = [this.latest, [Infinity, -Infinity], false];
  }

  /** The step starts an instance, which has its first credentials from then on. */
  launches(): void {
    this.gives([], false);
    [this.issued, this.renewed] = [[second(this.latest), Infinity], true];
  }
}

/** The time of an issue counts whole seconds. */
const second = (at: number): number => (Number.isFinite(at) ? Math.floor(at / 1000) * 1000 : at);

/** Who acts first: the identity with its long-term credentials, or in the session the history begins in. */
function beginning(identityId: string, held: InitialSession | undefined): HistoryPrincipalRecord {
  if (held === undefined) return { identityId, session: null, sourceIdentity: null, transitiveTagKeys: [], sessionPolicy: false };
  return { identityId, session: INITIAL_SESSION, sourceIdentity: held.sourceIdentity, transitiveTagKeys: [...held.transitiveTagKeys], sessionPolicy: held.sessionPolicy };
}

/** Classifies every position and says what they give together. */
export async function classifyHistory(input: ClassifyHistoryInput): Promise<ClassifyHistoryResult> {
  const maxCells = input.limits?.maxCells ?? L.maxCells;
  if (!Number.isInteger(maxCells) || maxCells < 1 || maxCells > L.maxCells) return { ok: false, issues: ['limits: maxCells outside its bounds'] };
  const requests = PositionRequest.array().max(L.maxPositions).safeParse(input.requests);
  const documents = WrittenDocument.array().max(L.maxDocuments).safeParse(input.documents);
  if (!requests.success) return { ok: false, issues: requests.error.issues.slice(0, 16).map((i) => `requests/${i.path.join('/')}: ${i.message}`) };
  if (!documents.success) return { ok: false, issues: documents.error.issues.slice(0, 16).map((i) => `documents/${i.path.join('/')}: ${i.message}`) };
  const steps = input.history.steps.flatMap((raw): Step | readonly Step[] => OperationStep.safeParse(raw).data ?? AssumeRoleStep.safeParse(raw).data ?? LaunchInstanceStep.safeParse(raw).data ?? ReadObjectStep.safeParse(raw).data ?? []);
  const byStep = new Map(requests.data.map((r) => [r.stepId, r]));
  if (byStep.size !== requests.data.length) return { ok: false, issues: ['requests: two requests for one step'] };
  const names = steps.flatMap(namesOf);
  const known = new Set(names);
  if (known.size !== names.length) return { ok: false, issues: ['history: a step has the name of a part of another'] };
  const stray = requests.data.find((r) => !known.has(r.stepId));
  if (stray !== undefined) return { ok: false, issues: [`requests: the history has no step ${stray.stepId}`] };
  const snapshotDigest = canonicalDigest(input.snapshot);
  if (!snapshotDigest.ok || snapshotDigest.value !== input.m1.input.snapshotDigest) return { ok: false, issues: ['snapshot: not the one the adapter output was made from'] };
  if (input.groups !== undefined && input.groups.snapshotDigest !== snapshotDigest.value) return { ok: false, issues: ['groups: joined to another snapshot'] };

  const positions: HistoryPosition[] = [];
  let cells = 0;
  const finish = (engineStatus: HistoryClassification['engineStatus'], decidedBy: string | null, reasons: readonly ClassificationReason[] = []): ClassifyHistoryResult => ({
    ok: true,
    value: HistoryClassification.parse({
      schema: HISTORY_CLASSIFICATION_SCHEMA,
      binding: { ...input.references, snapshotDigest: snapshotDigest.value, requestsDigest: digestOf(requests.data), documentsDigest: digestOf(documents.data), groupEvidenceDigest: input.groups?.evidenceDigest ?? null, profileDigest: fragmentProfileDigest(fragmentProfile()) },
      classifier: HISTORY_CLASSIFIER_VERSION,
      limits: { maxCells },
      positions,
      cells,
      engineStatus,
      decidedBy,
      reasons: reasons.slice(0, L.maxReasons),
      authorization: 'not-established',
    }),
  });
  const { conclusion } = input;
  if (conclusion.outcome === 'constraint-violated') return finish('constraint-violated', conclusion.violation.stepId, [reason('constraint-violated', 'input', `${conclusion.violation.constraint}: ${conclusion.violation.inherited} is inherited, ${conclusion.violation.requested} is requested`, 'verified history record')]);
  if (conclusion.outcome !== 'consistent') {
    const own = conclusion.outcome === 'unknown' ? conclusion.reasons.map((r) => reason(`history:${r.reason}`.slice(0, 128), 'input', r.stepId ?? 'history', r.detail.join(', '))) : conclusion.codes.map((c) => reason(`history:${c}`.slice(0, 128), 'input', 'history', 'verified history record'));
    return finish('unknown', null, [reason('history-not-established', 'input', conclusion.outcome, 'verified history record'), ...own]);
  }

  const keys = steps.flatMap((s): SlotKey[] => {
    const claim = s.kind === 'operation' ? claimOf(s) : null;
    const entry = claim === null ? null : operationEntry(claim.operation);
    return claim === null || entry === null ? [] : [slotKeyOf(entry, claim.parameters)];
  });
  const arnOf = (identityId: string): string | null => input.snapshot.identities.find((i) => i.identityId === identityId)?.arn ?? null;
  const overlays = new Map(input.overlays.map((o) => [o.overlayDigest, o]));

  const { identityId, session: held } = input.history.initial;
  let caller = beginning(identityId, held);
  let sessionName = held?.sessionName ?? '';
  let instance: Instance | null = held?.origin.kind === 'ec2-instance' ? { arn: held.origin.instanceArn } : null;
  const time = new TimeSoFar(held === undefined ? 'user' : held.origin.kind === 'ec2-instance' ? 'instance' : 'session');
  let overlayDigest = input.history.pre.overlayDigest;
  const session = new SaidBefore();
  for (const [i, step] of steps.entries()) {
    time.next();
    const overlay = overlays.get(overlayDigest);
    const state = overlay === undefined ? ({ ok: false, reason: 'the overlay of the position is not in the environment' } as const) : projectPosition({ snapshot: input.snapshot, m1: input.m1, overlay, keys, documents: documents.data, caller: { identityId: caller.identityId, session: caller.session === null ? null : { stepId: caller.session, sessionName } } });
    const parts = partsOf(step, caller);
    // The requests of this step so far: all of them are about one call.
    const together: { readonly spec: RequestSpec; readonly domains: PositionRequest['domains'] }[] = [];
    for (const p of [null, ...parts]) {
      const id = p?.id ?? step.stepId;
      const none = (...reasons: ClassificationReason[]): void => {
        positions.push({ stepId: id, kind: p === null ? step.kind : 'part', classification: null, reasons });
      };
      const request = byStep.get(id);
      const spec = RequestSpec.safeParse(request?.spec);
      if (request === undefined) none(reason('no-request', 'input', id, p === null ? 'supplied requests' : `the step needs ${p.action} too`));
      else if (!spec.success) none(reason('request-malformed', 'input', id, spec.error.issues[0]?.message ?? ''));
      else if (!state.ok) none(reason('state-not-projected', 'sources', id, state.reason));
      else {
        const { data } = spec;
        const apart = time.apart(data, request.domains);
        const wrong = mismatch(data, request.domains, step, caller, state.callerArn, arnOf, instance, p) ?? together.map((t) => apartFrom(data, request.domains, t.spec, t.domains, step.kind, state.snapshot)).find((w) => w !== null) ?? session.apart(caller, instance !== null, data, request.domains)[0]?.why ?? apart?.why ?? null;
        together.push({ spec: data, domains: request.domains });
        const left = Math.min(maxCells - cells, REQUEST_CLASSIFICATION_LIMITS.maxCells);
        if (wrong !== null) none(reason('request-mismatch', 'input', id, wrong));
        else if (left < 1) none(reason('history-cell-budget', 'budget', `${String(cells)} cells`, `limit ${String(maxCells)}`));
        else {
          const c = await classifyRequest({ snapshot: state.snapshot, spec: spec.data, domains: request.domains, store: input.store, evaluator: input.evaluator, groups: input.groups, base: snapshotDigest.value, limits: { maxCells: left }, ...(p === null ? { apart: parts.map((x) => x.action) } : {}) });
          if (!c.ok) none(reason('request-not-classified', 'input', id, c.issues[0] ?? ''));
          else if (p?.certain === false && c.value.engineStatus !== 'allowed-in-every-region' && c.value.engineStatus !== 'unknown') none(reason('permission-not-documented', 'evaluation', id, `whether tags that are handed on need ${p.action} is not documented`));
          else if (p !== null && step.kind === 'assume-role' && !inBoth(c.value)) none(reason('permission-in-one-policy', 'evaluation', id, `AWS asks for ${p.action} in a policy of the caller, within its boundary, and in the trust policy`));
          else {
            // A role that the service cannot assume gives the instance no credentials. The denial of a permission does not need this.
            const open = p === null && step.kind === 'launch-instance' && c.value.engineStatus !== 'denied-in-every-region' ? await serviceTrustOpen({ snapshot: state.snapshot, passes: spec.data, store: input.store }) : null;
            if (open !== null) {
              none(reason('service-trust-not-established', 'sources', id, open));
              continue;
            }
            cells += c.value.cells.length;
            positions.push({ stepId: id, kind: p === null ? step.kind : 'part', classification: c.value, reasons: [] });
          }
        }
      }
    }
    const done = conclusion.steps[i];
    if (done?.kind === 'operation') overlayDigest = done.postOverlay;
    if (done?.kind === 'assume-role' && step.kind === 'assume-role') {
      time.gives([step.stepId, ...parts.map((p) => p.id)].flatMap((id) => byStep.get(id) ?? []), caller.session !== null);
      caller = done.principal;
      sessionName = step.sessionName;
      instance = null;
    }
    if (done?.kind === 'launch-instance') {
      time.launches();
      caller = done.principal;
      sessionName = LAUNCHED_SESSION_NAME;
      instance = { arn: null };
    }
  }

  if (positions.length > L.maxPositions) return { ok: false, issues: ['history: more positions than the contract holds'] };
  const idle = requests.data.find((r) => !positions.some((p) => p.stepId === r.stepId));
  if (idle !== undefined) return { ok: false, issues: [`requests: ${idle.stepId} is a permission that its step does not need`] };
  const status = positions.map((p) => p.classification?.engineStatus ?? 'unknown');
  const denied = positions[status.indexOf('denied-in-every-region')];
  if (denied !== undefined) return finish('denied-at-a-position', denied.stepId);
  const open = positions.filter((_p, i) => status[i] === 'unknown').map((p) => reason('position-unknown', 'evaluation', p.stepId, p.reasons[0]?.code ?? p.classification?.reasons[0]?.code ?? 'classification'));
  if (open.length > 0) return finish('unknown', null, open);
  const depending = positions.filter((_p, i) => status[i] === 'depends-on-context');
  const [one] = depending;
  if (one === undefined) return finish('allowed-at-every-position', null);
  // The keys of two requests may be correlated in a way nothing declares.
  return depending.length === 1 ? finish('depends-on-context', one.stepId) : finish('unknown', null, depending.map((p) => reason('several-positions-depend', 'context', p.stepId, 'the keys of two requests may be correlated')));
}
