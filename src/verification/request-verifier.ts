// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Independent verification of the classification of one supplied request
 * (M4c, M4d; MC4, MC8a). Fragment: `sts:AssumeRole` on a role, and the twelve
 * calls that write, attach or remove a policy or the boundary of one role or
 * user of the account of the caller, asked by a role, a role session or an IAM
 * user; `iam:PassRole` and `ec2:RunInstances`; and `s3:GetObject` on an object
 * of a bucket of that account. Every other request is INCONCLUSIVE. The RCPs
 * take part in a role assumption with the trust policy, in the reading of an
 * object with the bucket policy, and not in the other calls. For a
 * user the policies of its groups take part: they are rebuilt from the group
 * evidence (`group-policies.ts`), and without it, or with an incomplete one,
 * the request is INCONCLUSIVE. Managed policies attached to the caller and its
 * permissions boundary are read from the snapshot (`reconstruct.ts`).
 *
 * From the request, the snapshot, the declared domains and the stored
 * documents, without the resolver, the context builder, the partition
 * builder or the classifier of the engine, the verifier
 *
 * - establishes the participating policies (`reconstruct.ts`): all of them, or
 *   it stops. A class that only denies or limits may stay unknown: then only a
 *   denial that the known policies give is confirmed;
 * - establishes the possible states of every key a condition names, and
 *   verifies the regions over them (`region-verifier.ts`);
 * - requires the cells to be exactly the combinations of the regions;
 * - decides by its own reading, for every cell, the conditions of every
 *   statement, and asks the pinned evaluator about the policies that are left:
 *   the statements whose conditions hold, without them. The evaluator decides
 *   actions, resources, principals and how the policies combine, and never a
 *   condition, so the decision is the same on the whole cell and does not
 *   rest on how the evaluator compares values;
 * - derives the decision of every cell and the status by its own rules, and
 *   compares them with the claim, with the table of sources, with the reason
 *   of every denial and with what a conclusion says it leaves open.
 *
 * FAILED: something rebuilt differs. INCONCLUSIVE: something could not be
 * rebuilt. The outcome a consumer may see is derived here, and only a
 * VERIFIED classification has one other than UNKNOWN. Shared with the engine:
 * domain contracts, foundation, the source registry and key rules, the
 * evidence consumer functions, and the evaluator with its adapter.
 */
import {
  ARTEFACT_JSON_LIMITS,
  EVALUATION_CONTRACT_VERSION,
  EVALUATOR_CALL_SCHEMA,
  EVALUATOR_MANAGED_RCP,
  REQUEST_CLASSIFICATION_LIMITS,
  DeclaredKeyDomain,
  GroupEvidence,
  LAUNCHED_SESSION_NAME,
  RequestClassification,
  RequestSpec,
  type Attribution,
  type ArtifactRef,
  type ClassificationCell,
  type ClassificationStatus,
  type EvaluatorCall,
  type EvaluatorRun,
  type ExposedOutcome,
  type HistoryVerificationStatus,
  type PossibleStates,
  type ScopedIdentity,
  type Snapshot,
} from '../domain/index.js';
import { canonicalDigest, decodeJson } from '../foundation/index.js';
import type { Evaluator } from '../ports/index.js';
import { CATALOG_VERSION, KEY_APPLICABILITY_VERSION, REGISTRY_VERSION, attackerChoiceRule, inChoiceDomain } from '../transitions/index.js';
import { NO_SET_OPERATOR, comparesOtherwise, foldKey, readConditions, type ConditionTest } from './condition-reading.js';
import { bound, canHave, isSingle, saidFor, secondIn, takesTooMuch } from './possible-values.js';
import { absentHolds, setHolds, valueHolds } from './condition-truth.js';
import { EvidenceView } from './evidence-view.js';
import { contradictsManaged, groupPolicies } from './group-policies.js';
import { matchesRef } from './structure.js';
import { localAddress, publicAddress, wayFrom, type Way } from './network-reading.js';
import { accountOf, membership, policySet, type LimitingClass, type PolicySet, type VPolicy } from './reconstruct.js';
import { UNKNOWN_KEY, covers, verifyConditionRegions } from './region-verifier.js';

export const REQUEST_VERIFIER_VERSION = '0.24.0';
/** The rules of the engine whose claims this verifier rebuilds. Another version has to be read before it is added. */
const RULES = { classifier: '0.14.0', resolver: '0.12.0', contextBuilder: '0.12.0', conclusionRules: '0.11.0', catalog: CATALOG_VERSION, registry: REGISTRY_VERSION, keyApplicability: KEY_APPLICABILITY_VERSION, evaluationContract: EVALUATION_CONTRACT_VERSION } as const;
/** An action no request of the fragment asks for, valid in every class of policy. */
const OTHER_ACTION = 'sts:GetCallerIdentity';

export interface RequestCheck {
  readonly id: string;
  readonly status: 'pass' | 'fail' | 'inconclusive';
  readonly detail: string;
}
export interface RequestVerification {
  readonly status: HistoryVerificationStatus;
  readonly verifierVersion: typeof REQUEST_VERIFIER_VERSION;
  readonly checks: readonly RequestCheck[];
  /** UNKNOWN unless the status is VERIFIED. */
  readonly outcome: ExposedOutcome;
  /** The key a CONDITIONAL outcome depends on. */
  readonly dependsOn: string | null;
  readonly evaluatorCalls: number;
}
export interface RequestVerificationInput {
  readonly classification: unknown;
  readonly spec: unknown;
  readonly domains: readonly unknown[];
  readonly snapshot: Snapshot;
  /** The digest of the semantic profile the verification is for. */
  readonly profileDigest: string;
  readonly read: (ref: ArtifactRef) => Promise<Uint8Array | null>;
  /** The normalized group evidence the claim was made with; left out or null when there was none. */
  readonly groupEvidence?: unknown;
  /** The permissions beside the action of a role assumption whose own requests the caller verifies: `sts:SetSourceIdentity`, `sts:TagSession`. */
  readonly apart?: ReadonlySet<string>;
  readonly evaluator: Evaluator;
}

type Get<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly reason: string };
const no = (reason: string): { readonly ok: false; readonly reason: string } => ({ ok: false, reason });

class Checks {
  readonly list: RequestCheck[] = [];
  add(id: string, status: RequestCheck['status'], detail: string): void {
    this.list.push(Object.freeze({ id, status, detail: detail.slice(0, 512) }));
  }
  equal(id: string, same: boolean, detail: string): void {
    this.add(id, same ? 'pass' : 'fail', detail);
  }
  get status(): HistoryVerificationStatus {
    if (this.list.some((c) => c.status === 'fail')) return 'FAILED';
    return this.list.some((c) => c.status === 'inconclusive') ? 'INCONCLUSIVE' : 'VERIFIED';
  }
  clean(): boolean {
    return this.status === 'VERIFIED';
  }
}

interface Actors {
  readonly act: Act;
  /** The role or the user that asks, or the role of the session that asks. */
  readonly caller: ScopedIdentity;
  readonly callerArn: string;
  readonly session: boolean;
  readonly user: boolean;
  /** The role, the user or the key the call names, or the bucket of its object; null for a resource of Amazon EC2. */
  readonly target: ScopedIdentity | null;
  /** The way of a request that declares its subnet, as the evidence has it; else null. */
  readonly way: Exclude<Way, { kind: 'none' }> | null;
  /** What the request does not say of its session policy and of its way through the network. */
  readonly unsettled: ReadonlyMap<LimitingClass, string>;
}

/** Whether the request goes through a VPC endpoint, declared or in the evidence. */
const throughOne = (a: Actors, spec: RequestSpec): boolean => spec.network.state === 'via-vpc-endpoint' || a.way?.kind === 'endpoint';

const ROLE_ARN = /^arn:[a-z-]+:iam::[0-9]{12}:role\/(?:[!-~]*\/)?[A-Za-z0-9+=,.@_-]+$/u;
const USER_ARN = /^arn:[a-z-]+:iam::[0-9]{12}:user\/(?:[!-~]*\/)?[A-Za-z0-9+=,.@_-]+$/u;
const SESSION_ARN = /^arn:[a-z-]+:sts::[0-9]{12}:assumed-role\/([A-Za-z0-9+=,.@_-]+)\/[A-Za-z0-9+=,.@_-]+$/u;

/** What the fragment knows of an action: the target it has, and which policies of the target's side take part. */
interface Act {
  readonly entry: string;
  readonly target: RegExp;
  /** The policy that the target has of its own and that takes part, with the RCPs: the trust policy of a role that is assumed, or the policy of the bucket of an object or of a key. */
  readonly side: 'trust' | 'resource' | null;
  /** The call changes its target, which a service may keep for itself. */
  readonly changes: boolean;
}
/** What the ARN of a resource of a launch says: its region, its owner, its type and its id. */
interface Launched {
  readonly region: string;
  readonly owned: boolean;
  readonly type: string;
  readonly id: string;
}
const ASSUME: Act = { entry: 'sts-assume-role', target: ROLE_ARN, side: 'trust', changes: false };
const [CHANGE_ROLE, CHANGE_USER]: readonly [Act, Act] = [{ entry: 'iam-role-write', target: ROLE_ARN, side: null, changes: true }, { entry: 'iam-user-write', target: USER_ARN, side: null, changes: true }];
/** The permissions a role assumption needs when it passes something. AWS lists the keys of each, and the other keys of the call are not among them. */
const PASSING: Act = { entry: 'sts-set-source-identity', target: ROLE_ARN, side: 'trust', changes: false };
const TAGGING: Act = { entry: 'sts-tag-session', target: ROLE_ARN, side: 'trust', changes: false };
const PASS: Act = { entry: 'iam-pass-role', target: ROLE_ARN, side: null, changes: false };
const S3_OBJECT = /^(arn:[a-z-]+:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\/[^*?]+$/u;
/** The bucket policy takes part, and the account of the bucket decides only for the objects that it owns. */
const READ_OBJECT: Act = { entry: 's3', target: S3_OBJECT, side: 'resource', changes: false };
/** The policy of a key always has to allow, itself or by giving the decision to the account. */
const DECRYPT: Act = { entry: 'kms-key', target: /^arn:[a-z-]+:kms:[a-z0-9-]+:[0-9]{12}:key\/[A-Za-z0-9-]+$/u, side: 'resource', changes: false };
/** The calls that change one role or one user, by their names in the IAM API. */
const ACTS: ReadonlyMap<string, Act> = new Map([
  ['sts:AssumeRole', ASSUME],
  ['sts:SetSourceIdentity', PASSING],
  ['sts:TagSession', TAGGING],
  ['iam:PassRole', PASS],
  ['s3:GetObject', READ_OBJECT],
  ['kms:Decrypt', DECRYPT],
  ...['PutRolePolicy', 'DeleteRolePolicy', 'AttachRolePolicy', 'DetachRolePolicy', 'PutRolePermissionsBoundary', 'DeleteRolePermissionsBoundary'].map((n) => [`iam:${n}`, CHANGE_ROLE] as const),
  ...['PutUserPolicy', 'DeleteUserPolicy', 'AttachUserPolicy', 'DetachUserPolicy', 'PutUserPermissionsBoundary', 'DeleteUserPermissionsBoundary'].map((n) => [`iam:${n}`, CHANGE_USER] as const),
]);
const EC2_ARN = /^arn:[a-z-]+:ec2:([a-z0-9-]+):([0-9]{12}|):([a-z-]+)\/([^/*?]+|\*)$/u;
/** What a launch can name, with the key that holds its id, and what it makes: that has no id before the call. */
const NAMED: ReadonlyMap<string, string | null> = new Map([
  ['capacity-reservation', null],
  ['image', 'ec2:imageid'],
  ['key-pair', 'ec2:keypairname'],
  ['launch-template', null],
  ['network-interface', 'ec2:networkinterfaceid'],
  ['placement-group', 'ec2:placementgroupname'],
  ['security-group', 'ec2:securitygroupid'],
  ['snapshot', 'ec2:snapshotid'],
  ['subnet', 'ec2:subnetid'],
]);
const MADE: ReadonlySet<string> = new Set(['instance', 'network-interface', 'spot-instances-request', 'volume']);
function launchedOf(spec: RequestSpec): Launched | null {
  const m = spec.action === 'ec2:RunInstances' ? EC2_ARN.exec(spec.resourceArn) : null;
  const [, region = '', account = '', type = '', id = ''] = m ?? [];
  return m !== null && (id === '*' ? MADE.has(type) : NAMED.has(type)) ? { region, owned: account !== '', type, id } : null;
}
/** The act of a request, or null when the fragment does not know it. */
function actOf(spec: RequestSpec): Act | null {
  const launched = launchedOf(spec);
  if (launched !== null) return { entry: `ec2-launch-${launched.type}`, target: EC2_ARN, side: null, changes: false };
  const act = ACTS.get(spec.action);
  return act?.target.test(spec.resourceArn) === true ? act : null;
}
/** What AWS says a policy that grants or denies `iam:PassRole` cannot rely on: a tag of the role. */
const UNRELIABLE = /^(?:aws|iam):resourcetag\//u;
/** The keys on which a policy of this act cannot rely, or of which AWS does not say that its requests have them. */
const UNSAID: ReadonlyMap<Act, RegExp> = new Map([
  [PASS, UNRELIABLE],
  [PASSING, /^(?:sts:(?:externalid|rolesessionname|transitivetagkeys)$|aws:tagkeys$|aws:requesttag\/)/u],
  [TAGGING, /^sts:(?:externalid|rolesessionname|sourceidentity)$/u],
]);
const unsaid = (act: Act, key: string): boolean => UNSAID.get(act)?.test(key) === true;

/** Roles that belong to an AWS service: the account does not change them. */
const SERVICE_OWNED = /:role\/aws-(?:service-role|reserved)\//u;

function actorsOf(spec: RequestSpec, ev: EvidenceView): Get<Actors> {
  const act = actOf(spec);
  if (act === null) return no('only sts:AssumeRole and iam:PassRole on a role, the changes of one role or user, ec2:RunInstances on one resource, s3:GetObject on one object and kms:Decrypt with one key are in the fragment');
  // For an object, Block Public Access can deny a caller of another account, and nothing here says how it is set.
  if (act.side !== 'trust' && accountOf(spec.principalArn) !== spec.resourceAccountId) return no('the resource is of another account than the caller');
  if (act !== READ_OBJECT && spec.objectOwner !== undefined) return no('an owner is declared for what is not an object');
  if (act !== DECRYPT && spec.keyGrants !== undefined) return no('the grants of a key are declared for what is not a key');
  if (act.changes && SERVICE_OWNED.test(spec.resourceArn)) return no('the account does not change a role of a service');
  const launched = launchedOf(spec);
  if (act !== READ_OBJECT && launched?.owned !== false && accountOf(spec.resourceArn) !== spec.resourceAccountId) return no('the resource account is not that of the resource');
  let callerArn = spec.principalArn;
  const session = SESSION_ARN.exec(spec.principalArn);
  if (session !== null) {
    const evidenced = ev.current('session', spec.principalArn);
    const role = evidenced === null ? null : ev.text(evidenced.identityId, 'sts.roleArn');
    if (role === null) return no('the session or its role is not established');
    if (role.slice(role.lastIndexOf('/') + 1) !== session[1] || accountOf(role) !== accountOf(spec.principalArn)) return no('the session is evidenced for another role');
    callerArn = role;
  }
  const user = USER_ARN.test(callerArn);
  if (!user && !ROLE_ARN.test(callerArn)) return no('the principal is not a role, a role session or an IAM user');
  if (callerArn.includes(':role/aws-service-role/')) return no('service-linked roles are outside the fragment');
  const unsettled = new Map<LimitingClass, string>();
  if (session !== null && spec.sessionPolicy.state === 'declared') return no('the session policy is not declared absent');
  if (session !== null && spec.sessionPolicy.state === 'unknown') unsettled.set('session', 'the session policy is not declared absent');
  if (spec.network.state === 'unknown') unsettled.set('vpc-endpoint', 'a VPC endpoint policy may take part');
  if ((spec.network.state === 'via-vpc-endpoint' || spec.network.state === 'from-vpc-subnet') && act !== READ_OBJECT) return no('a VPC endpoint policy may take part');
  if (spec.network.state === 'by-amazon-s3' && act !== DECRYPT) return no('Amazon S3 is said to make a call that is not one with a key');
  const partition = ev.snapshot.scope.partition;
  if (!spec.resourceArn.startsWith(`arn:${partition}:`) || !callerArn.startsWith(`arn:${partition}:`)) return no('another partition');
  const caller = ev.current('principal', callerArn);
  const target = launched !== null ? null : act === READ_OBJECT ? ev.current('resource', S3_OBJECT.exec(spec.resourceArn)?.[1] ?? '') : ev.current(act === DECRYPT ? 'resource' : 'principal', spec.resourceArn);
  if (caller === null || (target === null && launched === null)) return no('the caller or the target is not current');
  // The ARN of an object has no account: the evidence about its bucket does.
  if (act === READ_OBJECT && target?.accountId !== spec.resourceAccountId) return no('the bucket is not evidenced in the account of the request');
  const way = spec.network.state === 'from-vpc-subnet' ? wayFrom(ev, spec.network.subnetArn, spec.resourceArn) : null;
  if (way?.kind === 'none') return no(`the way of the request: ${way.why}`);
  return { ok: true, value: { act, caller, callerArn, session: session !== null, user, target, way, unsettled } };
}

/**
 * Whether a key is in a request only because the call carries tags, a source
 * identity or a context of its own. Such a call also has to be allowed
 * `sts:TagSession`, `sts:SetSourceIdentity` or `sts:SetContext`, about which
 * nothing is asked here: it is never confirmed as allowed. `aws:SourceIdentity`
 * is that of the calling session, which passes it on.
 */
export function needsMore(key: string, apart: ReadonlySet<string> = new Set()): boolean {
  const k = foldKey(key);
  const colon = k.indexOf(':');
  const service = k.slice(0, colon);
  const name = k.slice(colon + 1);
  if (name === 'sourceidentity') return (service === 'aws' || service === 'sts') && !apart.has('sts:SetSourceIdentity');
  if (service === 'aws') return (name === 'tagkeys' || name.startsWith('requesttag/')) && !apart.has('sts:TagSession');
  return service === 'sts' && ((name === 'transitivetagkeys' && !apart.has('sts:TagSession')) || name.startsWith('requestcontext'));
}
/** The assumption of every Allow: the request passes and inherits nothing of the kind that it does not declare. */
const NOTHING_UNDECLARED = 'model-no-undeclared-session-elements';
/** One listed assumption, with what it is about. The words are written here again: those of a claim are shown to whoever reads the outcome. */
const listing = (assumptionId: string, subject: string): string => JSON.stringify([assumptionId, subject]);
const NOTHING_UNDECLARED_LISTED = listing(NOTHING_UNDECLARED, 'session tags, source identity and provided contexts that the request does not declare are neither passed nor inherited');

const single = (classification: PossibleStates['classification'], value: string | null): PossibleStates => ({ valued: 'single', classification, absent: value === null, empty: false, values: value === null ? [] : [value] });

const observedId = (a: Actors): string | null => (/^[A-Z0-9]+$/u.test(a.caller.uniqueId) ? a.caller.uniqueId : null);
const sessionNameOf = (spec: RequestSpec): string => spec.principalArn.split('/').at(-1) ?? '';

/** What is present only in a request that goes through a VPC endpoint. */
const THROUGH_ENDPOINT = /^aws:(?:sourcevpc(?:e|arn)?|vpcsourceip|vpce(?:account|orgid|orgpaths))$/u;

const CALLED_VIA = /^aws:calledvia(?:first|last)?$/u;

/** A tag of a role or a user has a name of AWS and one of IAM: what the request says under the other one; undefined when nothing, null when it is absent. */
function otherName(key: string, spec: RequestSpec): string | null | undefined {
  const tag = key.split('/').slice(1).join('/');
  const other = key.startsWith('aws:resourcetag/') ? `iam:resourcetag/${tag}` : key.startsWith('iam:resourcetag/') ? `aws:resourcetag/${tag}` : null;
  if (other === null || spec.resourceArn.split(':')[2] !== 'iam') return undefined;
  const said = saidFor(other, spec);
  return said === undefined ? undefined : (said[0] ?? null);
}

const TIMES = ['aws:currenttime', 'aws:epochtime'];
/** The keys about a second factor. */
const SECOND_FACTOR = /^aws:multifactorauth(?:present|age)$/u;

/** What has to be `true` for a request to have the key: that a service makes it, or that a second factor was used. */
const neededBy = (key: string): string | null => (CALLED_VIA.test(key) ? 'aws:viaawsservice' : key === 'aws:multifactorauthage' ? 'aws:multifactorauthpresent' : null);

/** Whether a key can have these values beside a key that it needs, or beside those that need it; null when they say nothing. */
function supported(key: string, values: readonly string[], spec: RequestSpec): boolean | null {
  const isTrue = (said: readonly string[]): boolean => said.length > 0 && said.every((v) => /^true$/iu.test(v));
  const needed = neededBy(key);
  const said = needed === null ? undefined : saidFor(needed, spec);
  if (said !== undefined) return isTrue(said) ? null : values.length === 0;
  return spec.declaredContext.some((d) => neededBy(foldKey(d.key)) === key && (saidFor(foldKey(d.key), spec) ?? []).length > 0) ? isTrue(values) : null;
}

/**
 * What the other keys about the same thing leave to a key of the time or of
 * the services that call: null when they say nothing, or whether it can have
 * these values.
 */
function agrees(key: string, values: readonly string[], spec: RequestSpec): boolean | null {
  if (TIMES.includes(key)) {
    const other = TIMES.map((k) => (k === key ? undefined : saidFor(k, spec))).find((v) => v !== undefined);
    // Without a date in either of them nothing says that they are one time.
    return other === undefined ? null : other.every((v, i) => secondIn(v) === secondIn(values[i] ?? ''));
  }
  if (!CALLED_VIA.test(key)) return null;
  const [all, first, last] = ['aws:calledvia', 'aws:calledviafirst', 'aws:calledvialast'].map((k) => (k === key ? undefined : saidFor(k, spec)));
  if (all === undefined && first === undefined && last === undefined) return null;
  if ([all, first, last].some((v) => v !== undefined && (v.length === 0) !== (values.length === 0))) return false;
  return all === undefined || values.every((v) => v === (key.endsWith('first') ? all[0] : all[all.length - 1]));
}

const THE_VPC = /^aws:sourcevpc(?:arn)?$/u;
/** Whether the VPC of an endpoint, or its ARN, can have these values beside the other one; null when that has no value. The ARN alone may be missing. */
function sameVpc(key: string, values: readonly string[], spec: RequestSpec): boolean | null {
  if (!THE_VPC.test(key)) return null;
  const other = saidFor(key === 'aws:sourcevpc' ? 'aws:sourcevpcarn' : 'aws:sourcevpc', spec) ?? [];
  if (other.length === 0) return null;
  return values.every((v) => {
    const [arn, vpc] = key === 'aws:sourcevpc' ? [other, [v]] : [[v], other];
    const parts = arn.length === 1 && vpc.length === 1 ? (arn[0] ?? '').split(':') : [];
    return parts.length === 6 && parts[0] === 'arn' && parts[2] === 'ec2' && parts[5] === `vpc/${vpc[0] ?? ''}`;
  });
}

/** Whether the first is the list of the encryption context, and the second one of its names. */
const listAndName = (list: string, one: string): boolean => list === 'kms:encryptioncontextkeys' && contextName(one) !== null;

/** The keys that are about one thing with this one, under one text; a key of its own has its name. */
function subjectOf(key: string, spec: RequestSpec): string {
  if (TIMES.includes(key)) return 'the time';
  if (CALLED_VIA.test(key)) return 'the services that call';
  if (THE_VPC.test(key)) return 'the VPC of the endpoint';
  const tag = /^(?:aws|iam):resourcetag\/(.*)$/su.exec(key)?.[1];
  return tag !== undefined && spec.resourceArn.split(':')[2] === 'iam' ? `the tag ${tag}` : key;
}

/** What AWS says every such request has; of the others, only that some services give them. The endpoint itself is declared. */
const ALWAYS_THROUGH = /^aws:(?:sourcevpc|vpcsourceip)$/u;

/** The ARN of the boundary that the changed role or user has before the call, null for none; undefined when open, or when the call sets another one. */
function boundaryNow(a: Actors, spec: RequestSpec, ev: EvidenceView): string | null | undefined {
  if (a.target === null || spec.action.endsWith('PermissionsBoundary') && spec.action.startsWith('iam:Put')) return undefined;
  const slots = ev.slots(a.target.identityId, 'permissions-boundary');
  const [slot] = slots;
  if (slots.length !== 1 || slot === undefined) return undefined;
  if (ev.slotStatus(slot) === 'known-absent') return null;
  return ev.slotStatus(slot) === 'present' && slot.content.state === 'attached-policy' && slot.content.target.by === 'policy-arn' ? slot.content.target.policyArn : undefined;
}

/** The one name of the encryption context that a key is about, or null for the list of all names. */
const contextName = (key: string): string | null => (key.startsWith('kms:encryptioncontext:') ? key.slice('kms:encryptioncontext:'.length) : null);

/** What the request says for certain of the encryption context, one key at a time: the values, none when it says that the key is absent. */
function saidOfContext(spec: RequestSpec): Map<string, readonly string[]> {
  const certain = spec.declaredContext.filter((d) => foldKey(d.key).startsWith('kms:encryptioncontext') && d.justification.kind !== 'environment');
  return new Map(certain.map((d) => [foldKey(d.key), d.value.state === 'present' ? [d.value.value].flat() : []]));
}

/** Whether a key about the encryption context can have these values beside what the request says of the others, and beside what Amazon S3 writes in it. */
function contextFits(key: string, values: readonly string[], spec: RequestSpec): boolean {
  const said = saidOfContext(spec);
  const s3 = spec.network.state === 'by-amazon-s3';
  const name = contextName(key);
  if (name !== null) {
    if (s3 && name === 'aws:s3:arn') return values.length > 0 && values.every((v) => v.split(':').slice(0, 5).join(':') === `arn:${spec.resourceArn.split(':')[1] ?? ''}:s3::`);
    const list = said.get('kms:encryptioncontextkeys');
    return list === undefined || list.some((v) => foldKey(v) === name) === values.length > 0;
  }
  if (key !== 'kms:encryptioncontextkeys') return true;
  const listed = new Set(values.map(foldKey));
  if (s3 && !listed.has('aws:s3:arn')) return false;
  return [...said].every(([k, v]) => contextName(k) === null || listed.has(contextName(k) ?? '') === v.length > 0);
}

/** Which values a key can have by the endpoint that the evidence gives, its VPC and their account; null when that says nothing of them. Whether AWS sends the key is another question. */
function endpointFits(key: string, way: Extract<Way, { kind: 'endpoint' }>, ev: EvidenceView): ((value: string) => boolean) | null {
  if (key === 'aws:sourcevpcarn') return (v) => v === way.vpcArn;
  if (key === 'aws:vpceaccount') return (v) => v === way.account;
  if (key === 'aws:vpcsourceip') return (v) => localAddress(v, way);
  if (key !== 'aws:vpceorgid' && key !== 'aws:vpceorgpaths') return null;
  const m = membership(ev, way.account);
  if (m.role === 'unknown') return null;
  if (m.role === 'standalone') return () => false;
  const [mine, isPath] = [m.organizationId, key === 'aws:vpceorgpaths'];
  return (v) => (mine === null ? v.startsWith('o-') : v.split('/')[0] === mine && v.includes('/') === isPath);
}

/**
 * Whether a key that the evidence leaves open can be as it is said to be:
 * absent or without values when `none`, and with each of the values. The
 * evidence can fix a part of a value, or only that there is one.
 */
function possible(key: string, none: boolean, values: readonly string[], a: Actors, spec: RequestSpec, ev: EvidenceView): boolean {
  if (!canHave(key, none ? [] : values, a.user, spec)) return false;
  const ofEndpoint = a.way?.kind === 'endpoint' ? endpointFits(key, a.way, ev) : null;
  if (ofEndpoint !== null) return values.every(ofEndpoint) && (key !== 'aws:vpcsourceip' || !none);
  if (throughOne(a, spec)) {
    if (THE_VPC.test(key) && spec.network.state === 'via-vpc-endpoint' && sameVpc(key, values, spec) === false) return false;
    if (ALWAYS_THROUGH.test(key)) return !none;
  } else if (THROUGH_ENDPOINT.test(key)) return values.length === 0;
  if (unsaid(a.act, key)) return false;
  const launched = launchedOf(spec);
  if (launched !== null) {
    if (key === 'ec2:region') return values.every((v) => v === launched.region);
    if (key === NAMED.get(launched.type) && launched.id !== '*') return values.every((v) => v === launched.id);
    if (key === 'aws:resourceorgpaths' && !launched.owned) return true;
  }
  // Requests to IAM go to one region of the partition, and which one a service names for a role that it gets is not documented.
  if (key === 'aws:requestedregion' && toIam(a.act)) return a.act !== PASS && spec.resourceArn.startsWith('arn:aws:') && values.every((v) => v === 'us-east-1');
  if (a.act === DECRYPT && key === 'aws:requestedregion') return values.every((v) => v === spec.resourceArn.split(':')[3]);
  if (a.act === DECRYPT && key.startsWith('kms:encryptioncontext')) return contextFits(key, none ? [] : values, spec);
  // AWS says that the later calls name the service that makes them, and nothing certain of their address.
  if (spec.network.state === 'by-amazon-s3' && CALLED_VIA.test(key)) return !none && values.every((v) => v === 's3.amazonaws.com');
  // AWS STS puts nothing about a second factor in what it gives for a role. That an age is a number was asked above.
  if (!a.user && SECOND_FACTOR.test(key)) return values.every((v) => v === 'false');
  if (supported(key, none ? [] : values, spec) === false) return false;
  const beside = agrees(key, none ? [] : values, spec);
  if (beside !== null) return beside;
  const same = otherName(key, spec);
  if (same !== undefined) return same === null ? none : !none && values.every((v) => v === same);
  // Behind an internet gateway only a public address is one that the request can have.
  if (key === 'aws:sourceip' && a.way?.kind === 'internet') return !none && values.every(publicAddress);
  if (key === 'aws:sourceip') return spec.network.state === 'by-amazon-s3' || !none;
  if (key === 'iam:permissionsboundary' && a.act.changes) {
    const now = boundaryNow(a, spec, ev);
    return now === undefined || (now === null ? none : !none && values.every((v) => v === now));
  }
  if (key === 'aws:tokenissuetime') return a.user || !none;
  if (key === 'aws:userid') {
    // The unique id of a user is known here: without it neither are its groups, and nothing gets this far.
    if (none || a.user || (a.session && sessionNameOf(spec) === LAUNCHED_SESSION_NAME)) return false;
    const id = observedId(a);
    const before = id === null ? /^[^:]+:/u : new RegExp(`^${id}:`, 'u');
    return values.every((v) => before.test(v) && (a.session ? v.replace(before, '') === sessionNameOf(spec) : /^[^:]+$/u.test(v.replace(before, ''))));
  }
  if (key === 'aws:principalorgpaths' || key === 'aws:resourceorgpaths') {
    const m = membership(ev, key === 'aws:resourceorgpaths' ? spec.resourceAccountId : accountOf(a.callerArn));
    if (m.role === 'unknown') return true;
    return !none && values.every((v) => (m.organizationId === null ? v.startsWith('o-') : v.split('/')[0] === m.organizationId && v.includes('/')));
  }
  return true;
}

/** Whether the request is one to IAM, or the permission that a service checks there. */
const toIam = (act: Act): boolean => act === PASS || act.changes;

/** Whether some value of the key, and not only its absence, is ruled out: said to vary, it would take states that cannot occur. */
function partlyFixed(key: string, tests: readonly ConditionTest[], a: Actors, spec: RequestSpec, ev: EvidenceView): boolean {
  if (takesTooMuch(key, tests, a.user, spec)) return true;
  if (key === 'aws:userid' || (!a.user && SECOND_FACTOR.test(key)) || (!throughOne(a, spec) && THROUGH_ENDPOINT.test(key)) || (a.way?.kind === 'internet' && key === 'aws:sourceip') || (a.way?.kind === 'endpoint' && endpointFits(key, a.way, ev) !== null) || unsaid(a.act, key)) return true;
  if (key === 'aws:requestedregion' && toIam(a.act)) return true;
  if (a.act === DECRYPT && (key === 'aws:requestedregion' || (spec.network.state === 'by-amazon-s3' && CALLED_VIA.test(key)))) return true;
  if (a.act === DECRYPT && key.startsWith('kms:encryptioncontext')) {
    // The list is held by any name that is said, and a name by the list alone, which says no value of it.
    const list = saidOfContext(spec).get('kms:encryptioncontextkeys');
    if (contextName(key) === null) return spec.network.state === 'by-amazon-s3' || [...saidOfContext(spec).keys()].some((k) => contextName(k) !== null);
    return (spec.network.state === 'by-amazon-s3' && contextName(key) === 'aws:s3:arn') || list?.every((v) => foldKey(v) !== contextName(key)) === true;
  }
  if (sameVpc(key, [], spec) !== null || agrees(key, [], spec) !== null || supported(key, [], spec) !== null || otherName(key, spec) !== undefined) return true;
  if (key === 'iam:permissionsboundary' && a.act.changes && boundaryNow(a, spec, ev) !== undefined) return true;
  const launched = launchedOf(spec);
  if (launched !== null && (key === 'ec2:region' || (key === NAMED.get(launched.type) && launched.id !== '*'))) return true;
  if (launched?.owned === false && key === 'aws:resourceorgpaths') return false;
  if (key === 'aws:principalorgpaths') return membership(ev, accountOf(a.callerArn)).role !== 'unknown';
  return key === 'aws:resourceorgpaths' && membership(ev, spec.resourceAccountId).role !== 'unknown';
}

/** Keys that only a request sent by a service has. */
const ONLY_FROM_A_SERVICE = /^aws:(?:calledvia(?:first|last)?|source(?:arn|account|orgid|orgpaths))$/u;
/** Other keys that the way out of a subnet settles. */
const OF_THE_WAY = /^aws:(?:requestedregion|viaawsservice|sourceip|sourcevpc(?:e|arn)?|vpcsourceip|vpce(?:account|orgid|orgpaths))$/u;
/** What the evidence says of a key: its one state, null when it says nothing, or a reason when it should and does not. */
function evidenced(key: string, a: Actors, spec: RequestSpec, ev: EvidenceView): PossibleStates | null | string {
  const org = (accountId: string): PossibleStates | string => {
    const m = membership(ev, accountId);
    if (m.role === 'standalone') return single('D', null);
    return m.role === 'unknown' || m.organizationId === null ? `the organisation of ${accountId} is not established` : single('D', m.organizationId);
  };
  const launched = launchedOf(spec);
  if (launched !== null && key === 'aws:requestedregion') return single('D', launched.region);
  // The ARN of an image or a snapshot names no owner.
  if (launched?.owned === false && /^aws:resource(?:account|orgid|orgpaths)$/u.test(key)) return null;
  if (spec.network.state === 'via-vpc-endpoint' && key === 'aws:sourcevpce') return single('D', spec.network.endpointId);
  // The assumption about the subnet is that the caller asks the regional name, with no service between.
  if (a.way !== null) {
    if (key === 'aws:requestedregion') return single('D', a.way.region);
    if (key === 'aws:viaawsservice') return single('D', 'false');
    if (ONLY_FROM_A_SERVICE.test(key)) return single('D', null);
  }
  // A call that a service makes for the caller does not go through the endpoint of the caller.
  if (spec.network.state === 'via-vpc-endpoint') {
    if (key === 'aws:viaawsservice') return single('D', 'false');
    if (CALLED_VIA.test(key)) return single('D', null);
  }
  if (a.way?.kind === 'endpoint') {
    if (key === 'aws:sourcevpce') return single('D', a.way.id);
    if (key === 'aws:sourcevpc') return single('D', a.way.vpc);
  }
  if (throughOne(a, spec) && key === 'aws:sourceip') return single('D', null);
  if ((a.way?.kind === 'internet' || spec.network.state === 'not-via-vpc-endpoint') && THROUGH_ENDPOINT.test(key)) return single('D', null);
  switch (key) {
    case 'aws:principalaccount':
      return single('D', accountOf(a.callerArn));
    case 'aws:principalisawsservice':
      return single('D', 'false');
    case 'aws:principalarn':
      return single('D', a.callerArn);
    case 'aws:principaltype':
      return single('D', a.user ? 'User' : 'AssumedRole');
    case 'aws:username':
      return a.user ? single('D', a.callerArn.slice(a.callerArn.lastIndexOf('/') + 1)) : single('D', null);
    case 'aws:userid': {
      const id = observedId(a);
      if (id === null || (!a.user && !a.session) || (a.session && sessionNameOf(spec) === LAUNCHED_SESSION_NAME)) return null;
      return single('D', a.user ? id : `${id}:${sessionNameOf(spec)}`);
    }
    // No service principal and no root user is in the fragment.
    case 'aws:assumedroot':
    case 'aws:principalservicename':
    case 'aws:principalservicenameslist':
      return single('D', null);
    case 'aws:principalorgpaths':
      return membership(ev, accountOf(a.callerArn)).role === 'standalone' ? single('D', null) : null;
    case 'aws:resourceorgpaths':
      return membership(ev, spec.resourceAccountId).role === 'standalone' ? single('D', null) : null;
    case 'aws:resourceaccount':
      return single('D', spec.resourceAccountId);
    case 'kms:calleraccount':
      return a.act === DECRYPT ? single('D', accountOf(a.callerArn)) : null;
    // The keys that a service adds when it asks with the permissions of the caller.
    case 'aws:viaawsservice':
      return spec.network.state === 'by-amazon-s3' ? single('D', 'true') : null;
    case 'kms:viaservice': {
      const [, partition, , region = ''] = spec.resourceArn.split(':');
      return spec.network.state === 'by-amazon-s3' && partition === 'aws' ? single('D', `s3.${region}.amazonaws.com`) : null;
    }
    case 's3:resourceaccount':
      return a.act === READ_OBJECT ? single('D', spec.resourceAccountId) : null;
    case 'aws:principalorgid':
      return org(accountOf(a.callerArn));
    case 'aws:resourceorgid':
      return org(spec.resourceAccountId);
    default:
      return null;
  }
}

/** The truth of a test in the one state of its key; null when it is not established. */
function truthIn(t: ConditionTest, s: PossibleStates): boolean | null {
  if (s.absent) return absentHolds(t);
  if (s.values === 'any') return null;
  return s.valued === 'multi' ? setHolds(t, s.values) : valueHolds(t, s.values[0] ?? '');
}

interface States {
  readonly all: ReadonlyMap<string, PossibleStates>;
  /** The keys with one known state. */
  readonly fixed: ReadonlySet<string>;
  /** The declarations used, by identifier. */
  readonly assumptions: ReadonlySet<string>;
}

/** The possible states of every named key; `quantified` holds the keys only set operators compare, `strange` those compared with values they never have. */
function statesOf(keys: readonly string[], tests: readonly ConditionTest[], quantified: ReadonlySet<string>, strange: ReadonlySet<string>, a: Actors, spec: RequestSpec, domains: readonly DeclaredKeyDomain[], ev: EvidenceView): Get<States> {
  const declarations = new Map<string, RequestSpec['declaredContext'][number]>();
  for (const d of spec.declaredContext) {
    if (declarations.has(foldKey(d.key))) return no(`${d.key} is declared twice`);
    declarations.set(foldKey(d.key), d);
  }
  const given = new Map(domains.map((d) => [foldKey(d.key), d]));
  if (given.size !== domains.length) return no('two domains for one key');
  // Which of these can be there together depends on the way, and nobody says it.
  const ofTheWay = spec.network.state === 'unknown' ? [...declarations.keys(), ...given.keys()].find((key) => key === 'aws:sourceip' || THROUGH_ENDPOINT.test(key)) : undefined;
  if (ofTheWay !== undefined) return no(`${ofTheWay} is declared, and the way of the request through the network is not`);
  const all = new Map<string, PossibleStates>();
  const fixed = new Set<string>();
  const assumptions = new Set<string>();
  // Declarations about any key must agree with the evidence and the documented rules.
  for (const key of new Set([...keys, ...declarations.keys()])) {
    const known = evidenced(key, a, spec, ev);
    if (typeof known === 'string') return no(known);
    const d = declarations.get(key);
    let one: PossibleStates | null = known;
    let used: string | null = null;
    if (d !== undefined) {
      const { value } = d;
      const declared: PossibleStates =
        value.state === 'known-absent' ? single('D', null) : typeof value.value === 'string' ? single('D', value.value) : { valued: 'multi', classification: 'D', absent: false, empty: value.value.length === 0, values: [...new Set(value.value)] };
      if (known !== null) {
        if (JSON.stringify(known) !== JSON.stringify(declared) || (d.justification.kind === 'environment' && a.way !== null && (OF_THE_WAY.test(key) || ONLY_FROM_A_SERVICE.test(key)))) return no(`the declaration of ${d.key} contradicts the evidence`);
      } else if (d.justification.kind !== 'environment' && ((value.state === 'present' && typeof value.value !== 'string' && isSingle(key)) || !possible(key, declared.absent || declared.empty, declared.values === 'any' ? [] : declared.values, a, spec, ev))) {
        return no(`the declaration of ${d.key} contradicts the request`);
      } else if (d.justification.kind === 'declared-assumption') {
        one = declared;
        used = d.justification.assumptionId;
      } else {
        used = d.justification.variable;
        if (d.justification.kind === 'attacker-choice') {
          const rule = attackerChoiceRule(d.key, a.act.entry, spec.action);
          if (rule === null || value.state !== 'present' || !inChoiceDomain(rule, value.value)) return no(`the declared choice of ${d.key} is not one of the catalogue`);
          one = { ...declared, classification: 'A' };
        }
      }
    }
    if (!keys.includes(key)) continue;
    if (used !== null && d !== undefined) assumptions.add(listing(used, `context key ${d.key}`));
    const domain = given.get(key);
    if (one !== null) {
      if (domain !== undefined) return no(`a domain is declared for ${key}, which is determined`);
      all.set(key, one);
      fixed.add(key);
    } else if (domain !== undefined) {
      // Every state has to be one that can occur: otherwise the key may seem to decide where it does not.
      if ((domain.valued === 'multi' && isSingle(key)) || ((domain.absent || domain.empty) && !possible(key, true, [], a, spec, ev)) || domain.values.some((v) => !possible(key, false, [v], a, spec, ev))) return no(`the domain of ${domain.key} contradicts the request`);
      assumptions.add(listing(domain.assumptionId, `values of context key ${domain.key}`));
      all.set(key, { valued: domain.valued, classification: 'V', absent: domain.absent, empty: domain.empty, values: domain.values });
    } else {
      const multi = quantified.has(key);
      const varies = d !== undefined && !strange.has(key) && !(multi && isSingle(key)) && !partlyFixed(key, tests, a, spec, ev);
      const always = varies && !possible(key, true, [], a, spec, ev);
      all.set(key, { ...UNKNOWN_KEY, classification: varies ? 'V' : 'U', valued: multi ? 'multi' : 'single', absent: !always, empty: multi && !always });
    }
  }
  // Two keys about one thing cannot each go through their own values: some pairs of them occur in no request.
  const open = [...all].filter(([key, s]) => given.has(key) || s.classification === 'V').map(([key]) => key);
  for (const key of open.filter((k) => given.has(k))) {
    // Each value of a domain of the list stands for a list, whose first and last are not read.
    if (key === 'aws:calledvia' && spec.network.state !== 'by-amazon-s3' && agrees(key, [], spec) !== null) return no('the domain of aws:calledvia contradicts the request');
    if (open.some((k) => k !== key && (subjectOf(k, spec) === subjectOf(key, spec) || neededBy(k) === key || neededBy(key) === k || listAndName(k, key) || listAndName(key, k) || bound(k, key, a.user)))) return no(`the domain of ${key} contradicts the request, or another key about the same thing varies`);
  }
  return { ok: true, value: { all, fixed, assumptions } };
}

const rec = (v: unknown): Record<string, unknown> | null => (typeof v === 'object' && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null);
const statementsOf = (document: unknown): unknown[] => {
  const raw = rec(document)?.['Statement'];
  return Array.isArray(raw) ? raw : [raw];
};
const nameOf = (policy: number, statement: number): string => `${String(policy)}:${String(statement)}`;

/**
 * A document in which the statements of `held` stand without their condition
 * and every other one is about an action that is not asked. The places of the
 * statements, and the policy itself, stay: a filter that grants nothing is
 * not the same as no filter.
 */
function reduced(document: unknown, policy: number, held: ReadonlySet<string>): unknown {
  return {
    ...rec(document),
    Statement: statementsOf(document).map((raw, i) => {
      const s = Object.fromEntries(Object.entries(rec(raw) ?? {}).filter(([k]) => k !== 'Condition'));
      if (held.has(nameOf(policy, i))) return s;
      return { ...Object.fromEntries(Object.entries(s).filter(([k]) => k !== 'NotAction')), Action: OTHER_ACTION };
    }),
  };
}

/**
 * Whether a claim calls a policy by its name. The policies of groups are
 * numbered, as two groups may each have one of the same name: every number is
 * used once and is below how many there are. It says nothing else.
 */
function calls(entryId: string, p: VPolicy, groupPolicies: number, numbers: Set<string>): boolean {
  if (p.policyClass !== 'identity-group') return entryId === p.entry;
  const n = /^group:(0|[1-9][0-9]{0,5}):/u.exec(entryId)?.[1];
  if (n === undefined || Number(n) >= groupPolicies || numbers.has(n) || entryId !== `group:${n}:${p.entry}`.slice(0, 256)) return false;
  numbers.add(n);
  return true;
}

/**
 * The policy of the endpoint that the request goes through, from the text the
 * request gives or from the slot of the endpoint in the evidence; null when
 * it goes through none. Only statements about everyone are read: whom another
 * one is about depends on the kind of endpoint.
 */
async function endpointPolicy(spec: RequestSpec, a: Actors, ev: EvidenceView, load: RequestVerificationInput['read']): Promise<Get<VPolicy | null>> {
  let bytes: Uint8Array | null;
  if (spec.network.state === 'via-vpc-endpoint') bytes = new TextEncoder().encode(spec.network.policy);
  else if (a.way?.kind === 'endpoint') {
    const slots = ev.slots(a.way.identityId, 'resource-policy');
    const [slot] = slots;
    if (slots.length !== 1 || slot === undefined || ev.slotStatus(slot) !== 'present' || slot.content.state !== 'document' || slot.content.document.state !== 'accepted') return no('the policy of the endpoint is not established');
    bytes = await load(slot.content.document.canonical);
    if (bytes === null || !matchesRef(bytes, slot.content.document.canonical)) return no('the policy of the endpoint cannot be read');
  } else return { ok: true, value: null };
  const read = decodeJson(bytes, ARTEFACT_JSON_LIMITS);
  const digest = read.ok ? canonicalDigest(read.value) : null;
  if (!read.ok || digest?.ok !== true) return no('the policy of the endpoint does not parse');
  if (!statementsOf(read.value).every((s) => rec(s)?.['Principal'] === '*')) return no('a statement of the policy of the endpoint is not about every caller');
  return { ok: true, value: { policyClass: 'vpc-endpoint', level: null, name: 'v:vpc-endpoint', entry: 'vpc-endpoint', document: read.value, sha256: digest.value } };
}

/** Stands for the `*` of an ARN in a call: the evaluator would ask about a set of resources. No policy may name it. */
const STAND_IN = '!';

/** The verifier's own call: policies by their place in the claim, no condition and so no context. */
function callOf(spec: RequestSpec, set: PolicySet, order: readonly VPolicy[], held: ReadonlySet<string>): EvaluatorCall {
  const of = (policyClass: VPolicy['policyClass'], level: number | null = null): { name: string; document: unknown }[] =>
    order.flatMap((p, i) => (p.policyClass === policyClass && (level === null || p.level?.index === level) ? [{ name: `p${String(i)}`, document: reduced(p.document, i, held) }] : []));
  const [own] = [...of('trust'), ...of('resource')];
  return {
    schema: EVALUATOR_CALL_SCHEMA,
    mode: 'Strict',
    request: { principal: spec.principalArn, action: spec.action, resource: launchedOf(spec)?.id === '*' ? spec.resourceArn.replace(/\*$/u, STAND_IN) : spec.resourceArn, resourceAccount: spec.resourceAccountId, context: [] },
    policies: {
      // The evaluator knows no group policies: they grant and deny as the user's own do.
      identity: [...of('identity'), ...of('identity-group')],
      resource: own === undefined ? null : { policyClass: order.some((p) => p.policyClass === 'trust') ? 'trust' : 'resource', policy: own },
      permissionsBoundary: of('permissions-boundary'),
      session: null,
      scp: set.scpLevels.map((l) => ({ level: l.target, policies: of('scp', l.index) })),
      rcp: set.rcpLevels.map((l) => ({ level: l.target, policies: of('rcp', l.index) })).filter((l) => l.policies.length > 0),
      vpcEndpoint: of('vpc-endpoint'),
    },
  };
}

interface Scene {
  readonly order: readonly VPolicy[];
  readonly set: PolicySet;
  readonly spec: RequestSpec;
  readonly sameAccount: boolean;
  readonly user: boolean;
  readonly act: Act;
  /** The policy of an endpoint takes part. */
  readonly through: boolean;
  /** The statements with a condition whose truth is not established. */
  readonly unread: ReadonlySet<string>;
  /** The classes that only deny or limit and are not established. A denial stands whatever they hold, and nothing else does. */
  readonly unsettled: ReadonlyMap<LimitingClass, string>;
}
type Rebuilt = { readonly decision: 'allow' | 'deny'; readonly basis: ClassificationCell['basis']; readonly named: ReadonlySet<string> } | { readonly decision: 'unknown'; readonly why: string };

/**
 * The sources of the fragment, all of which are established here but the
 * `unsettled` ones, of which nothing is known. Only a user
 * has groups, a boundary takes part when one is set, the policy of an endpoint
 * when the request goes through one, and no session policy does, or the
 * verification stopped before.
 */
function sourcesOf(set: PolicySet, user: boolean, act: Act, through: boolean, unsettled: ReadonlyMap<string, string>): RequestClassification['coverage'] {
  const applies = new Set<string>(['identity', ...(act.side === null ? [] : [act.side]), ...(user ? ['identity-group'] : []), ...(set.policies.some((p) => p.policyClass === 'permissions-boundary') ? ['permissions-boundary'] : []), ...(set.scpLevels.length > 0 ? ['scp'] : []), ...(set.rcpLevels.length > 0 ? ['rcp'] : []), ...(through ? ['vpc-endpoint'] : [])]);
  return (['identity', 'identity-group', 'trust', 'resource', 'permissions-boundary', 'session', 'scp', 'rcp', 'vpc-endpoint'] as const).filter((policyClass) => (policyClass !== 'trust' && policyClass !== 'resource') || act.side === policyClass).map((policyClass) =>
    unsettled.has(policyClass) ? { policyClass, applicability: 'unknown', completeness: 'unknown' } : applies.has(policyClass) ? { policyClass, applicability: 'applicable', completeness: 'complete' } : { policyClass, applicability: 'not-applicable', completeness: 'not-applicable' },
  );
}

/** Why no Allow is left: a filter without one, then the trust policy without one, else all sources together. */
function missingGrant(denials: readonly string[], scene: Scene): ClassificationCell['basis'] {
  const complete = new Set<string>(sourcesOf(scene.set, scene.user, scene.act, scene.through, scene.unsettled).flatMap((c) => (c.completeness === 'complete' ? [c.policyClass] : [])));
  const by = new Set<string>();
  for (const d of denials) {
    const [policyClass = '', qualifier] = d.split(':');
    if ([...scene.unsettled.keys()].some((k) => k === policyClass)) return null;
    if (qualifier !== undefined && (qualifier !== 'no-policy' || scene.order.some((p) => (p.policyClass === 'identity-group' ? 'identity' : p.policyClass) === policyClass))) return null;
    if (complete.has(policyClass)) by.add(policyClass);
  }
  if (by.has('scp') || by.has('rcp') || by.has('vpc-endpoint')) return 'complete-filter';
  if (by.has('trust')) return 'required-resource-grant';
  // A grant can stand in for the policy of a key, and for those of the caller.
  if (scene.act === DECRYPT) return scene.spec.keyGrants === undefined ? null : by.has('resource') ? 'required-resource-grant' : 'complete-grant-sources';
  // An ACL can grant what no policy does, unless the bucket has none.
  return scene.act === READ_OBJECT && scene.spec.objectOwner?.state !== 'bucket-owner-enforced' ? null : 'complete-grant-sources';
}

/** Whether a statement of a trust policy, or of the policy of a bucket or of a key, names the caller itself: the user, the session, or everyone. A role ARN names the role, not its session. */
function namesCaller(statement: unknown, scene: Scene): boolean {
  const principal = rec(statement)?.['Principal'];
  const aws = rec(principal)?.['AWS'];
  const named: unknown[] = principal === '*' ? ['*'] : Array.isArray(aws) ? aws : [aws];
  return named.some((n) => n === '*' || (n === scene.spec.principalArn && !ROLE_ARN.test(scene.spec.principalArn)));
}

/**
 * Whether an Allow that rests on `by` passes the boundary: the boundary
 * allows too, or, in one account, the policy of the resource grants to the caller
 * itself, which an implicit denial of the boundary does not limit (IAM-BND).
 */
function withinBoundary(by: ReadonlySet<string>, scene: Scene): boolean {
  if (!scene.order.some((p) => p.policyClass === 'permissions-boundary')) return true;
  return scene.order.some((p, i) =>
    statementsOf(p.document).some((s, n) => by.has(nameOf(i, n)) && (p.policyClass === 'permissions-boundary' || ((p.policyClass === 'trust' || p.policyClass === 'resource') && scene.sameAccount && namesCaller(s, scene)))),
  );
}

/** The decision where exactly the statements of `held` apply. Every source is complete here or is one of `unsettled`, or the verification stopped before. */
function decide(run: EvaluatorRun, scene: Scene, held: ReadonlySet<string>): Rebuilt {
  const unknown = (why: string): Rebuilt => ({ decision: 'unknown', why });
  const obs = run.observation;
  if (obs.kind !== 'evaluated') return unknown(`the evaluator answered ${obs.kind}`);
  if (obs.residualConditions || obs.ignoredConditions || obs.ignoredRoleSessionName) return unknown('the evaluator left conditions open');
  const place = (a: Attribution, effect: 'Allow' | 'Deny'): string | null => {
    const policy = /^p(\d+)$/u.exec(a.policyName ?? '');
    const name = nameOf(Number(policy?.[1] ?? -1), a.statementIndex);
    return held.has(name) && rec(statementsOf(scene.order[Number(policy?.[1] ?? -1)]?.document)[a.statementIndex])?.['Effect'] === effect ? name : null;
  };
  const named = (list: readonly Attribution[], effect: 'Allow' | 'Deny'): ReadonlySet<string> | null => {
    const places = list.map((a) => place(a, effect));
    return places.length === 0 || places.includes(null) ? null : new Set(places.filter((p) => p !== null));
  };
  if (obs.decision === 'ExplicitlyDenied') {
    const by = named(obs.explicitDenials, 'Deny');
    return by === null ? unknown('the evaluator names a Deny that does not apply') : { decision: 'deny', basis: 'explicit-deny', named: by };
  }
  // A statement that was not read could deny, or allow.
  if (scene.unread.size > 0) return unknown('a statement was not read');
  if (obs.decision === 'ImplicitlyDenied') {
    const basis = missingGrant(obs.implicitDenials, scene);
    return basis === null ? unknown('the evaluator names a missing policy that is there, or an ACL or a grant of the key may allow') : { decision: 'deny', basis, named: new Set() };
  }
  const [limit] = scene.unsettled.values();
  if (limit !== undefined) return unknown(limit);
  if (scene.act === READ_OBJECT && scene.spec.objectOwner === undefined) return unknown('nobody says who owns the object');
  const by = named(obs.grants.filter((g) => !(g.policyClass === 'rcp' && g.policyName === EVALUATOR_MANAGED_RCP && scene.set.rcpLevels.some((l) => l.target === g.level))), 'Allow');
  if (by !== null && !withinBoundary(by, scene)) return unknown('nothing the evaluator names allows within the boundary of the caller');
  return by === null ? unknown('the evaluator names an Allow that does not apply') : { decision: 'allow', basis: null, named: by };
}

function statusOf(decisions: readonly ClassificationCell['decision'][]): ClassificationStatus {
  if (decisions.length === 0 || decisions.includes('unknown')) return 'unknown';
  if (!decisions.includes('deny')) return 'allowed-in-every-region';
  return decisions.includes('allow') ? 'depends-on-context' : 'denied-in-every-region';
}

/** The keys that change the decision alone: two cells that differ in nothing else have two decisions. */
function decidingKeys(cells: readonly { readonly regions: readonly number[]; readonly decision: string }[], keys: number): number[] {
  return Array.from({ length: keys }, (_, k) => k).filter((k) => {
    const seen = new Map<string, string>();
    return cells.some((c) => {
      const rest = c.regions.filter((_r, i) => i !== k).join();
      const before = seen.get(rest);
      seen.set(rest, c.decision);
      return before !== undefined && before !== c.decision;
    });
  });
}

/** Whether each Allow of the claim names a statement of a policy of the caller, one of the trust policy and, for a caller that has a boundary, one of it. */
function namesBoth(c: RequestClassification): boolean {
  const limited = c.coverage.some((x) => x.policyClass === 'permissions-boundary' && x.applicability !== 'not-applicable');
  return c.cells.every((cell) => {
    const from = new Set(cell.decisive.map((d) => c.policies[d.policy]?.policyClass));
    return cell.decision !== 'allow' || (from.has('trust') && (from.has('identity') || from.has('identity-group')) && (!limited || from.has('permissions-boundary')));
  });
}

const sameList = (a: Iterable<string>, b: Iterable<string>): boolean => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());
const repeats = (a: readonly string[]): boolean => new Set(a).size !== a.length;

/** Verifies the classification of one supplied request. */
export async function verifyRequestClassification(input: RequestVerificationInput): Promise<RequestVerification> {
  const checks = new Checks();
  let evaluatorCalls = 0;
  const verdict = (outcome: ExposedOutcome = 'UNKNOWN', dependsOn: string | null = null): RequestVerification => {
    const verified = checks.clean();
    return Object.freeze({ status: checks.status, verifierVersion: REQUEST_VERIFIER_VERSION, checks: Object.freeze([...checks.list]), outcome: verified ? outcome : 'UNKNOWN', dependsOn: verified ? dependsOn : null, evaluatorCalls });
  };
  const parsed = RequestClassification.safeParse(input.classification);
  const spec = RequestSpec.safeParse(input.spec);
  const domains = DeclaredKeyDomain.array().max(REQUEST_CLASSIFICATION_LIMITS.maxDomains).safeParse(input.domains);
  checks.equal('structure', parsed.success, 'the classification parses under its contract');
  if (!spec.success || !domains.success) checks.add('request', 'inconclusive', 'the request or the declared domains do not parse');
  if (!parsed.success || !spec.success || !domains.success) return verdict();
  const claim = parsed.data;

  const digest = (v: unknown): string | null => {
    const d = canonicalDigest(v);
    return d.ok ? d.value : null;
  };
  checks.equal('binding:request', claim.binding.specDigest === digest(spec.data), 'the classification is of this request');
  checks.equal('binding:snapshot', claim.binding.snapshotDigest === digest(input.snapshot) && claim.binding.semanticConfigDigest === input.snapshot.semanticConfigDigest, 'the classification is of this snapshot');
  checks.equal('binding:domains', claim.binding.domainsDigest === digest(domains.data), 'the classification is under these declared domains');
  checks.equal('binding:profile', claim.binding.profileDigest === input.profileDigest, 'the classification is of the semantic profile of the verification');
  const given = input.groupEvidence ?? null;
  const groups = given === null ? null : GroupEvidence.safeParse(given);
  checks.equal('binding:groups', claim.binding.groupEvidenceDigest === (given === null ? null : digest(given)), 'the classification is with this group evidence, or both are without');
  if (groups?.success === false) checks.add('groups', 'inconclusive', 'the group evidence does not parse');
  if (!checks.clean()) return verdict();
  const current = (Object.keys(RULES) as (keyof typeof RULES)[]).every((k) => claim.versions[k] === RULES[k]);
  checks.add('versions', current ? 'pass' : 'inconclusive', 'the claim was made with the rules this verifier rebuilds');
  if (!current) return verdict();
  // An unknown is no conclusion to rebuild: it is exposed as it is.
  if (claim.engineStatus === 'unknown') return verdict();

  const ev = new EvidenceView(input.snapshot);
  const actors = actorsOf(spec.data, ev);
  if (!actors.ok) {
    checks.add('fragment', 'inconclusive', actors.reason);
    return verdict();
  }
  // An organisation does not limit a key that AWS manages (ORG-RCP).
  const keyManager = actors.value.act === DECRYPT && actors.value.target !== null ? ev.text(actors.value.target.identityId, 'resource.attr.KeyManager') : 'CUSTOMER';
  const set = await policySet(ev, input.read, actors.value.caller, actors.value.target, accountOf(actors.value.callerArn), spec.data.resourceAccountId, 'read', { trust: actors.value.act.side === 'trust', resource: actors.value.act === DECRYPT ? 'key' : actors.value.act.side === 'resource' ? 'bucket' : null, rcp: actors.value.act.side !== null && keyManager !== 'AWS', unsettled: true, unnamed: actors.value.session && sessionNameOf(spec.data) === LAUNCHED_SESSION_NAME });
  if (!set.ok) {
    checks.add('policies', 'inconclusive', set.reason);
    return verdict();
  }
  if (keyManager !== 'AWS' && keyManager !== 'CUSTOMER' && set.value.rcpLevels.length > 0) {
    checks.add('policies', 'inconclusive', 'who manages the key is not established');
    return verdict();
  }
  if (groups?.data !== undefined && contradictsManaged(groups.data, ev, set.value.policies.flatMap((p) => p.policyArn ?? []))) {
    checks.add('policies', 'inconclusive', 'the snapshot and the group evidence disagree about a managed policy of the caller');
    return verdict();
  }
  const own: VPolicy[] = [];
  if (actors.value.user) {
    const inherited = groups?.data === undefined ? no('nothing is known of the groups of the user') : await groupPolicies(groups.data, ev, actors.value.caller, input.read);
    if (!inherited.ok) {
      checks.add('policies', 'inconclusive', `groups: ${inherited.reason}`);
      return verdict();
    }
    for (const [i, p] of inherited.policies.entries()) own.push({ policyClass: 'identity-group', level: null, name: `v:identity-group:${String(i)}`, entry: p.entry, document: p.document, sha256: p.sha256 });
  }
  const endpoint = await endpointPolicy(spec.data, actors.value, ev, input.read);
  if (!endpoint.ok) {
    checks.add('policies', 'inconclusive', endpoint.reason);
    return verdict();
  }
  if (endpoint.value !== null) own.push(endpoint.value);
  // The claim has to leave open what is not established here. A policy of such a class that it knows is one that nobody can confirm.
  const unsettled = new Map([...actors.value.unsettled, ...set.value.unsettled]);
  const settled = (c: RequestClassification['coverage'][number]): boolean => !(c.completeness === 'unknown' ? c.applicability !== 'not-applicable' : c.applicability === 'applicable' && c.completeness === 'incomplete');
  const claimed = [...unsettled].find(([policyClass]) => claim.policies.some((p) => p.policyClass === policyClass) || claim.coverage.some((c) => c.policyClass === policyClass && settled(c)));
  if (claimed !== undefined) {
    checks.add('policies', 'inconclusive', claimed[1]);
    return verdict();
  }
  const coverage = claim.coverage.map((c) => (unsettled.has(c.policyClass as LimitingClass) ? { ...c, applicability: 'unknown', completeness: 'unknown' } : c));
  // The same policies under their own names, in the order of the claim.
  const inherited = own.filter((p) => p.policyClass === 'identity-group').length;
  const numbers = new Set<string>();
  const left = [...set.value.policies, ...own];
  const order: VPolicy[] = [];
  for (const p of claim.policies) {
    const i = left.findIndex((q) => q.policyClass === p.policyClass && (q.level?.index ?? null) === p.level && q.sha256 === p.sha256 && calls(p.entryId, q, inherited, numbers));
    if (i >= 0) order.push(...left.splice(i, 1));
  }
  checks.equal('policies', order.length === claim.policies.length && left.length === 0, 'the participating policies, and their names, are those the evidence establishes');
  checks.equal('coverage', digest(sourcesOf(set.value, actors.value.user, actors.value.act, endpoint.value !== null, unsettled)) === digest(coverage), 'the sources, and what is known of each, are those established here');
  // AWS asks for these permissions on both sides, also when each is asked alone.
  if (actors.value.act === PASSING || actors.value.act === TAGGING) checks.equal('both-sides', namesBoth(claim), 'the permission is in a policy of the caller, within its boundary, and in the trust policy');
  if (!checks.clean()) return verdict();

  const documents = order.map((p) => p.document);
  if (launchedOf(spec.data)?.id === '*' && documents.some((d) => statementsOf(d).some((s) => JSON.stringify([rec(s)?.['Resource'], rec(s)?.['NotResource']]).includes(STAND_IN)))) {
    checks.add('fragment', 'inconclusive', 'a policy names a resource with the character that stands for one still to be made');
    return verdict();
  }
  const reading = readConditions(documents);
  const named = new Set([...reading.tests.map((t) => t.key), ...reading.unread.flatMap((u) => (u.key === null ? [] : [foldKey(u.key)]))]);
  const compared = (key: string) => reading.tests.filter((t) => t.key === key && t.type !== 'presence');
  const quantified = new Set([...named].filter((k) => compared(k).length > 0 && compared(k).every((t) => t.quantifier !== null)));
  const strange = new Set([...named].filter((k) => comparesOtherwise(k, reading.tests)));
  const states = statesOf([...named].sort(), reading.tests, quantified, strange, actors.value, spec.data, domains.data, ev);
  if (!states.ok) {
    checks.add('states', 'inconclusive', states.reason);
    return verdict();
  }
  const { all, fixed, assumptions } = states.value;

  // The regions, over the states established here.
  const regions = verifyConditionRegions({ proof: claim.regions, policies: documents, profileDigest: input.profileDigest, states: all });
  const worst = regions.checks.find((c) => c.status === 'fail') ?? regions.checks.find((c) => c.status === 'inconclusive');
  checks.add('regions', regions.status === 'VERIFIED' ? 'pass' : regions.status === 'FAILED' ? 'fail' : 'inconclusive', worst === undefined ? 'the regions are those of the possible states' : `${worst.id}: ${worst.detail}`);
  if (!checks.clean()) return verdict();
  const keys = regions.keys.filter((k) => !fixed.has(k.key));
  const oneState = [...fixed].sort().map((key) => ({ key, states: all.get(key) }));
  checks.equal('fixed', digest(oneState) === digest(claim.fixed), 'the keys with one state, and the states, are those established here');
  checks.equal('keys', JSON.stringify(keys.map((k) => [k.key, k.states.classification, k.regions.length])) === JSON.stringify(claim.keys.map((k) => [k.key, k.classification, k.regions])), 'the keys of the cells are the other split keys');
  const count = keys.reduce((n, k) => n * k.regions.length, 1);
  const cellAt = (n: number): number[] => {
    const at: number[] = [];
    for (let i = keys.length - 1; i >= 0; i--) {
      const size = keys[i]?.regions.length ?? 1;
      at[i] = n % size;
      n = Math.floor(n / size);
    }
    return at;
  };
  checks.equal('cells', count === claim.cellCount && count === claim.cells.length && count <= claim.limits.maxCells && claim.cells.every((c, n) => c.regions.join() === cellAt(n).join()), 'the cells are every combination of the regions, once');
  if (!checks.clean()) return verdict();

  // Which statements apply on a cell: every condition, by the truth of its test there.
  const unread = new Set<string>();
  const skip = (x: { readonly policy: number; readonly statement: number | null }): void => {
    if (x.statement !== null) unread.add(nameOf(x.policy, x.statement));
    else statementsOf(documents[x.policy]).forEach((_s, i) => unread.add(nameOf(x.policy, i)));
  };
  reading.unread.forEach(skip);
  // A set operator asks about a list. On a key with one value its result is not documented, also where the value is known.
  const misread = new Set(reading.tests.filter((t) => t.quantifier !== null && fixed.has(t.key) && all.get(t.key)?.valued === 'single').map((t) => t.key));
  const open = (key: string): boolean => !fixed.has(key) || misread.has(key);
  reading.tests.filter((t) => (regions.unsplit.includes(t.key) && !fixed.has(t.key)) || misread.has(t.key)).forEach(skip);
  const never = new Set<string>();
  for (const t of reading.tests) {
    const state = fixed.has(t.key) ? all.get(t.key) : undefined;
    if (state === undefined) continue;
    const truth = truthIn(t, state);
    if (truth === null) skip(t);
    else if (!truth) never.add(nameOf(t.policy, t.statement));
  }
  const candidates = documents.flatMap((d, p) => statementsOf(d).map((_s, i) => nameOf(p, i))).filter((n) => !unread.has(n) && !never.has(n));
  // A call that is said to carry something, or is left free to, needs more than this action, whether or not a condition names it.
  // Where the regions of a key are apart, each cell says for itself whether the key is there.
  const inCells = (key: string): boolean => keys.some((k) => k.key === foldKey(key));
  const whole = actors.value.act === ASSUME;
  const carries = whole && (
    spec.data.declaredContext.some((d) => needsMore(d.key, input.apart) && !inCells(d.key) && (d.justification.kind === 'environment' || (d.value.state === 'present' && (typeof d.value.value === 'string' || d.value.value.length > 0)))) ||
    domains.data.some((d) => needsMore(d.key, input.apart) && !inCells(d.key) && d.values.length > 0));
  const scene: Scene = { order, set: set.value, spec: spec.data, sameAccount: accountOf(actors.value.callerArn) === spec.data.resourceAccountId, user: actors.value.user, act: actors.value.act, through: endpoint.value !== null, unread, unsettled };

  const isDeny = (name: string): boolean => {
    const [p, s] = name.split(':').map(Number);
    return rec(statementsOf(documents[p ?? -1])[s ?? -1])?.['Effect'] === 'Deny';
  };

  // Every cell, asked again; cells on which the same statements apply are one question.
  const asked = new Map<string, Rebuilt>();
  let evaluator = '';
  // After a call that got no reply in time nothing more is asked: what is left stays without a decision.
  const asking = { late: false };
  const ask = async (held: ReadonlySet<string>): Promise<EvaluatorRun> => {
    evaluatorCalls += 1;
    const run = await input.evaluator.evaluate(callOf(spec.data, scene.set, order, held));
    evaluator = `${run.evaluator.name}@${run.evaluator.version} ${run.adapter.name}@${run.adapter.version}`;
    asking.late ||= run.observation.kind === 'operational-error' && run.observation.code === 'timeout';
    return run;
  };
  // Whether a Deny is about this request, asked with no other Deny. Its condition holds already; null: the evaluator gives no decision.
  const denying = new Map<string, boolean | null>();
  const denies = async (deny: string, held: ReadonlySet<string>): Promise<boolean | null> => {
    const only = new Set([...held].filter((h) => h === deny || !isDeny(h)));
    const question = [...only].join();
    let mine = denying.get(question);
    if (mine === undefined) {
      if (asking.late) return null;
      const { observation } = await ask(only);
      mine = observation.kind === 'evaluated' ? observation.decision === 'ExplicitlyDenied' : null;
      denying.set(question, mine);
    }
    return mine;
  };
  const decisions: { regions: number[]; decision: ClassificationCell['decision'] }[] = [];
  for (const [n, cell] of claim.cells.entries()) {
    const not = new Set(keys.flatMap((k, i) => k.tests.filter((_t, j) => k.regions[cell.regions[i] ?? -1]?.truths[j] !== true).map((t) => nameOf(t.policy, t.statement))));
    const held = new Set(candidates.filter((c) => !not.has(c)));
    const question = [...held].join();
    let mine = asked.get(question);
    if (mine === undefined) {
      mine = asking.late ? { decision: 'unknown', why: 'not asked: an earlier question got no reply in time' } : decide(await ask(held), scene, held);
      asked.set(question, mine);
    }
    if (mine.decision === 'allow' && (carries || keys.some((k, i) => whole && needsMore(k.key, input.apart) && k.regions[cell.regions[i] ?? -1]?.presence === 'present'))) mine = { decision: 'unknown', why: 'the call needs a permission beside sts:AssumeRole' };
    decisions.push({ regions: cell.regions, decision: mine.decision });
    if (mine.decision === 'unknown') checks.add(`cell:${String(n)}`, 'inconclusive', mine.why);
    else {
      const { named: by } = mine;
      const same = cell.decision === mine.decision && cell.basis === mine.basis;
      const others = cell.decisive.map((d) => nameOf(d.policy, d.statement)).filter((d) => !by.has(d));
      const statements = others.length === 0 && (cell.decisive.length > 0 || by.size === 0);
      // The evaluator does not name every Deny that applies. One the claim names, that applies here too, is not confirmed and not refuted.
      let unnamed = same && mine.basis === 'explicit-deny' && others.length > 0;
      for (const d of others) unnamed = unnamed && held.has(d) && isDeny(d) && (await denies(d, held)) !== false;
      if (unnamed) checks.add(`cell:${String(n)}`, 'inconclusive', 'the claim names a Deny that applies here and that the evaluator does not name');
      else if (!same || !statements) checks.add(`cell:${String(n)}`, 'fail', same ? 'the deciding statements are not those rebuilt' : `the decision is ${mine.decision} (${mine.basis ?? 'a grant'}), not ${cell.decision} (${cell.basis ?? 'a grant'})`);
    }
  }
  checks.equal('evaluator', !checks.clean() || claim.versions.evaluator === evaluator, 'the claim names the evaluator that answers here');
  const status = statusOf(decisions.map((d) => d.decision));
  if (status !== 'unknown') {
    checks.equal('status', status === claim.engineStatus, `the status rebuilt from the cells is ${status}`);
    // What the conclusion does not need and leaves open is said, and nothing else.
    const split = claim.reasons.filter((r) => r.code === 'key-not-split');
    const why = new Map(claim.regions?.keys.map((k) => [k.key, k.status === 'unsplit' ? k.reason : null]));
    const sources = claim.reasons.filter((r) => r.stage === 'sources');
    const conditions = claim.reasons.filter((r) => r.code !== 'key-not-split' && r.stage !== 'sources');
    const places = conditions.map((r) => (r.code !== 'condition-not-read' ? undefined : claim.regions?.unread.find((u) => (u.pointer === '' ? 'the whole policy' : u.pointer) === r.subject && claim.policies[u.policy]?.entryId === r.source)));
    const hidden = regions.unread.some((u) => (u.key === null || u.why === NO_SET_OPERATOR || !fixed.has(foldKey(u.key))) && !places.some((n) => n !== undefined && covers(n, u)));
    checks.equal('reasons', !hidden && !places.includes(undefined) && sameList(split.map((r) => r.subject), regions.unsplit.filter(open)) && split.every((r) => r.source === why.get(r.subject)) && claim.reasons.every((r) => r.stage === 'regions' || r.code === 'source-not-complete') && sameList(sources.map((r) => r.subject), unsettled.keys()) && !repeats(conditions.map((r) => JSON.stringify([r.subject, r.source]))), 'the conclusion lists what it leaves open');
  }

  // Every declaration the conclusion rests on is listed, and no other.
  const required = new Set(assumptions);
  if (spec.data.sessionPolicy.state === 'none' && actors.value.session) required.add(listing(spec.data.sessionPolicy.assumptionId, 'policy class session'));
  if (launchedOf(spec.data)?.id === '*') required.add(listing('model-created-resource-name', 'a resource that the call creates is authorized under the ARN of its type that ends in /*'));
  const { objectOwner, keyGrants } = spec.data;
  if (keyGrants !== undefined) required.add(listing(keyGrants.assumptionId, 'the key has no grants'));
  if (objectOwner !== undefined) required.add(listing(objectOwner.assumptionId, `the account of the bucket owns the object${objectOwner.state === 'bucket-owner-enforced' ? ', and the bucket has ACLs disabled' : ''}`));
  const { network } = spec.data;
  if (network.state === 'from-vpc-subnet') required.add(listing(network.assumptionId, `the caller itself sends the request from an IPv4 address of ${network.subnetArn}, by the regional name of Amazon S3 as the Amazon DNS server gives it, and through no proxy`));
  else if (network.state !== 'unknown') required.add(listing(network.assumptionId, 'policy class vpc-endpoint'));
  for (const k of keys) if (k.states.values === 'any' && k.tests.some((t) => t.type !== 'text' && t.type !== 'presence')) required.add(listing('model-typed-values', `values of context key ${k.key} are of the type of its operators`));
  if (whole && decisions.some((d) => d.decision === 'allow')) required.add(NOTHING_UNDECLARED_LISTED);
  // Whether a cell that could not be rebuilt is allowed is open, and so is what an Allow there would rest on.
  const listed = claim.assumptions.map((a) => listing(a.assumptionId, a.subject));
  if (whole && status === 'unknown' && listed.includes(NOTHING_UNDECLARED_LISTED)) required.add(NOTHING_UNDECLARED_LISTED);
  checks.equal('assumptions', sameList(required, listed), 'the listed assumptions, and what each is about, are those the conclusion rests on');

  if (status === 'allowed-in-every-region') return verdict('VALIDATED');
  if (status === 'denied-in-every-region') return verdict('REJECTED');
  // Two keys that decide together may be correlated in a way nobody declared; one key alone is not.
  const deciding = decidingKeys(decisions, keys.length);
  const only = deciding.length === 1 ? keys[deciding[0] ?? 0] : undefined;
  return only?.states.classification === 'V' ? verdict('CONDITIONAL', only.key) : verdict();
}
