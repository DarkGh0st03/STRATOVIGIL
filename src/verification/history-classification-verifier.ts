// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Independent verification of history classifications (M4c; MC4).
 *
 * The caller has required the verification of the history itself and gives
 * its verified conclusion. This module walks the history again, rebuilds the
 * state before every step (`position-state.ts`), checks that each supplied
 * request is the act of its step, verifies every classification on its own
 * state with `request-verifier.ts`, and derives what the positions give
 * together. It imports no engine code.
 *
 * A denial stands on its position alone: positions it does not need may stay
 * unverified, and are reported. Every other conclusion needs every position.
 * A wrong position is FAILED for the whole, whatever the conclusion.
 */
import {
  AssumeRoleStep,
  DeclaredKeyDomain,
  HISTORY_CLASSIFICATION_LIMITS,
  HistoryClassification,
  INITIAL_SESSION,
  LAUNCHED_SESSION_NAME,
  LaunchInstanceStep,
  ReadObjectStep,
  OperationClaim,
  OperationStep,
  PositionRequest,
  RequestSpec,
  WrittenDocument,
  type ArtifactRef,
  type ExposedOutcome,
  type HistoryConclusion,
  type HistoryVerificationStatus,
  type M1OverlayAdapterOutput,
  type SlotKey,
  type Snapshot,
  type StateOverlay,
  type TransitionHistory,
} from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import type { Evaluator } from '../ports/index.js';
import { operationEntry, slotKeyOf } from '../transitions/index.js';
import { foldKey, readInstant } from './condition-reading.js';
import { EvidenceView } from './evidence-view.js';
import { wayFrom } from './network-reading.js';
import { HOURS } from './possible-values.js';
import { rebuildPosition, type RebuiltCaller } from './position-state.js';
import { accountOf, serviceOpensSession } from './reconstruct.js';
import { verifyRequestClassification, type RequestCheck } from './request-verifier.js';

export const HISTORY_CLASSIFICATION_VERIFIER_VERSION = '0.14.0';
const CLASSIFIERS: ReadonlySet<string> = new Set(['0.14.0']);

export interface HistoryClassificationVerificationInput {
  readonly classification: unknown;
  readonly history: TransitionHistory;
  readonly conclusion: HistoryConclusion;
  readonly references: Pick<HistoryClassification['binding'], 'suppliedHistory' | 'historyVerification'>;
  readonly m1: M1OverlayAdapterOutput;
  readonly overlays: readonly StateOverlay[];
  readonly snapshot: Snapshot;
  readonly requests: readonly unknown[];
  readonly documents: readonly unknown[];
  readonly profileDigest: string;
  readonly read: (ref: ArtifactRef) => Promise<Uint8Array | null>;
  /** The normalized group evidence the claim was made with, about the base snapshot; left out or null when there was none. */
  readonly groupEvidence?: unknown;
  readonly evaluator: Evaluator;
}
export interface VerifiedPosition {
  readonly stepId: string;
  readonly status: HistoryVerificationStatus;
  readonly outcome: ExposedOutcome;
  readonly detail: string;
}
export interface HistoryClassificationVerdict {
  readonly status: HistoryVerificationStatus;
  readonly outcome: ExposedOutcome;
  readonly dependsOn: string | null;
  readonly checks: readonly RequestCheck[];
  readonly positions: readonly VerifiedPosition[];
}

/** One position as the history gives it: the step, who acts and on which overlay. */
interface Place {
  readonly stepId: string;
  readonly kind: 'operation' | 'assume-role' | 'launch-instance' | 'read-object' | 'part';
  readonly action: string;
  /** The identity the call names, or the ARN of a resource that is none. */
  readonly target: { readonly identity: string } | { readonly arn: string };
  readonly caller: RebuiltCaller;
  readonly overlay: string;
  /** What the history fixes of the context: a text, a set of texts, or null for absent. */
  readonly fixes: ReadonlyMap<string, string | null | ReadonlySet<string>>;
  /** Whether the caller is an instance, whose credentials are replaced while it runs. */
  readonly renewed: boolean;
  /** What the caller's requests can have for keys that the history does not say. */
  readonly possible: ReadonlyMap<string, CanHave>;
  /** The keys of the tags the call passes, folded: none for a launch, null for an operation. */
  readonly tags: ReadonlySet<string> | null;
  /** The keys of the tags the calling session hands on, folded. How a request shows them is not documented. */
  readonly handedOn: ReadonlySet<string>;
  /** The permissions the call needs beside its action, which have places of their own. */
  readonly apart: ReadonlySet<string>;
  /** For a permission of its own: the step it belongs to, whether AWS says that the call needs it, and whether it has to be in the trust policy too. */
  readonly of: { readonly stepId: string; readonly documented: boolean; readonly trusted: boolean } | null;
  /** For the use of a key: the object that it encrypts. Amazon S3 makes this call. */
  readonly encrypts?: string;
  /** Whether the caller's session has a session policy; null for long-term credentials. */
  readonly sessionPolicy: boolean | null;
}

/** The keys of SAML, of a web identity, named after the host of its provider, and of an identity that a federation propagates. No credentials of a history have them. */
const FROM_A_PROVIDER = /^(?:saml|[^:]*\.[^:]*):|^aws:originidentity\//u;
/** What credentials carry when a service or an identity store gave them; those of a history come from `sts:AssumeRole`, or are those of an instance: the one it begins on, or one that a step launches. */
const GIVEN_OTHERWISE = ['aws:chatbotsourcearn', 'aws:signinsessionarn', 'aws:crosspartitionsourceregion', 'glue:roleassumedby', 'glue:credentialissuingservice', 'identitystore:userid', 'identitystore:identitystorearn', 'aws:federatedprovider', 'aws:ec2instancesourcevpc', 'aws:ec2instancesourceprivateipv4', 'ec2:sourceinstancearn', 'ec2:roledelivery', 'lambda:sourcefunctionarn', 'ssm:sourceinstancearn', 'codebuild:buildarn', 'codebuild:projectarn'];

/** The resource for which a service principal calls. No service principal acts in a history. */
const OF_A_SERVICE_PRINCIPAL = ['aws:sourceaccount', 'aws:sourcearn', 'aws:sourceorgid', 'aws:sourceorgpaths'];

type CanHave = (value: string | null) => boolean;
/** Whether a request with the credentials of an instance can have this for a key that the history does not say; null: the key is absent. */
const ON_INSTANCE: ReadonlyMap<string, CanHave> = new Map<string, CanHave>([
  ['aws:ec2instancesourcevpc', (v) => v !== null],
  ['aws:ec2instancesourceprivateipv4', (v) => v !== null],
  // The two versions of the metadata service.
  ['ec2:roledelivery', (v) => v === '1.0' || v === '2.0'],
  // Nobody signs in with a second factor on behalf of an instance.
  ['aws:multifactorauthpresent', (v) => v === null || v === 'false'],
]);

/** The same for an instance that the history launches: its ARN is not known, so nothing can be said of it. */
const ON_LAUNCHED: ReadonlyMap<string, CanHave> = new Map<string, CanHave>([...ON_INSTANCE, ['ec2:sourceinstancearn', () => false]]);

/** The positions of a consistent history; null when its steps and its conclusion do not fit. */
function placesOf(h: TransitionHistory, conclusion: Extract<HistoryConclusion, { outcome: 'consistent' }>): { readonly places: readonly Place[]; readonly keys: readonly SlotKey[] } | null {
  if (conclusion.steps.length !== h.steps.length) return null;
  const held = h.initial.session ?? null;
  const names = new Map<string, string>(held === null ? [] : [[INITIAL_SESSION, held.sessionName]]);
  const first = held === null ? null : { identityId: h.initial.identityId, session: INITIAL_SESSION, sourceIdentity: held.sourceIdentity, transitiveTagKeys: held.transitiveTagKeys, sessionPolicy: held.sessionPolicy };
  const instance = held?.origin.kind === 'ec2-instance' ? held.origin.instanceArn : null;
  const keys: SlotKey[] = [];
  const places: Place[] = [];
  for (const [i, done] of conclusion.steps.entries()) {
    // Who acts is what the last role assumption before this step gave, or who was there first.
    const before = conclusion.steps.slice(0, i).findLast((s) => s.kind === 'assume-role' || s.kind === 'launch-instance');
    const opened = before?.principal ?? first;
    const written = conclusion.steps.slice(0, i).findLast((s) => s.kind === 'operation');
    const caller: RebuiltCaller = { identityId: opened?.identityId ?? h.initial.identityId, session: opened?.session ?? null, sessionName: opened?.session == null ? null : (names.get(opened.session) ?? null) };
    const fixes = new Map<string, string | null | ReadonlySet<string>>([...GIVEN_OTHERWISE, ...OF_A_SERVICE_PRINCIPAL].map((k) => [k, null]));
    const launched = before?.kind === 'launch-instance';
    const onInstance = launched || (instance !== null && before === undefined);
    if (opened !== null) fixes.set('aws:multifactorauthage', null).set('aws:multifactorauthpresent', null);
    if (onInstance) {
      for (const key of ON_INSTANCE.keys()) fixes.delete(key);
      // Nobody can say the ARN of an instance that a step launches.
      if (launched) fixes.delete('ec2:sourceinstancearn');
      else fixes.set('ec2:sourceinstancearn', instance);
    }
    // Long-term credentials were issued at no time, and have no second factor but the code a role assumption passes.
    if (opened === null) for (const key of done.kind === 'assume-role' ? ['aws:tokenissuetime'] : ['aws:tokenissuetime', 'aws:multifactorauthpresent', 'aws:multifactorauthage']) fixes.set(key, null);
    else fixes.set('aws:sourceidentity', opened.sourceIdentity);
    const common = { stepId: done.stepId, caller, handedOn: new Set((opened?.transitiveTagKeys ?? []).map(foldKey)), overlay: written?.postOverlay ?? h.pre.overlayDigest, fixes, renewed: onInstance, possible: launched ? ON_LAUNCHED : onInstance ? ON_INSTANCE : new Map<string, CanHave>(), sessionPolicy: opened === null ? null : opened.sessionPolicy };
    if (done.kind === 'operation') {
      const step = OperationStep.safeParse(h.steps[i]);
      const claim = OperationClaim.safeParse(step.data?.claim);
      const entry = operationEntry(done.operation);
      if (!step.success || !claim.success || entry === null || step.data.stepId !== done.stepId || claim.data.operation !== done.operation) return null;
      keys.push(slotKeyOf(entry, claim.data.parameters));
      // The call says which policy it attaches, detaches or sets as a boundary.
      const { PolicyArn, PermissionsBoundary } = claim.data.parameters;
      if (PolicyArn !== undefined) fixes.set('iam:policyarn', PolicyArn);
      if (PermissionsBoundary !== undefined) fixes.set('iam:permissionsboundary', PermissionsBoundary);
      places.push({ ...common, kind: 'operation', action: done.operation, target: { identity: claim.data.target.identityId }, tags: null, apart: new Set(), of: null });
    } else if (done.kind === 'read-object') {
      const step = ReadObjectStep.safeParse(h.steps[i]).data;
      if (step?.stepId !== done.stepId) return null;
      // The key is in the region of the bucket, and Amazon S3 answers for such an object only over TLS.
      if (step.encryption.state === 'kms') fixes.set('aws:requestedregion', step.encryption.keyArn.split(':')[3] ?? null).set('aws:securetransport', 'true');
      places.push({ ...common, kind: 'read-object', action: 's3:GetObject', target: { arn: step.objectArn }, tags: null, apart: new Set(), of: null });
      const { encryption } = step;
      if (encryption.state === 'kms') places.push({ ...common, stepId: `${step.stepId}.decrypt`, kind: 'part', action: 'kms:Decrypt', target: { arn: encryption.keyArn }, tags: null, apart: new Set(), encrypts: step.objectArn, of: { stepId: step.stepId, documented: true, trusted: false } });
    } else if (done.kind === 'launch-instance') {
      const step = LaunchInstanceStep.safeParse(h.steps[i]).data;
      if (step?.stepId !== done.stepId) return null;
      names.set(step.stepId, LAUNCHED_SESSION_NAME);
      // The call gives the role of this profile to Amazon EC2, uses no template and passes no tags.
      fixes.set('iam:passedtoservice', 'ec2.amazonaws.com').set('ec2:instanceprofile', step.instanceProfile.arn).set('ec2:launchtemplate', null).set('aws:tagkeys', new Set());
      const call = { ...common, tags: new Set<string>(), apart: new Set<string>() };
      places.push({ ...call, kind: 'launch-instance', action: 'iam:PassRole', target: { identity: step.target.identityId }, of: null });
      let n = 0;
      for (const arn of step.resources) places.push({ ...call, stepId: `${step.stepId}.resource-${String(++n)}`, kind: 'part', action: 'ec2:RunInstances', target: { arn }, of: { stepId: step.stepId, documented: true, trusted: false } });
    } else {
      const step = AssumeRoleStep.safeParse(h.steps[i]);
      if (!step.success || step.data.stepId !== done.stepId) return null;
      const s = step.data;
      names.set(s.stepId, s.sessionName);
      // A chained request has the source identity of its session, also when the step does not repeat it.
      // Who assumes a role calls AWS STS itself: a service that did would keep the credentials.
      for (const key of ['aws:viaawsservice', 'aws:calledvia', 'aws:calledviafirst', 'aws:calledvialast']) fixes.set(key, null);
      fixes.set('sts:sourceidentity', s.sourceIdentity ?? opened?.sourceIdentity ?? null).set('sts:rolesessionname', s.sessionName).set('aws:tagkeys', new Set(s.sessionTags)).set('sts:transitivetagkeys', new Set(s.transitiveTagKeys));
      const tagged = s.sessionTags.length > 0 || s.transitiveTagKeys.length > 0;
      // What the call passes, or its session hands on, has to be permitted by name.
      const beside: (readonly [name: string, action: string, documented: boolean])[] = [];
      if (s.sourceIdentity !== null || (opened?.sourceIdentity ?? null) !== null) beside.push(['set-source-identity', 'sts:SetSourceIdentity', true]);
      if (tagged || (opened?.transitiveTagKeys ?? []).length > 0) beside.push(['tag-session', 'sts:TagSession', tagged]);
      const call = { ...common, target: { identity: s.target.identityId }, tags: new Set(s.sessionTags.map(foldKey)) };
      places.push({ ...call, kind: 'assume-role', action: 'sts:AssumeRole', apart: new Set(beside.map(([, action]) => action)), of: null });
      for (const [name, action, documented] of beside) places.push({ ...call, stepId: `${s.stepId}.${name}`, kind: 'part', action, apart: new Set(), of: { stepId: s.stepId, documented, trusted: true } });
    }
  }
  return new Set(places.map((p) => p.stepId)).size === places.length ? { places, keys } : null;
}

/** Keys whose value is about the resource of one request: another request of the call can have another. */
const ONE_RESOURCE = /^(?:aws:resource.*|ec2:resourcetag\/.*|ec2:owner|ec2:(?!availabilityzoneid$).*(?:id|name))$/u;

/** Keys about how a request came: one that a service makes has others than the request that it serves. */
const HOW_IT_CAME: ReadonlySet<string> = new Set(['aws:sourceip', 'aws:sourcevpc', 'aws:sourcevpce', 'aws:sourcevpcarn', 'aws:vpcsourceip', 'aws:vpceaccount', 'aws:vpceorgid', 'aws:vpceorgpaths', 'aws:securetransport', 'aws:useragent', 'aws:referer', 'aws:viaawsservice', 'aws:calledvia', 'aws:calledviafirst', 'aws:calledvialast']);

/** One name for the two keys that hold the time of a request, and for the two that hold a tag of a role. */
const timeless = (named: string): string => {
  const key = foldKey(named);
  if (key === 'aws:epochtime') return 'aws:currenttime';
  return key.startsWith('iam:resourcetag/') ? key.replace('iam:', 'aws:') : key;
};

type Domains = readonly (DeclaredKeyDomain | undefined)[];

/** Whether nothing said of a request leaves it without a source address, or lets the address vary. */
function hasAddress(spec: RequestSpec, domains: Domains): boolean {
  const said = spec.declaredContext.find((d) => foldKey(d.key) === 'aws:sourceip');
  if (said !== undefined && (said.justification.kind === 'environment' || said.value.state === 'known-absent')) return false;
  return !domains.some((d) => d?.absent === true && foldKey(d.key) === 'aws:sourceip');
}

/** Whether nothing said of a request has a service make it. */
function madeByCaller(spec: RequestSpec, domains: Domains): boolean {
  const byService = (key: string): boolean => foldKey(key) === 'aws:viaawsservice' || foldKey(key).startsWith('aws:calledvia');
  if (domains.some((d) => d !== undefined && byService(d.key))) return false;
  return spec.declaredContext.filter((d) => byService(d.key)).every((d) => d.justification.kind !== 'environment' && (d.value.state === 'known-absent' || d.value.value === 'false'));
}

/** What a request says of a key under any of its names, as one text. */
function saidOf(context: RequestSpec['declaredContext'], domains: Domains, key: string): string {
  const all = [...context.filter((d) => timeless(d.key) === key).map((d) => [d.value, d.justification]), ...domains.filter((d) => d !== undefined && timeless(d.key) === key).map((d) => ({ ...d, key }))];
  return [...new Set(all.map((x) => {
    const d = canonicalDigest(x);
    return d.ok ? d.value : '';
  }))].sort().join(' ');
}

/** Whether two requests can be of one session: with the same second factor and, unless its credentials are renewed as those of an instance are, the same issue time. */
function inOneSession(mine: PositionRequest, its: PositionRequest, renewed: boolean): boolean {
  const [now, then] = [mine, its].map((r) => ({ spec: RequestSpec.safeParse(r.spec).data, domains: r.domains.map((d) => DeclaredKeyDomain.safeParse(d).data) }));
  if (now?.spec === undefined || then?.spec === undefined) return true;
  const [a, b] = [now.spec.declaredContext, then.spec.declaredContext];
  return ['aws:multifactorauthpresent', ...(renewed ? [] : ['aws:tokenissuetime'])].every((key) => {
    const [x, y] = [saidOf(a, now.domains, key), saidOf(b, then.domains, key)];
    return x === '' || y === '' || x === y;
  });
}

/**
 * Whether two requests of one call say the same of the caller, the network
 * and the call. What each says of its resource is its own, and so is the
 * network when a service makes one of them (`served`). Requests about the
 * same role (`oneRole`) say the same of it too.
 */
function oneCall(a: PositionRequest, b: PositionRequest, served: boolean, oneRole: boolean, snapshot: Snapshot): boolean {
  const [mine, its] = [a, b].map((r) => ({ spec: RequestSpec.safeParse(r.spec).data, domains: r.domains.map((d) => DeclaredKeyDomain.safeParse(d).data) }));
  if (mine?.spec === undefined || its?.spec === undefined) return true;
  const text = (v: unknown): string | null => {
    const d = canonicalDigest(v);
    return d.ok ? d.value : null;
  };
  if (text(mine.spec.sessionPolicy) !== text(its.spec.sessionPolicy) || (!served && text(mine.spec.network) !== text(its.spec.network))) return false;
  // A service that acts for the caller keeps the address of a request to a public endpoint, and is the first to do so. One whose way is not known may be such a request.
  const sameAddress = its.spec.network.state === 'not-via-vpc-endpoint' || (its.spec.network.state === 'from-vpc-subnet' && wayFrom(new EvidenceView(snapshot), its.spec.network.subnetArn, its.spec.resourceArn).kind !== 'endpoint');
  if (served && ((sameAddress && !hasAddress(mine.spec, mine.domains)) || !madeByCaller(its.spec, its.domains))) return false;
  const about = (r: typeof mine, key: string): string | null => saidOf(r.spec?.declaredContext ?? [], r.domains, key);
  const keysOf = (r: typeof mine): Set<string> => new Set([...(r.spec?.declaredContext ?? []), ...r.domains.flatMap((d) => d ?? [])].map((d) => timeless(d.key)).filter((k) => (oneRole ? ['aws', 'sts', 'iam'].includes(k.split(':')[0] ?? '') : ['aws', 'sts', 'ec2'].includes(k.split(':')[0] ?? '') && !ONE_RESOURCE.test(k)) && !(served && HOW_IT_CAME.has(k) && !(k === 'aws:sourceip' && sameAddress))));
  const other = keysOf(its);
  return [...keysOf(mine)].every((key) => !other.has(key) || about(mine, key) === about(its, key)) && linkedKeysFit([mine, its].map((r) => ({ context: r.spec?.declaredContext ?? [], domains: r.domains })), served);
}

/** What requests say of one key: every state that they give it, as its values and none when it is absent, and whether it varies on its own or over a domain. */
interface SaidOfKey {
  readonly states: readonly (readonly string[])[];
  readonly varies: boolean;
  readonly overDomain: boolean;
}

/**
 * Pairs of keys that one request cannot have in any way: whether it can have
 * the first with some values beside the second with others. The names of the
 * services that call are there only when a service calls, and the age of a
 * second factor only when there is one; the first and the last service are
 * those of the list.
 */
const LINKED: readonly (readonly [string, string, (a: readonly string[], b: readonly string[]) => boolean])[] = [
  ...(['aws:calledvia', 'aws:calledviafirst', 'aws:calledvialast'] as const).map((key) => [key, 'aws:viaawsservice', onlyWhenTrue] as const),
  ['aws:multifactorauthage', 'aws:multifactorauthpresent', onlyWhenTrue],
  ['aws:calledviafirst', 'aws:calledvia', (one, list) => one.length === Math.min(list.length, 1) && one[0] === list[0]],
  ['aws:calledvialast', 'aws:calledvia', (one, list) => one.length === Math.min(list.length, 1) && one[0] === list[list.length - 1]],
  ['aws:calledviafirst', 'aws:calledvialast', (first, last) => first.length === last.length],
];
function onlyWhenTrue(values: readonly string[], flag: readonly string[]): boolean {
  return values.length === 0 || (flag.length === 1 && flag[0]?.toLowerCase() === 'true');
}

/** Whether what requests of one call say of linked keys can be true of it together. A service makes one of two `served` requests, and has names of its own. */
function linkedKeysFit(requests: readonly { readonly context: RequestSpec['declaredContext']; readonly domains: Domains }[], served: boolean): boolean {
  const said = (key: string): SaidOfKey | null => {
    const certain = requests.flatMap((r) => r.context.filter((d) => foldKey(d.key) === key));
    const listed = requests.flatMap((r) => r.domains.flatMap((d) => (d !== undefined && foldKey(d.key) === key ? [d] : [])));
    if (certain.length + listed.length === 0) return null;
    const varies = certain.some((d) => d.justification.kind === 'environment');
    const states = [...certain.map((d) => (d.value.state === 'present' ? [d.value.value].flat() : [])), ...listed.flatMap((d) => [...(d.absent || d.empty ? [[]] : []), ...d.values.map((v) => [v])])];
    return { states, varies, overDomain: listed.length > 0 };
  };
  return LINKED.every(([a, b, fit]) => {
    if (served && HOW_IT_CAME.has(a)) return true;
    const [one, two] = [said(a), said(b)];
    if (one === null || two === null) return true;
    const [openOne, openTwo] = [one.varies || one.overDomain, two.varies || two.overDomain];
    if (openOne && openTwo) return false;
    // A key that varies takes every state, and only a flag that is true, or a name that is missing, leaves it free.
    if (one.varies) return fit === onlyWhenTrue && two.states.every((flag) => fit(['any'], flag));
    if (two.varies) return fit === onlyWhenTrue && one.states.every((values) => values.length === 0);
    // One value of a domain of the list stands for lists whose ends are not known.
    if (b === 'aws:calledvia' && two.overDomain) return false;
    return one.states.every((x) => two.states.every((y) => fit(x, y)));
  });
}

/** Whether each Allow of the claim names a statement of a policy of the caller, one of the trust policy and, for a caller that has a boundary, one of it. */
function namesBoth(c: NonNullable<HistoryClassification['positions'][number]['classification']>): boolean {
  const limited = c.coverage.some((x) => x.policyClass === 'permissions-boundary' && x.applicability !== 'not-applicable');
  return c.cells.every((cell) => {
    const from = new Set(cell.decisive.map((d) => c.policies[d.policy]?.policyClass));
    return cell.decision !== 'allow' || (from.has('trust') && (from.has('identity') || from.has('identity-group')) && (!limited || from.has('permissions-boundary')));
  });
}

interface Instants {
  /** The instants that the requests can have by what they say, as milliseconds: the certain ones and those of a domain. */
  readonly calls: readonly number[];
  /** The same of the issue of their credentials, in whole seconds. */
  readonly issues: readonly number[];
  /** Whether every text of these keys names an instant. */
  readonly read: boolean;
}
function instantsOf(requests: readonly PositionRequest[]): Instants {
  const texts = requests.flatMap((r) => [
    ...(RequestSpec.safeParse(r.spec).data?.declaredContext ?? []).flatMap((d) => (d.justification.kind !== 'environment' && d.value.state === 'present' ? [{ key: foldKey(d.key), values: [d.value.value].flat() }] : [])),
    ...r.domains.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []).map((d) => ({ key: foldKey(d.key), values: d.values })),
  ]);
  const of = (...keys: string[]): (number | null)[] => texts.filter((t) => keys.includes(t.key)).flatMap((t) => t.values).map((text) => {
    const at = /^\d+$/u.test(text) ? 1000n * BigInt(text) : readInstant(text);
    return at === null ? null : Number(at);
  });
  const [calls, issues] = [of('aws:currenttime', 'aws:epochtime'), of('aws:tokenissuetime')];
  const known = (list: readonly (number | null)[]): number[] => list.filter((at) => at !== null);
  return { calls: known(calls), issues: known(issues).map(wholeSeconds), read: ![...calls, ...issues].includes(null) };
}
const wholeSeconds = (at: number): number => at - (((at % 1000) + 1000) % 1000);

type Between = readonly [least: number, most: number];

/** The step of a place. All its places are one call. */
const stepOf = (p: Place): string => p.of?.stepId ?? p.stepId;
/** The first place of the same step. */
const startOf = (places: readonly Place[], of: Place): number => places.findIndex((p) => stepOf(p) === stepOf(of));
/** The place after the last one of the same step. */
const pastStep = (places: readonly Place[], at: number): number => places.findLastIndex((p) => stepOf(p) === places[at]?.stepId) + 1;

/**
 * When a step can have given its credentials, in whole seconds. That is one
 * operation with its requests: the instant is that of the requests where they
 * say one. Where they are silent the step still came before its own credentials ended;
 * that it came after the steps before it is asked of every issue already. A
 * domain of several instants leaves none that is right with all of them: the
 * least is then above the most.
 */
function whenGiven(places: readonly Place[], giver: number, during: (from: number, to: number) => Instants): Between {
  const past = pastStep(places, giver);
  const { calls } = during(giver, past);
  if (calls.length > 0) return [Math.max(...calls.map(wholeSeconds)), Math.min(...calls.map(wholeSeconds))];
  return [-Infinity, endOf(places, giver, past, during)];
}

/** The last instant at which the credentials that act at a place can be used, by what the places before `until` say of their issue. */
function endOf(places: readonly Place[], at: number, until: number, during: (from: number, to: number) => Instants): number {
  const own = places[at];
  if (own === undefined || own.caller.session === null) return Infinity;
  // An instance has other credentials at another step. How long they last is a choice here: AWS says no number.
  if (own.renewed) return Math.min(...during(startOf(places, own), until).issues) + HOURS.ofRole * 3_600_000;
  const giver = places.findIndex((p) => p.stepId === own.caller.session);
  // The session had its credentials when it made the calls of the steps before the last one here.
  const last = places[until - 1];
  const known = (from: number): number => Math.min(...during(from, until).issues, ...during(from, last === undefined ? from : startOf(places, last)).calls.map(wholeSeconds));
  // The history begins in this session, which AWS STS gave to a role.
  if (giver < 0) return known(0) + HOURS.ofRole * 3_600_000;
  // AWS leaves the applications of an instance out of the hour of a role that asks for a role.
  const hours = places[giver]?.caller.session === null || places[giver]?.renewed === true ? HOURS.ofRole : HOURS.ofRoleAskedByRole;
  return Math.min(whenGiven(places, giver, during)[1], known(pastStep(places, giver))) + hours * 3_600_000;
}

/** Whether a request with a key is the one of Amazon S3 for this object: the encryption context is its ARN or that of its bucket. */
function decrypts(spec: RequestSpec, domains: PositionRequest['domains'], object: string): boolean {
  const [bucket] = object.split('/');
  const fits = (v: unknown): boolean => v === object || v === bucket;
  const isContext = (key: string): boolean => foldKey(key) === 'kms:encryptioncontext:aws:s3:arn';
  if (spec.network.state !== 'by-amazon-s3') return false;
  if (spec.declaredContext.some((d) => isContext(d.key) && (d.justification.kind === 'environment' || d.value.state !== 'present' || !fits(d.value.value)))) return false;
  return domains.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []).every((d) => !isContext(d.key) || (!d.absent && !d.empty && d.values.every(fits)));
}

/** Whether the request is the act of the position. */
function isAct(spec: RequestSpec, domains: PositionRequest['domains'], p: Place, callerArn: string, targetArn: string | null): boolean {
  if (spec.principalArn !== callerArn || spec.action !== p.action || targetArn === null || spec.resourceArn !== targetArn) return false;
  if (p.encrypts !== undefined && !decrypts(spec, domains, p.encrypts)) return false;
  if (p.sessionPolicy === true && spec.sessionPolicy.state === 'none') return false;
  if (p.sessionPolicy === false && spec.sessionPolicy.state === 'declared') return false;
  const tagOf = (key: string): string | null => (p.tags !== null && foldKey(key).startsWith('aws:requesttag/') ? foldKey(key).slice('aws:requesttag/'.length) : null);
  const outside = domains.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []).some((d) => {
    const can = p.possible.get(foldKey(d.key));
    return can !== undefined && (d.empty || (d.absent && !can(null)) || !d.values.every(can));
  });
  if (outside) return false;
  const never = spec.declaredContext.some((d) => {
    const can = p.possible.get(foldKey(d.key));
    if (can === undefined) return false;
    if (d.justification.kind === 'environment') return true;
    return d.value.state === 'present' ? typeof d.value.value !== 'string' || !can(d.value.value) : !can(null);
  });
  if (never) return false;
  // What the history says needs no domain, and a domain could leave it out.
  // The request of a subnet names the region of the subnet, where the step may settle another one.
  const region = p.fixes.get('aws:requestedregion');
  if (region !== undefined && spec.network.state === 'from-vpc-subnet' && region !== spec.network.subnetArn.split(':')[3]) return false;
  if (domains.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []).some((d) => p.fixes.has(foldKey(d.key)) || tagOf(d.key) !== null || FROM_A_PROVIDER.test(foldKey(d.key)))) return false;
  // The call of a user can bring a second factor, but long-term credentials do not say that there was none.
  const none = (d: { readonly key: string }): boolean => p.caller.session === null && callerArn.split(':')[5]?.startsWith('user/') === true && foldKey(d.key) === 'aws:multifactorauthpresent';
  if (domains.flatMap((d) => DeclaredKeyDomain.safeParse(d).data ?? []).some((d) => none(d) && d.values.includes('false'))) return false;
  if (spec.declaredContext.some((d) => none(d) && (d.justification.kind === 'environment' || (d.value.state === 'present' && [d.value.value].flat().includes('false'))))) return false;
  return spec.declaredContext.every((d) => {
    const tag = tagOf(d.key);
    if (p.tags !== null && p.handedOn.size > 0 && (['aws:tagkeys', 'sts:transitivetagkeys'].includes(foldKey(d.key)) || (tag !== null && p.handedOn.has(tag)))) return false;
    // Nor does it vary.
    if (d.justification.kind === 'environment' && (tag !== null || p.fixes.has(foldKey(d.key)) || FROM_A_PROVIDER.test(foldKey(d.key)))) return false;
    if (tag !== null) return p.tags?.has(tag) === (d.value.state === 'present');
    const fixed = p.fixes.get(foldKey(d.key));
    const said = d.value.state === 'present' ? d.value.value : null;
    if (FROM_A_PROVIDER.test(foldKey(d.key))) return said === null;
    if (fixed === undefined) return true;
    // Without a service that calls, or in a session without a second factor, the key is absent or says so.
    if (said === 'false' && (foldKey(d.key) === 'aws:viaawsservice' || (foldKey(d.key) === 'aws:multifactorauthpresent' && p.caller.session !== null))) return true;
    if (fixed === null || typeof fixed === 'string') return said === fixed;
    const list = new Set(said === null ? [] : [said].flat());
    return list.size === fixed.size && [...list].every((x) => fixed.has(x));
  });
}

/** Verifies the classification of a supplied history whose own verification the caller required. */
export async function verifyHistoryClassification(input: HistoryClassificationVerificationInput): Promise<HistoryClassificationVerdict> {
  const checks: RequestCheck[] = [];
  const positions: VerifiedPosition[] = [];
  const add = (id: string, status: RequestCheck['status'], detail: string): void => {
    checks.push(Object.freeze({ id, status, detail: detail.slice(0, 512) }));
  };
  const equal = (id: string, same: boolean, detail: string): void => {
    add(id, same ? 'pass' : 'fail', detail);
  };
  const statusNow = (): HistoryVerificationStatus => (checks.some((c) => c.status === 'fail') ? 'FAILED' : checks.some((c) => c.status === 'inconclusive') ? 'INCONCLUSIVE' : 'VERIFIED');
  const verdict = (outcome: ExposedOutcome = 'UNKNOWN', dependsOn: string | null = null): HistoryClassificationVerdict => {
    const status = statusNow();
    return Object.freeze({ status, outcome: status === 'VERIFIED' ? outcome : 'UNKNOWN', dependsOn: status === 'VERIFIED' ? dependsOn : null, checks: Object.freeze(checks), positions: Object.freeze(positions) });
  };
  const digest = (v: unknown): string | null => {
    const d = canonicalDigest(v);
    return d.ok ? d.value : null;
  };

  const parsed = HistoryClassification.safeParse(input.classification);
  equal('structure', parsed.success, 'the classification parses under its contract');
  const requests = PositionRequest.array().max(HISTORY_CLASSIFICATION_LIMITS.maxPositions).safeParse(input.requests);
  const documents = WrittenDocument.array().max(HISTORY_CLASSIFICATION_LIMITS.maxDocuments).safeParse(input.documents);
  if (!requests.success || !documents.success) add('input', 'inconclusive', 'the requests or the written documents do not parse');
  if (!parsed.success || !requests.success || !documents.success) return verdict();
  const claim = parsed.data;
  const b = claim.binding;
  equal('binding:history', digest([b.suppliedHistory, b.historyVerification]) === digest([input.references.suppliedHistory, input.references.historyVerification]), 'the classification is of this history and rests on this verification record');
  const snapshotDigest = digest(input.snapshot);
  equal('binding:snapshot', b.snapshotDigest === snapshotDigest && input.m1.input.snapshotDigest === snapshotDigest, 'the base snapshot is this one, and the one of the adapter output');
  equal('binding:requests', b.requestsDigest === digest(requests.data) && b.documentsDigest === digest(documents.data), 'the requests and the written documents are these');
  equal('binding:profile', b.profileDigest === input.profileDigest, 'the semantic profile is that of the verification');
  // Nothing the catalogue holds writes a membership or a policy of a group: one evidence for every position.
  equal('binding:groups', b.groupEvidenceDigest === (input.groupEvidence == null ? null : digest(input.groupEvidence)) && claim.positions.every((p) => p.classification === null || p.classification.binding.groupEvidenceDigest === b.groupEvidenceDigest), 'the classification, and that of every position, is with this group evidence, or all are without');
  if (statusNow() !== 'VERIFIED') return verdict();
  add('version', CLASSIFIERS.has(claim.classifier) ? 'pass' : 'inconclusive', 'the classifier is one whose rules are rebuilt here');
  if (statusNow() !== 'VERIFIED') return verdict();

  const { conclusion } = input;
  if (conclusion.outcome !== 'consistent') {
    // No positions are walked: the verified record says why.
    const violated = conclusion.outcome === 'constraint-violated';
    equal('positions', claim.positions.length === 0 && claim.cells === 0, 'a history without a consistent record has no positions');
    equal('status', claim.engineStatus === (violated ? 'constraint-violated' : 'unknown') && claim.decidedBy === (violated ? conclusion.violation.stepId : null), 'the status is that of the verified history record');
    if (violated) equal('reasons', claim.reasons.map((r) => r.code).join() === 'constraint-violated', 'the violation is the one reason');
    return verdict(violated ? 'REJECTED' : 'UNKNOWN');
  }
  const walked = placesOf(input.history, conclusion);
  if (walked === null) {
    add('positions', 'inconclusive', 'the history and its verified record do not fit');
    return verdict();
  }
  equal('positions', JSON.stringify(claim.positions.map((p) => [p.stepId, p.kind])) === JSON.stringify(walked.places.map((p) => [p.stepId, p.kind])), 'there is one position for each step and each permission it needs, in the order of the history');
  equal('cells', claim.cells === claim.positions.reduce((n, p) => n + (p.classification?.cells.length ?? 0), 0) && claim.cells <= claim.limits.maxCells, 'the cells are counted, and within the declared total');
  if (statusNow() !== 'VERIFIED') return verdict();

  const depends = new Map<string, string>();
  for (const [i, place] of walked.places.entries()) {
    const c = claim.positions[i]?.classification ?? null;
    const at = (status: HistoryVerificationStatus, outcome: ExposedOutcome, detail: string): void => {
      positions.push(Object.freeze({ stepId: place.stepId, status, outcome, detail: detail.slice(0, 512) }));
    };
    if (c === null) {
      at('VERIFIED', 'UNKNOWN', 'nothing is claimed');
      continue;
    }
    const own = requests.data.filter((r) => r.stepId === place.stepId);
    const spec = RequestSpec.safeParse(own[0]?.spec);
    const overlay = input.overlays.find((o) => o.overlayDigest === place.overlay);
    if (own.length !== 1 || !spec.success || overlay === undefined) {
      at('FAILED', 'UNKNOWN', 'the position has no single request, or no overlay');
      continue;
    }
    const state = rebuildPosition({ snapshot: input.snapshot, m1: input.m1, overlay, keys: walked.keys, documents: documents.data, caller: place.caller });
    if (!state.ok) {
      at('FAILED', 'UNKNOWN', `the position has no state: ${state.reason}`);
      continue;
    }
    const { target } = place;
    const targetArn = 'arn' in target ? target.arn : (input.snapshot.identities.find((x) => x.identityId === target.identity)?.arn ?? null);
    if (!isAct(spec.data, own[0]?.domains ?? [], place, state.value.callerArn, targetArn)) {
      at('FAILED', 'UNKNOWN', 'the request is not the act of the step');
      continue;
    }
    const during = (from: number, to: number): Instants => instantsOf(requests.data.filter((r) => walked.places.slice(from, to).some((p) => p.stepId === r.stepId)));
    // The requests of one step are at one time, and are compared as one call.
    const start = startOf(walked.places, place);
    const [now, before] = [during(i, i + 1), during(0, start)];
    if (!now.read) {
      at('FAILED', 'UNKNOWN', 'the request declares a time that is not read');
      continue;
    }
    if (Math.min(...now.calls) < Math.max(...before.calls, ...before.issues)) {
      at('FAILED', 'UNKNOWN', 'the request cannot come after one of an earlier step');
      continue;
    }
    // The credentials of the place are issued after every step up to the one that gives them, and before each use.
    const next = walked.places.findLastIndex((p) => stepOf(p) === place.caller.session) + 1;
    const since = place.renewed ? start : next;
    const [until, uses] = [during(0, next), during(since, i + 1)];
    // One request of the step can say when they were issued, and another when it is made.
    const { issues } = during(start, i + 1);
    if (Math.min(...now.issues) < Math.max(...[...until.calls, ...until.issues].map(wholeSeconds)) || Math.max(...issues) > Math.min(...uses.calls)) {
      at('FAILED', 'UNKNOWN', 'the credentials of the request cannot be issued at that time');
      continue;
    }
    if (place.caller.session !== null) {
      const [least, most] = place.renewed || next === 0 ? [-Infinity, Infinity] : whenGiven(walked.places, walked.places.findIndex((p) => p.stepId === place.caller.session), during);
      const others = during(since, i).issues;
      if (now.issues.some((t) => t < least || t > most || others.some((x) => x !== t))) {
        at('FAILED', 'UNKNOWN', 'the credentials are not issued when the step gives them');
        continue;
      }
      // With an issue time it answers for the calls before it too, and for what the steps before say.
      const answersFor = now.issues.length === 0 ? now.calls : [...uses.calls, ...before.calls, ...before.issues];
      if (Math.max(...answersFor.map(wholeSeconds)) > endOf(walked.places, i, i + 1, during)) {
        at('FAILED', 'UNKNOWN', 'the credentials of the request may have ended');
        continue;
      }
    }
    if (place.of !== null) {
      const { stepId, documented, trusted } = place.of;
      const [mine] = own;
      const sameCall = walked.places.slice(0, i).filter((p) => p.stepId === stepId || p.of?.stepId === stepId).flatMap((p) => requests.data.filter((r) => r.stepId === p.stepId));
      if (mine !== undefined && !sameCall.every((r) => oneCall(mine, r, place.encrypts !== undefined, trusted, state.value.snapshot))) {
        at('FAILED', 'UNKNOWN', 'the requests of the step are not about one call');
        continue;
      }
      if (!documented && (c.engineStatus === 'denied-in-every-region' || c.engineStatus === 'depends-on-context')) {
        at('FAILED', 'UNKNOWN', 'AWS does not say that the call needs this permission');
        continue;
      }
      if (trusted && c.engineStatus !== 'unknown' && !namesBoth(c)) {
        at('FAILED', 'UNKNOWN', 'the permission is not in a policy of the caller, within its boundary, and in the trust policy');
        continue;
      }
    }
    const [asked] = own;
    const ofSession = place.caller.session === null ? [] : walked.places.slice(0, i).filter((p) => p.caller.session === place.caller.session).flatMap((p) => requests.data.filter((r) => r.stepId === p.stepId));
    if (asked !== undefined && !ofSession.every((r) => inOneSession(asked, r, place.renewed))) {
      at('FAILED', 'UNKNOWN', 'two requests of one session do not describe its credentials in the same way');
      continue;
    }
    if (place.kind === 'launch-instance' && (c.engineStatus === 'allowed-in-every-region' || c.engineStatus === 'depends-on-context')) {
      // Permitted or not, the role gives an instance nothing when the service cannot assume it.
      const role = 'identity' in target ? input.snapshot.identities.find((x) => x.identityId === target.identity) : undefined;
      const open = role === undefined ? 'the role is not one of the evidence' : await serviceOpensSession(new EvidenceView(state.value.snapshot), input.read, role, accountOf(targetArn ?? ''));
      if (open !== null) {
        at('INCONCLUSIVE', 'UNKNOWN', `that the service can assume the role is not established: ${open}`);
        continue;
      }
    }
    const v = await verifyRequestClassification({ classification: c, spec: spec.data, domains: own[0]?.domains ?? [], snapshot: state.value.snapshot, profileDigest: input.profileDigest, read: input.read, groupEvidence: input.groupEvidence, apart: place.apart, evaluator: input.evaluator });
    const worst = v.checks.find((x) => x.status === 'fail') ?? v.checks.find((x) => x.status === 'inconclusive');
    at(v.status, v.outcome, worst === undefined ? 'every check passes' : `${worst.id}: ${worst.detail}`);
    if (v.dependsOn !== null) depends.set(place.stepId, v.dependsOn);
  }
  const wrong = positions.find((p) => p.status === 'FAILED');
  equal('position:states', wrong === undefined, wrong === undefined ? 'no position is contradicted' : `${wrong.stepId}: ${wrong.detail}`);

  // What the claims give together, by the rule of the contract and not by that of the claim.
  const said = claim.positions.map((p) => ({ stepId: p.stepId, status: p.classification?.engineStatus ?? 'unknown' }));
  const first = (s: string): string | null => said.find((p) => p.status === s)?.stepId ?? null;
  const denied = first('denied-in-every-region');
  const conditional = said.filter((p) => p.status === 'depends-on-context');
  const expected =
    denied !== null
      ? ['denied-at-a-position', denied]
      : first('unknown') !== null || conditional.length > 1
        ? ['unknown', null]
        : conditional.length === 1
          ? ['depends-on-context', conditional[0]?.stepId ?? null]
          : ['allowed-at-every-position', null];
  equal('status', claim.engineStatus === expected[0] && claim.decidedBy === expected[1], 'the status is what the positions give');
  if (claim.engineStatus !== 'unknown') equal('reasons', claim.reasons.length === 0, 'a conclusion of the positions has no reason of its own: theirs are with them');
  if (claim.engineStatus === 'unknown' || statusNow() !== 'VERIFIED') return verdict();

  const needed = claim.engineStatus === 'denied-at-a-position' ? positions.filter((p) => p.stepId === claim.decidedBy) : positions;
  const open = needed.find((p) => p.status !== 'VERIFIED');
  add('position:needed', open === undefined ? 'pass' : 'inconclusive', open === undefined ? 'every position the conclusion needs is verified' : `${open.stepId}: ${open.detail}`);
  if (claim.engineStatus === 'denied-at-a-position') return verdict('REJECTED');
  if (claim.engineStatus === 'allowed-at-every-position') return verdict('VALIDATED');
  const key = depends.get(claim.decidedBy ?? '');
  return key === undefined ? verdict() : verdict('CONDITIONAL', key);
}
