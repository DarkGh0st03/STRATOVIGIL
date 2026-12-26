// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Request context builder (M2b.2; MC2, MC3, FR13, FR41).
 *
 * Builds the context of one concrete request from the resolved facts, the
 * snapshot evidence and the caller's declarations. Every key carries one of
 * four value states (present, known absent, present with unknown value,
 * unknown presence), a classification D/A/V/U and its justification:
 *
 * - D comes only from evidence, an evidenced absence, a documented absence
 *   rule (key applicability, M2b-R2) or a recorded declared assumption; never
 *   from a default or from the prefix of a key;
 * - A is an attacker choice that a catalog rule admits for this request
 *   context, with a value in the rule's documented domain (M2b-R3); a
 *   declared choice without such a rule stays U and is never turned into V;
 *   V is a declared environmental variable; neither A nor V is treated as
 *   determined by evidence;
 * - every key referenced by an applicable policy that is neither derived nor
 *   declared is U, with a blocker justification. U is the default;
 * - network keys (FR41) come only from declarations;
 * - a declaration that contradicts evidence is not used: the key becomes U
 *   and the inconsistency is a blocker (for example an `aws:PrincipalOrgID`
 *   other than the evidenced organisation of the principal);
 * - evidence that does not give the value of a key may still bound it (an
 *   `aws:userid` of a role always holds a session name): a declaration outside
 *   those bounds is treated in the same way (`contradiction`).
 *
 * No environmental domain is explored and no partition is built (M4).
 */
import type { ContextEntry, DeclaredContextEntry, DeclaredKeyDomain, EvaluationBlocker, RequestContext, RequestSpec } from '../domain/index.js';
import { ContextKey, EVALUATION_LIMITS, LAUNCHED_SESSION_NAME } from '../domain/index.js';
import { attackerChoiceRule, inChoiceDomain, keyApplicability, launchedResource, unreliableKey, type KeyApplicability } from '../transitions/index.js';
import { inBlocks, isPublicAddress } from './network.js';
import { certain, documentedBounds, holdsOne, limitEachOther, secondOf, type Bounds } from './request-values.js';
import type { AccountFacts, PolicyResolution } from './resolver.js';

export const CONTEXT_BUILDER_VERSION = '0.12.0';

/** Keys describing the network path: only what the request declares, or what the evidence says of its subnet, may determine them (FR41). */
export const NETWORK_KEYS: ReadonlySet<string> = new Set(['aws:sourceip', 'aws:sourcevpc', 'aws:sourcevpce', 'aws:vpcsourceip', 'aws:sourcevpcarn']);

/**
 * Condition keys referenced by the documents, case-insensitively (original
 * spelling of the first occurrence kept). Shapes that are not objects are
 * skipped; policy grammar is checked by the adapter (P5).
 */
export function referencedConditionKeys(documents: Iterable<unknown>): Map<string, string> {
  const keys = new Map<string, string>();
  for (const doc of documents) {
    if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) continue;
    const raw = (doc as Record<string, unknown>)['Statement'];
    const statements: unknown[] = Array.isArray(raw) ? raw : [raw];
    for (const statement of statements) {
      if (typeof statement !== 'object' || statement === null || Array.isArray(statement)) continue;
      const condition = (statement as Record<string, unknown>)['Condition'];
      if (typeof condition !== 'object' || condition === null || Array.isArray(condition)) continue;
      for (const block of Object.values(condition as Record<string, unknown>)) {
        if (typeof block !== 'object' || block === null || Array.isArray(block)) continue;
        for (const key of Object.keys(block)) {
          const lower = key.toLowerCase();
          if (!keys.has(lower)) keys.set(lower, key);
        }
      }
    }
  }
  return keys;
}

export interface ContextInput {
  readonly spec: RequestSpec;
  readonly resolution: PolicyResolution;
  /** Parsed documents of the resolved policies (loaded and verified by the caller). */
  readonly documents: ReadonlyMap<string, unknown>;
}

export interface BuiltContext {
  readonly context: RequestContext;
  readonly blockers: readonly EvaluationBlocker[];
  /** Referenced keys (lower case) for the obligations (P7) and the conclusion. */
  readonly referencedKeys: ReadonlySet<string>;
}

type Derived = Omit<ContextEntry, 'key'> & { readonly key: string };

function evidenceRefs(refs: readonly string[], fallback: string): string[] {
  const list = refs.filter((r) => r.length > 0).slice(0, 64);
  return list.length > 0 ? list : [fallback];
}

/** Organisation keys of an account (IAM-KEYS: present only if the account is a member). */
function orgKey(key: string, account: AccountFacts | null): Derived {
  if (account === null || account.role === 'unknown') {
    return { key, value: { state: 'unknown-presence' }, classification: 'U', justification: { kind: 'blocker', reason: 'organisation membership of the account not evidenced' } };
  }
  const refs = evidenceRefs(account.evidence, `account:${account.accountId}`);
  if (account.role === 'standalone') {
    return { key, value: { state: 'known-absent' }, classification: 'D', justification: { kind: 'known-absent', refs, rule: 'not a member of an organisation: key absent (IAM-KEYS)' } };
  }
  if (account.organizationId === null) {
    return { key, value: { state: 'present-unknown-value' }, classification: 'U', justification: { kind: 'blocker', reason: 'member account whose organisation id is not evidenced' } };
  }
  return { key, value: { state: 'present', value: account.organizationId }, classification: 'D', justification: { kind: 'evidence', refs, rule: 'organisation id of the evidenced membership' } };
}

const absentFor = (key: string, refs: string[], rule: string): Derived => ({ key, value: { state: 'known-absent' }, classification: 'D', justification: { kind: 'known-absent', refs, rule } });

/** Keys the evidence determines for this request. */
function derivedKeys(resolution: PolicyResolution, network: RequestSpec['network']): Map<string, Derived> {
  const out = new Map<string, Derived>();
  const facts = resolution.facts;
  if (facts === null) return out;
  const p = facts.principal;
  const principalRefs = evidenceRefs(resolution.principalEvidence, `request:principal:${p.arn}`);
  const put = (d: Derived): void => {
    out.set(d.key.toLowerCase(), d);
  };
  put({ key: 'aws:PrincipalAccount', value: { state: 'present', value: p.accountId }, classification: 'D', justification: { kind: 'evidence', refs: principalRefs, rule: 'account of the principal ARN' } });
  put({ key: 'aws:PrincipalIsAWSService', value: { state: 'present', value: 'false' }, classification: 'D', justification: { kind: 'evidence', refs: principalRefs, rule: 'IAM user, role or role session principal' } });
  const principalArn = p.kind === 'role-session' ? p.roleArn : p.arn;
  put(
    principalArn === null
      ? { key: 'aws:PrincipalArn', value: { state: 'present-unknown-value' }, classification: 'U', justification: { kind: 'blocker', reason: 'role of the session not evidenced' } }
      : { key: 'aws:PrincipalArn', value: { state: 'present', value: principalArn }, classification: 'D', justification: { kind: 'evidence', refs: principalRefs, rule: p.kind === 'role-session' ? 'role ARN of the evidenced session' : 'principal ARN' } },
  );
  if (p.kind === 'iam-user') {
    put({ key: 'aws:PrincipalType', value: { state: 'present', value: 'User' }, classification: 'D', justification: { kind: 'evidence', refs: principalRefs, rule: 'IAM user principal' } });
    put({ key: 'aws:username', value: { state: 'present', value: p.arn.slice(p.arn.lastIndexOf('/') + 1) }, classification: 'D', justification: { kind: 'evidence', refs: principalRefs, rule: 'user name from the principal ARN' } });
  } else if (p.kind === 'role-session') {
    put({ key: 'aws:PrincipalType', value: { state: 'present', value: 'AssumedRole' }, classification: 'D', justification: { kind: 'evidence', refs: principalRefs, rule: 'role session principal' } });
  }
  if (p.kind !== 'iam-user') put(absentFor('aws:username', principalRefs, 'only an IAM user has a user name (IAM-KEYS)'));
  if (p.kind === 'iam-role') put({ key: 'aws:PrincipalType', value: { state: 'present', value: 'AssumedRole' }, classification: 'D', justification: { kind: 'evidence', refs: principalRefs, rule: 'a role acts only in a session' } });
  // The unique id of a user, or that of the role with the name of the session.
  const sessionName = p.kind === 'role-session' ? p.arn.slice(p.arn.lastIndexOf('/') + 1) : null;
  const uniqueId = resolution.principalUniqueId;
  if (uniqueId !== null && p.kind !== 'iam-role' && sessionName !== LAUNCHED_SESSION_NAME) {
    put({ key: 'aws:userid', value: { state: 'present', value: sessionName === null ? uniqueId : `${uniqueId}:${sessionName}` }, classification: 'D', justification: { kind: 'evidence', refs: principalRefs, rule: 'unique id of the evidenced principal' } });
  }
  if (network.state === 'via-vpc-endpoint' && resolution.registryEntry?.throughEndpoint === true) {
    const refs = [`assumption:${network.assumptionId}`];
    put({ key: 'aws:SourceVpce', value: { state: 'present', value: network.endpointId }, classification: 'D', justification: { kind: 'evidence', refs, rule: 'the endpoint that the request is declared to go through' } });
    put(absentFor('aws:SourceIp', refs, 'a request through a VPC endpoint has no public source address (IAM-KEYS)'));
    put({ key: 'aws:ViaAWSService', value: { state: 'present', value: 'false' }, classification: 'D', justification: { kind: 'evidence', refs, rule: 'a call that a service makes for the caller does not go through the endpoint of the caller (IAM-FAS)' } });
    for (const key of ['aws:CalledVia', 'aws:CalledViaFirst', 'aws:CalledViaLast']) put(absentFor(key, refs, 'only a call that a service makes for the caller has the key (IAM-KEYS)'));
  }
  if (network.state === 'not-via-vpc-endpoint') {
    for (const key of VPC_ENDPOINT_KEYS) put(absentFor(key, [`assumption:${network.assumptionId}`], 'the request is declared to go through no VPC endpoint, and only one that does has the key (IAM-KEYS)'));
  }
  if (network.state === 'from-vpc-subnet' && resolution.network !== null && resolution.network.state !== 'unknown') {
    const refs = [`assumption:${network.assumptionId}`, ...resolution.network.evidence];
    put({ key: 'aws:RequestedRegion', value: { state: 'present', value: resolution.network.region }, classification: 'D', justification: { kind: 'evidence', refs, rule: 'the regional name of Amazon S3 is that of the region of the subnet (FR41)' } });
    put({ key: 'aws:ViaAWSService', value: { state: 'present', value: 'false' }, classification: 'D', justification: { kind: 'evidence', refs, rule: 'the caller itself sends the request (IAM-KEYS)' } });
    for (const key of ONLY_FROM_A_SERVICE) put(absentFor(key, refs, 'the caller itself sends the request, and only one that a service sends has the key (IAM-KEYS)'));
  }
  if (network.state === 'from-vpc-subnet' && resolution.network?.state === 'gateway') {
    const { endpointId, vpcId, evidence } = resolution.network;
    const refs = [`assumption:${network.assumptionId}`, ...evidence];
    put({ key: 'aws:SourceVpce', value: { state: 'present', value: endpointId }, classification: 'D', justification: { kind: 'evidence', refs, rule: 'the endpoint that the evidence has the request go through (FR41)' } });
    put({ key: 'aws:SourceVpc', value: { state: 'present', value: vpcId }, classification: 'D', justification: { kind: 'evidence', refs, rule: 'the VPC of that endpoint (IAM-KEYS)' } });
    put(absentFor('aws:SourceIp', refs, 'a request through a VPC endpoint has no public source address (IAM-KEYS)'));
  }
  if (network.state === 'from-vpc-subnet' && resolution.network?.state === 'direct') {
    const refs = [`assumption:${network.assumptionId}`, ...resolution.network.evidence];
    for (const key of VPC_ENDPOINT_KEYS) put(absentFor(key, refs, 'the evidence has the request leave by an internet gateway, through no VPC endpoint (FR41)'));
  }
  if (resolution.registryEntry?.key === true) {
    put({ key: 'kms:CallerAccount', value: { state: 'present', value: p.accountId }, classification: 'D', justification: { kind: 'evidence', refs: principalRefs, rule: 'account of the caller (KMS-KEYS)' } });
    if (network.state === 'by-amazon-s3') {
      const refs = [`assumption:${network.assumptionId}`];
      put({ key: 'aws:ViaAWSService', value: { state: 'present', value: 'true' }, classification: 'D', justification: { kind: 'evidence', refs, rule: 'a service makes the request with the permissions of the caller (IAM-FAS)' } });
      // AWS documents the name of the service in this form for the partition aws.
      if (facts.partition === 'aws') put({ key: 'kms:ViaService', value: { state: 'present', value: `s3.${facts.resource.arn.split(':')[3] ?? ''}.amazonaws.com` }, classification: 'D', justification: { kind: 'evidence', refs, rule: 'Amazon S3, in the region of the key (KMS-KEYS)' } });
    }
  }
  for (const key of ['aws:PrincipalServiceName', 'aws:PrincipalServiceNamesList']) put(absentFor(key, principalRefs, 'only an AWS service principal has a service name (IAM-KEYS)'));
  put(absentFor('aws:AssumedRoot', principalRefs, 'only credentials of sts:AssumeRoot carry it (IAM-KEYS)'));
  put(orgKey('aws:PrincipalOrgID', resolution.principalAccount));
  const launched = resolution.registryEntry?.launched === undefined ? null : launchedResource(facts.resource.arn);
  if (launched !== null) put({ key: 'aws:RequestedRegion', value: { state: 'present', value: launched.region }, classification: 'D', justification: { kind: 'evidence', refs: [`request:resource:${facts.resource.arn}`], rule: 'a launch is sent to the region of its resources' } });
  // The ARN of an image or a snapshot does not say who owns it.
  if (launched?.owned === false) return out;
  put({ key: 'aws:ResourceAccount', value: { state: 'present', value: facts.resource.accountId }, classification: 'D', justification: { kind: 'evidence', refs: evidenceRefs(resolution.resourceAccount?.evidence ?? [], `request:resource:${facts.resource.arn}`), rule: 'account of the resource' } });
  if (resolution.registryEntry?.entryId === 's3') put({ key: 's3:ResourceAccount', value: { state: 'present', value: facts.resource.accountId }, classification: 'D', justification: { kind: 'evidence', refs: evidenceRefs(resolution.resourceAccount?.evidence ?? [], `request:resource:${facts.resource.arn}`), rule: 'account of the bucket' } });
  put(orgKey('aws:ResourceOrgID', resolution.resourceAccount));
  for (const [key, account] of [['aws:PrincipalOrgPaths', resolution.principalAccount], ['aws:ResourceOrgPaths', resolution.resourceAccount]] as const) {
    if (account?.role === 'standalone') put(orgKey(key, account));
  }
  return out;
}

/** Keys of a request that a service sends: with the permissions of the caller, or for one of its own resources. */
const ONLY_FROM_A_SERVICE = ['aws:CalledVia', 'aws:CalledViaFirst', 'aws:CalledViaLast', 'aws:SourceArn', 'aws:SourceAccount', 'aws:SourceOrgID', 'aws:SourceOrgPaths'] as const;
const VPC_ENDPOINT_KEYS: ReadonlySet<string> = new Set(['aws:sourcevpc', 'aws:sourcevpce', 'aws:sourcevpcarn', 'aws:vpcsourceip', 'aws:vpceaccount', 'aws:vpceorgid', 'aws:vpceorgpaths']);

const ONE_CONTEXT = 'kms:encryptioncontext:';
const CONTEXT_LIST = 'kms:encryptioncontextkeys';

/** The keys that say one thing of a request with this one, itself included. */
function aboutOneThing(key: string, spec: RequestSpec): readonly string[] {
  for (const names of [TIME, VIA, VPC]) if (names.includes(key)) return names;
  const [, tag] = /^(?:aws|iam):resourcetag\/(.+)$/su.exec(key) ?? [];
  // Two names for one tag of a role or a user.
  return tag !== undefined && spec.resourceArn.split(':')[2] === 'iam' ? [`aws:resourcetag/${tag}`, `iam:resourcetag/${tag}`] : [key];
}
const TIME: readonly string[] = ['aws:currenttime', 'aws:epochtime'];
const VPC: readonly string[] = ['aws:sourcevpc', 'aws:sourcevpcarn'];
const VIA: readonly string[] = ['aws:calledvia', 'aws:calledviafirst', 'aws:calledvialast'];

/** Keys that a request has only when another one is `true`: a service makes it, or a second factor was used. */
const ONLY_WITH: ReadonlyMap<string, string> = new Map([...VIA.map((key) => [key, 'aws:viaawsservice'] as const), ['aws:multifactorauthage', 'aws:multifactorauthpresent']]);

/** Whether two keys say one thing of a request, or one of them needs or limits the other, so that they cannot vary each on its own. */
export function sayOneThing(a: string, b: string, spec: RequestSpec, user: boolean): boolean {
  // The list of the encryption context holds the name of each of its keys.
  const [list, one] = a === CONTEXT_LIST ? [a, b] : [b, a];
  return a !== b && (aboutOneThing(a, spec).includes(b) || ONLY_WITH.get(a) === b || ONLY_WITH.get(b) === a || (list === CONTEXT_LIST && one.startsWith(ONE_CONTEXT)) || limitEachOther(a, b, user));
}

/** What is known of a key that needs another one, or that others need. */
function boundsWithFlag(key: string, spec: RequestSpec): Bounds | null {
  const flag = ONLY_WITH.get(key);
  if (flag !== undefined) {
    const said = certain(spec, [flag]).get(flag);
    return said === undefined || said[0]?.toLowerCase() === 'true' ? null : { absent: true, fits: () => false, rule: `${flag} is not declared as true, and the key is not there without it` };
  }
  const there = [...certain(spec, [...ONLY_WITH].flatMap(([k, f]) => (f === key ? [k] : [])))].find(([, values]) => values.length > 0);
  return there === undefined ? null : { absent: false, fits: (v) => v.toLowerCase() === 'true', rule: `${there[0]} is declared, and is not there unless this key is true` };
}

/** What the VPC of an endpoint and its ARN say of each other. AWS gives the ARN for some services only: without it nothing is said of the VPC. */
function boundsOfVpc(key: string, spec: RequestSpec): Bounds | null {
  const arn = key === 'aws:sourcevpcarn';
  const said = certain(spec, VPC.filter((name) => name !== key)).get(arn ? 'aws:sourcevpc' : 'aws:sourcevpcarn');
  if (said === undefined || said.length === 0) return arn ? null : { absent: false, fits: () => true, values: 'any', rule: 'a request through a VPC endpoint comes from a VPC' };
  const [its, ...more] = said;
  const isOf = (a: string, vpc: string): boolean => /^arn:[^:]+:ec2:[^:]*:[^:]*:vpc\/(.+)$/su.exec(a)?.[1] === vpc;
  return { absent: arn, fits: (v) => more.length === 0 && its !== undefined && (arn ? isOf(v, its) : isOf(its, v)), rule: `${arn ? 'aws:sourcevpc' : 'aws:sourcevpcarn'} is declared, and names the same VPC` };
}

/** What the request says for certain of a key by the others that say the same thing. `domain`: the values are those of a domain. */
function boundsBeside(key: string, spec: RequestSpec, domain: boolean): Bounds | null {
  const names = aboutOneThing(key, spec);
  if (names === VPC) return null; // compared below, where there is an endpoint
  const said = certain(spec, names.filter((name) => name !== key));
  const [other] = said;
  if (other === undefined) return null;
  const rule = `${other[0]} is declared, and says the same thing`;
  const none = [...said.values()].some((v) => v.length === 0);
  if (names === VIA) {
    const list = said.get('aws:calledvia');
    // Each value of a domain of the list stands for a list, whose first and last are not compared.
    if (key === 'aws:calledvia' && domain) return { absent: false, fits: () => false, rule };
    return { absent: none, fits: (v) => !none && (list === undefined || v === list.at(key === 'aws:calledviafirst' ? 0 : -1)), rule };
  }
  const [, [value]] = other;
  if (value === undefined) return { absent: true, fits: () => false, rule };
  // One of the two keys of the time counts whole seconds.
  return { absent: false, fits: (v) => (names === TIME ? secondOf(v) === secondOf(value) : v === value), rule };
}

/** What a request says of its context: for certain, as one that varies, or over a domain. */
export interface Said {
  readonly spec: RequestSpec;
  readonly domains: readonly DeclaredKeyDomain[];
}

/**
 * Why two requests of one call contradict each other on keys that need one
 * another or say one thing, or null: a service that calls and its names, a
 * second factor and its age. What both say is put together and held to the
 * rules of one request.
 */
export function apartTogether(a: Said, b: Said, inCommon: (key: string) => boolean): string | null {
  const linked = (d: { readonly key: string }): boolean => (ONLY_WITH.has(d.key.toLowerCase()) || [...ONLY_WITH.values()].includes(d.key.toLowerCase())) && inCommon(d.key.toLowerCase());
  const declared = [a, b].flatMap((x) => x.spec.declaredContext).filter(linked);
  const domains = [a, b].flatMap((x) => x.domains).filter(linked);
  const both: RequestSpec = { ...a.spec, declaredContext: declared };
  const bounds = (key: string, domain: boolean): Bounds | null => boundsWithFlag(key, both) ?? boundsBeside(key, both, domain);
  for (const { key, value, justification } of declared) {
    const can = bounds(key.toLowerCase(), false);
    if (can === null) continue;
    const values = value.state === 'present' ? [value.value].flat() : [];
    if (justification.kind === 'environment' || (values.length === 0 && !can.absent) || !values.every((v) => can.fits(v))) return `${key} is not as another request of the step has it: ${can.rule}`;
  }
  for (const { key, absent, empty, values } of domains) {
    const can = bounds(key.toLowerCase(), true);
    if (can !== null && (((absent || empty) && !can.absent) || !values.every((v) => can.fits(v)))) return `the domain of ${key} is not as another request of the step has it: ${can.rule}`;
  }
  const open = [...declared.filter((d) => d.justification.kind === 'environment'), ...domains].map((d) => d.key.toLowerCase());
  const pair = open.find((key) => open.some((k) => sayOneThing(key, k, both, false)));
  return pair === undefined ? null : `${pair} varies, and so does a key of another request of the step that it is about`;
}

/** What Amazon S3 names in the encryption context of its calls: the object, or its bucket. */
const S3_CONTEXT_KEY = 'aws:s3:arn';

/**
 * The names that the encryption context of a request with a key has, and
 * those that it does not have, by what the request says of each of them.
 */
function contextNames(spec: RequestSpec): { readonly there: ReadonlySet<string>; readonly missing: ReadonlySet<string> } {
  const there = new Set(spec.network.state === 'by-amazon-s3' ? [S3_CONTEXT_KEY] : []);
  const missing = new Set<string>();
  for (const { key, value, justification } of spec.declaredContext) {
    const name = key.toLowerCase();
    if (name.startsWith(ONE_CONTEXT) && justification.kind !== 'environment') (value.state === 'present' ? there : missing).add(name.slice(ONE_CONTEXT.length));
  }
  return { there, missing };
}

/** What the request says of `kms:EncryptionContextKeys`, folded: null when nothing certain. */
function saidContextKeys(spec: RequestSpec): readonly string[] | null {
  const said = spec.declaredContext.find((d) => d.key.toLowerCase() === CONTEXT_LIST && d.justification.kind !== 'environment');
  if (said === undefined) return null;
  return said.value.state === 'present' ? [said.value.value].flat().map((v) => v.toLowerCase()) : [];
}

/** What is known of the keys of a request with a key of AWS KMS. */
function boundsWithKey(key: string, spec: RequestSpec): Bounds | null {
  const [, partition = '', , region = ''] = spec.resourceArn.split(':');
  if (key === 'aws:requestedregion') return { absent: false, fits: (v) => v === region, rule: 'a request with a key is sent to the region of the key' };
  if (key.startsWith(ONE_CONTEXT)) {
    const name = key.slice(ONE_CONTEXT.length);
    if (spec.network.state === 'by-amazon-s3' && name === S3_CONTEXT_KEY) return { absent: false, fits: (v) => v.startsWith(`arn:${partition}:s3:::`), rule: 'Amazon S3 names the object or its bucket in the encryption context' };
    const listed = saidContextKeys(spec);
    if (listed !== null) return listed.includes(name) ? { absent: false, fits: () => true, values: 'any', rule: 'the request lists this key of the encryption context' } : { absent: true, fits: () => false, rule: 'the request lists the keys of the encryption context without this one' };
  }
  if (spec.network.state !== 'by-amazon-s3') return null;
  if (key === 'aws:calledvia' || key === 'aws:calledviafirst' || key === 'aws:calledvialast') return { absent: false, fits: (v) => v === 's3.amazonaws.com', rule: 'a call that a service makes for the caller names that service (IAM-FAS)' };
  return VPC_ENDPOINT_KEYS.has(key) ? { absent: true, fits: () => false, rule: 'a call that a service makes does not use the endpoint of the request before it (IAM-FAS)' } : null;
}

/**
 * The region of a request to IAM. AWS says that every one is made to
 * us-east-1, in the partition `aws`. It does not say so of another partition,
 * nor which region `iam:PassRole` has when a service checks it.
 */
function regionOfIam(spec: RequestSpec): Bounds {
  const known = spec.action.toLowerCase() !== 'iam:passrole' && spec.resourceArn.split(':')[1] === 'aws';
  return { absent: false, fits: (v) => known && v === 'us-east-1', rule: known ? 'every request to IAM is made to us-east-1' : 'AWS does not say which region this request to IAM has' };
}

/** What is known of the organisation paths of an account; null when its membership is not evidenced. */
function pathsOf(account: AccountFacts | null): Bounds | null {
  if (account === null || account.role === 'unknown') return null;
  if (account.role === 'standalone') return { absent: true, fits: () => false, rule: 'the account is not a member of an organisation' };
  const root = account.organizationId === null ? 'o-' : `${account.organizationId}/`;
  return { absent: false, fits: (v) => v.startsWith(root), rule: 'the paths of a member account begin with its organisation' };
}

/** Every rule about a key in this request: the documented ones, those of the other keys that it declares, and that of the evidence. */
function boundsOf(key: string, resolution: PolicyResolution, spec: RequestSpec, domain = false): readonly Bounds[] {
  const p = resolution.facts?.principal;
  if (p === undefined) return [];
  const { registryEntry } = resolution;
  if (unreliableKey(registryEntry, key)) return [{ absent: false, fits: () => false, rule: `AWS says that a policy of ${spec.action} cannot rely on this key` }];
  if (key === 'aws:requestedregion' && /^iam:/iu.test(spec.action)) return [regionOfIam(spec)];
  const documented = documentedBounds(key, spec, p.kind === 'iam-user');
  const withKey = registryEntry?.key === true ? boundsWithKey(key, spec) : null;
  if (withKey !== null) return [...documented, withKey];
  return [...documented, boundsWithFlag(key, spec), boundsBeside(key, spec, domain), fromEvidence(key, resolution, spec, p)].filter((b) => b !== null);
}

/** What the evidence says of a key whose value it does not give. */
function fromEvidence(key: string, resolution: PolicyResolution, spec: RequestSpec, p: NonNullable<PolicyResolution['facts']>['principal']): Bounds | null {
  const { network } = resolution;
  const direct = spec.network.state === 'not-via-vpc-endpoint' || network?.state === 'direct';
  const through = spec.network.state === 'via-vpc-endpoint';
  if (network?.state === 'gateway') {
    // AWS gives these keys for some services only: each may be absent, and a value is the one of the endpoint.
    const { vpcArn, accountId, blocks } = network;
    const organization = pathsOf(resolution.endpointAccount);
    const id = resolution.endpointAccount?.organizationId ?? null;
    const rule = 'the evidence has the VPC and the endpoint, and whose they are';
    if (key === 'aws:sourcevpcarn') return { absent: true, fits: (v) => v === vpcArn, rule };
    if (key === 'aws:vpceaccount') return { absent: true, fits: (v) => v === accountId, rule };
    if (key === 'aws:vpceorgpaths' && organization !== null) return { ...organization, absent: true };
    if (key === 'aws:vpceorgid' && organization !== null) return { absent: true, fits: (v) => (id === null ? organization.fits(v) : v === id), rule };
    if (key === 'aws:vpcsourceip') return { absent: false, fits: (v) => inBlocks(v, blocks), rule: 'the address of the caller is one of the VPC' };
  }
  if (p.kind !== 'iam-user' && (key === 'aws:multifactorauthpresent' || key === 'aws:multifactorauthage')) {
    return { absent: true, fits: (v) => v === 'false', rule: 'the credentials of a role hold nothing about a second factor' };
  }
  const entry = resolution.registryEntry;
  if (key === 'iam:permissionsboundary' && entry?.changesTarget === true && !/^iam:put(?:role|user)permissionsboundary$/iu.test(spec.action) && resolution.targetBoundary !== undefined) {
    const { targetBoundary } = resolution;
    return { absent: targetBoundary === null, fits: (v) => v === targetBoundary, rule: 'the boundary is the one that the evidence has for the role or the user' };
  }
  const launched = entry?.launched === undefined ? null : launchedResource(spec.resourceArn);
  if (launched !== null) {
    if (key === 'ec2:region') return { absent: true, fits: (v) => v === launched.region, rule: 'the region is that of the resource' };
    if (key === entry?.launched?.idKey && !launched.created) return { absent: true, fits: (v) => v === launched.id, rule: 'the id is that of the resource' };
    if (key === 'aws:resourceorgpaths' && !launched.owned) return null;
  }
  switch (key) {
    case 'aws:userid': {
      const id = resolution.principalUniqueId;
      if (p.kind === 'iam-user') return { absent: false, fits: (v) => (id === null ? !v.includes(':') : v === id), rule: 'aws:userid of an IAM user is its unique id' };
      const name = p.kind === 'role-session' ? p.arn.slice(p.arn.lastIndexOf('/') + 1) : null;
      return {
        absent: false,
        fits: (v) => {
          const [role, session, ...more] = v.split(':');
          return name !== LAUNCHED_SESSION_NAME && more.length === 0 && session !== undefined && session !== '' && role !== '' && (id === null || role === id) && (name === null || session === name);
        },
        rule: 'aws:userid of a role is its unique id and the name of the session',
      };
    }
    case 'aws:tokenissuetime':
      return p.kind === 'iam-user' ? null : { absent: false, fits: () => true, values: 'any', rule: 'a role acts with temporary credentials, which have an issue time' };
    case 'aws:principalorgpaths':
    case 'aws:resourceorgpaths':
      return pathsOf(key === 'aws:principalorgpaths' ? resolution.principalAccount : resolution.resourceAccount);
    case 'aws:sourcevpc':
    case 'aws:sourcevpcarn':
      return through ? boundsOfVpc(key, spec) : null;
    case 'aws:vpcsourceip':
      return through ? { absent: false, fits: () => true, values: 'any', rule: 'a request through a VPC endpoint comes from a VPC' } : null;
    case 'aws:sourceip':
      // Known in part: a state in which it is a private address cannot occur.
      if (network?.state === 'direct') return { absent: false, fits: isPublicAddress, rule: 'a request that leaves by an internet gateway has a public IPv4 address' };
      return direct ? { absent: false, fits: () => true, values: 'any', rule: 'a request that uses no VPC endpoint has a source address' } : null;
    default:
      return null;
  }
}

/**
 * Why a key cannot be in this request as it is said to be, or null. A
 * declaration gives one state and a domain gives several: each has to be
 * possible. One that is not could be the only one that is allowed, or the
 * only one that is denied, and the outcome would seem to depend on the key.
 * `none` is the key being absent or without values, `values` are those that it
 * has at one time, and `list` that they are given as a list.
 */
export function contradiction(key: string, said: { readonly none: boolean; readonly values: readonly string[]; readonly list: boolean; readonly domain?: true }, resolution: PolicyResolution, spec: RequestSpec): string | null {
  if (said.list && holdsOne(key.toLowerCase())) return `${key} has one value, and not a list`;
  if (key.toLowerCase() === CONTEXT_LIST && resolution.registryEntry?.key === true) {
    const { there, missing } = contextNames(spec);
    const values = said.values.map((v) => v.toLowerCase());
    return [...there].every((name) => values.includes(name)) && !values.some((v) => missing.has(v)) ? null : 'the request says of a key of the encryption context what this list does not';
  }
  return boundsOf(key.toLowerCase(), resolution, spec, said.domain).find((b) => (said.none && !b.absent) || !said.values.every((v) => b.fits(v)))?.rule ?? null;
}

/**
 * What is known of a key that is said to vary, without its values: nothing,
 * that it is always there, or more than that. In the last case some of the
 * states it would be split over cannot occur, and it is not one that decides.
 * `compared`: the texts that the policies compare it with. One that no request
 * has would be a state of its own, and so would "none of these" when they are
 * all that there are. `asList`: the policies compare it as a list, and a key
 * with one value has no such states.
 */
export function varying(key: string, resolution: PolicyResolution, spec: RequestSpec, compared: readonly string[], asList: boolean): 'open' | 'present' | 'limited' {
  if (asList && holdsOne(key.toLowerCase())) return 'limited';
  if (key.toLowerCase() === CONTEXT_LIST && resolution.registryEntry?.key === true) {
    const { there, missing } = contextNames(spec);
    if (there.size + missing.size > 0) return 'limited';
  }
  const bounds = boundsOf(key.toLowerCase(), resolution, spec);
  if (bounds.some((b) => b.values === undefined || (b.values === 'form' && (!compared.every(b.met ?? b.fits) || new Set(compared).size >= (b.count ?? Infinity))))) return 'limited';
  return bounds.every((b) => b.absent) ? 'open' : 'present';
}

function sameValue(a: DeclaredContextEntry['value'], b: ContextEntry['value']): boolean {
  if (a.state === 'known-absent') return b.state === 'known-absent';
  if (b.state !== 'present') return false;
  const left = Array.isArray(a.value) ? [...a.value].sort() : [a.value];
  const right = Array.isArray(b.value) ? [...b.value].sort() : [b.value];
  return left.length === right.length && left.every((v, i) => v === right[i]);
}

/** What the way out of the subnet settles does not vary: a declaration that says so is about another request. */
function restsOnSubnet({ justification }: ContextEntry, network: RequestSpec['network']): boolean {
  return network.state === 'from-vpc-subnet' && (justification.kind === 'evidence' || justification.kind === 'known-absent') && justification.refs[0] === `assumption:${network.assumptionId}`;
}

const unknownEntry = (key: string, reason: string): ContextEntry => ({
  key,
  value: { state: 'unknown-presence' },
  classification: 'U',
  justification: { kind: 'blocker', reason: reason.slice(0, EVALUATION_LIMITS.maxMessageLength) },
});

/** A known absence from a documented key-applicability rule (M2b-R2). */
const absentByRule = (key: string, a: Extract<KeyApplicability, { kind: 'absent' }>): ContextEntry => ({
  key,
  value: { state: 'known-absent' },
  classification: 'D',
  justification: { kind: 'known-absent', refs: [`key-applicability:${a.ruleId}`, ...a.citations.map((c) => `doc:${c.source}`)].slice(0, 64), rule: `key applicability ${a.ruleId}`.slice(0, 128) },
});

interface DeclarationScope {
  readonly registryEntry: string | null;
  readonly action: string;
}

function fromDeclaration(d: DeclaredContextEntry, scope: DeclarationScope, blockers: EvaluationBlocker[]): ContextEntry {
  const j = d.justification;
  const applicability = keyApplicability(d.key, scope.registryEntry, scope.action);
  if (applicability.kind === 'absent' && d.value.state === 'present') {
    blockers.push({ code: 'context-inconsistent-with-key-applicability', message: `${d.key} is declared present, but ${applicability.rule}`.slice(0, EVALUATION_LIMITS.maxMessageLength), evidence: [`key-applicability:${applicability.ruleId}`] });
    return unknownEntry(d.key, 'declaration contradicts a documented key-applicability rule');
  }
  switch (j.kind) {
    case 'declared-assumption':
      return { key: d.key, value: d.value, classification: 'D', justification: j };
    case 'attacker-choice': {
      // M2b-R3: only a catalogued choice with a value in its documented domain is A.
      const rule = attackerChoiceRule(d.key, scope.registryEntry, scope.action);
      if (rule === null) return unknownEntry(d.key, `declared attacker choice ${j.variable} for ${d.key} is not admitted by a catalog rule for ${scope.action}: not A, not V`);
      if (d.value.state !== 'present' || !inChoiceDomain(rule, d.value.value)) return unknownEntry(d.key, `declared value for ${d.key} is outside the documented domain of rule ${rule.ruleId}`);
      return { key: d.key, value: d.value, classification: 'A', justification: { kind: 'attacker-choice', variable: j.variable, rule: rule.ruleId } };
    }
    case 'environment':
      return { key: d.key, value: d.value, classification: 'V', justification: j };
  }
}

export function buildRequestContext(input: ContextInput): BuiltContext {
  const blockers: EvaluationBlocker[] = [];
  const referenced = referencedConditionKeys(input.documents.values());
  const derived = derivedKeys(input.resolution, input.spec.network);
  const scope: DeclarationScope = { registryEntry: input.resolution.registryEntry?.entryId ?? null, action: input.spec.action };
  const entries = new Map<string, ContextEntry>();
  const declaredSeen = new Set<string>();
  for (const declaration of input.spec.declaredContext) {
    const lower = declaration.key.toLowerCase();
    if (declaredSeen.has(lower)) {
      blockers.push({ code: 'context-declared-twice', message: `context key declared twice: ${declaration.key}`.slice(0, EVALUATION_LIMITS.maxMessageLength), evidence: [] });
      entries.set(lower, { key: declaration.key, value: { state: 'unknown-presence' }, classification: 'U', justification: { kind: 'blocker', reason: 'declared twice' } });
      continue;
    }
    declaredSeen.add(lower);
    const evidenced = derived.get(lower);
    if (evidenced !== undefined && evidenced.classification === 'D') {
      if (!sameValue(declaration.value, evidenced.value) || (declaration.justification.kind === 'environment' && restsOnSubnet(evidenced, input.spec.network))) {
        blockers.push({
          code: 'context-inconsistent-with-evidence',
          message: `declared ${declaration.key} contradicts the evidence (${JSON.stringify(evidenced.value)})`.slice(0, EVALUATION_LIMITS.maxMessageLength),
          evidence: evidenced.justification.kind === 'evidence' || evidenced.justification.kind === 'known-absent' ? evidenced.justification.refs.slice(0, 64) : [],
        });
        entries.set(lower, { key: declaration.key, value: { state: 'unknown-presence' }, classification: 'U', justification: { kind: 'blocker', reason: 'declaration contradicts the evidence' } });
      } else {
        entries.set(lower, { ...evidenced, key: declaration.key });
      }
      continue;
    }
    const { value } = declaration;
    const values = value.state === 'present' ? [value.value].flat() : [];
    // An environmental variable is no claim about its value.
    const against = declaration.justification.kind === 'environment' ? null : contradiction(lower, { none: values.length === 0, values, list: value.state === 'present' && Array.isArray(value.value) }, input.resolution, input.spec);
    if (against !== null) {
      blockers.push({ code: 'context-inconsistent-with-evidence', message: `declared ${declaration.key} contradicts the request: ${against}`.slice(0, EVALUATION_LIMITS.maxMessageLength), evidence: input.resolution.principalEvidence.slice(0, 64) });
      entries.set(lower, unknownEntry(declaration.key, `declaration contradicts the request: ${against}`));
      continue;
    }
    entries.set(lower, fromDeclaration(declaration, scope, blockers));
  }
  for (const [lower, original] of referenced) {
    if (entries.has(lower)) continue;
    const d = derived.get(lower);
    if (d !== undefined) {
      entries.set(lower, { ...d, key: original });
      continue;
    }
    // M2b-R2: absence only from a documented applicability rule, never from the key's prefix.
    const applicability = keyApplicability(original, scope.registryEntry, scope.action);
    if (applicability.kind === 'absent') {
      entries.set(lower, absentByRule(original, applicability));
      continue;
    }
    entries.set(
      lower,
      unknownEntry(
        original,
        NETWORK_KEYS.has(lower)
          ? 'network key without a declared assumption (FR41)'
          : applicability.kind === 'global'
            ? 'no evidence or declaration for this key'
            : `no evidence or declaration for this key; ${applicability.rule}`,
      ),
    );
  }
  // The key of a tag may hold a space or a letter outside ASCII, or be very long: such a name has no place in the context, and nothing is said of the rest.
  const formless = [...entries.values()].filter((e) => !ContextKey.safeParse(e.key).success).length;
  if (formless > 0) {
    blockers.push({ code: 'context-key-form', message: `${String(formless)} condition keys are empty, too long or not printable ASCII without spaces`, evidence: [] });
    return { context: { entries: [] }, blockers, referencedKeys: new Set(referenced.keys()) };
  }
  const list = [...entries.values()].sort((a, b) => (a.key.toLowerCase() < b.key.toLowerCase() ? -1 : a.key.toLowerCase() > b.key.toLowerCase() ? 1 : 0));
  if (list.length > EVALUATION_LIMITS.maxContextEntries) {
    blockers.push({ code: 'context-bound', message: `${String(list.length)} context keys exceed the bound`, evidence: [] });
    return { context: { entries: [] }, blockers, referencedKeys: new Set(referenced.keys()) };
  }
  return { context: { entries: list }, blockers, referencedKeys: new Set(referenced.keys()) };
}
