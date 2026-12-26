// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Independent reconstruction for the M3 AssumeRole fragment (MC4). From the
 * validation specification and the snapshot alone, without the validation
 * resolver, context builder or engine:
 *
 * - the initial state s0 (declared session checked against evidence);
 * - the request specification of step 1;
 * - the applicable policy set: identity and permissions boundary (for a path
 *   inline policies and evidenced absence only, for one request the managed
 *   policies too), the
 *   target role's trust policy, the SCPs of the caller account and the
 *   customer RCPs of the target account along their organisation paths
 *   (the AWS managed RCPFullAWSAccess is recognised by provenance and
 *   content and left to the evaluator);
 * - the concrete context for the keys the documents reference, from a fixed
 *   list of supported keys;
 * - the verifier's own Strict evaluator call.
 *
 * Whatever cannot be established is reported as such; it is never filled in.
 */
import {
  EVALUATOR_CALL_SCHEMA,
  PATH_STATE_SCHEMA,
  REQUEST_SPEC_SCHEMA,
  type EvaluatorCall,
  type PathState,
  type RequestSpec,
  type ScopedIdentity,
  type SessionDescriptor,
  type ValidationSpec,
} from '../domain/index.js';
import { ARTEFACT_JSON_LIMITS, type CanonicalRef } from '../domain/index.js';
import { decodeJson } from '../foundation/index.js';
import { checkSessionWindow, sessionArnOf } from '../transitions/index.js';
import type { EvidenceView, OrgLevel } from './evidence-view.js';
import { digestOf, matchesRef } from './structure.js';

export const accountOf = (arn: string): string => arn.split(':')[4] ?? '';
const sorted = (items: Iterable<string>): string[] => [...new Set(items)].sort();

// ---------------------------------------------------------------------------
// Initial state

export type Reconstructed<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly reason: string };
const no = <T>(reason: string): Reconstructed<T> => ({ ok: false, reason });

export function initialState(ev: EvidenceView, spec: ValidationSpec, snapshotRef: CanonicalRef): Reconstructed<{ state: PathState; actor: SessionDescriptor; role: ScopedIdentity }> {
  const s = spec.initialState.session;
  const partition = ev.snapshot.scope.partition;
  if (sessionArnOf(partition, accountOf(s.roleArn), s.roleArn, s.sessionName) !== s.sessionArn) return no('the session ARN is not the declared session of the declared role');
  const session = ev.current('session', s.sessionArn);
  if (session === null) return no('the declared session is not current in the evidence');
  if (ev.text(session.identityId, 'sts.roleArn') !== s.roleArn || ev.text(session.identityId, 'sts.sessionName') !== s.sessionName) return no('the session evidence names another role or session name');
  const times = session.evidence.map((o) => ev.observedAt(o));
  if (times.length === 0 || !times.every((t) => t !== null && t >= s.issuedAt && t < s.expiresAt && t <= ev.snapshot.analysisAsOf)) return no('a session observation lies outside the declared window or after the analysis time');
  if (checkSessionWindow(s, ev.snapshot.analysisAsOf).status !== 'satisfied') return no('the declared window is not bounded around the analysis time');
  const role = ev.current('principal', s.roleArn);
  if (role === null || role.uniqueId !== s.roleUniqueId || role.lifecycle !== 'observed') return no('the declared role incarnation is not the current one');
  const actor: SessionDescriptor = {
    sessionRef: 'S0',
    kind: 'role-session',
    principalArn: s.sessionArn,
    roleArn: s.roleArn,
    accountId: accountOf(s.roleArn),
    roleIdentity: role.identityId,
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
      evidence: sorted([...session.evidence, ...role.evidence]).slice(0, 64),
    },
  };
  const assumptions = [spec.initialState.possession.assumptionId, s.attributesAssumption];
  if (spec.transition.network.state === 'not-via-vpc-endpoint') assumptions.push(spec.transition.network.assumptionId);
  const state: PathState = { schema: PATH_STATE_SCHEMA, stateId: 's0', step: 0, snapshot: snapshotRef, analysisAsOf: ev.snapshot.analysisAsOf, sessions: [actor], assumptions: sorted(assumptions) };
  return { ok: true, value: { state, actor, role } };
}

/** The request of step 1 exactly as the fixed request and the declarations define it. */
export function requestSpecOf(spec: ValidationSpec, sessionName: string): RequestSpec {
  const target = spec.transition.request.roleArn;
  return {
    schema: REQUEST_SPEC_SCHEMA,
    requestId: `${spec.specId}.step-1`.slice(0, 128),
    principalArn: spec.initialState.session.sessionArn,
    action: 'sts:AssumeRole',
    resourceArn: target,
    resourceAccountId: accountOf(target),
    sessionPolicy: { state: 'none', assumptionId: spec.initialState.session.attributesAssumption },
    network: spec.transition.network,
    declaredContext: [{ key: 'sts:RoleSessionName', value: { state: 'present', value: sessionName }, justification: { kind: 'attacker-choice', variable: 'role-session-name' } }],
  };
}

// ---------------------------------------------------------------------------
// Policy set

export type PolicyClassV = 'identity' | 'identity-group' | 'permissions-boundary' | 'trust' | 'resource' | 'scp' | 'rcp' | 'vpc-endpoint';

export interface VPolicy {
  readonly policyClass: PolicyClassV;
  readonly level: { readonly index: number; readonly target: string } | null;
  readonly name: string;
  /** What a claim calls it, by its place in the evidence; for a policy of a group without the number before it. */
  readonly entry: string;
  readonly document: unknown;
  readonly sha256: string;
  /** The ARN of a managed policy of the caller. */
  readonly policyArn?: string;
}

/** The classes of policies that never grant: each of them can only deny, or limit what others grant. */
export type LimitingClass = 'permissions-boundary' | 'session' | 'scp' | 'rcp' | 'vpc-endpoint';

export interface PolicySet {
  readonly policies: readonly VPolicy[];
  /** Organisation levels (root first) of the applicable SCP class, including levels without policies. */
  readonly scpLevels: readonly OrgLevel[];
  readonly rcpLevels: readonly OrgLevel[];
  /** The limiting classes that are not established, with the reason; none of their policies is in the set. */
  readonly unsettled: ReadonlyMap<LimitingClass, string>;
}

/** RCPFullAWSAccess as documented by AWS (ORG-RCP); recognised only together with AWS managed provenance. */
export const RCP_FULL_AWS_ACCESS_DOCUMENT = Object.freeze({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' }] });
export const RCP_FULL_AWS_ACCESS_SHA256 = digestOf(RCP_FULL_AWS_ACCESS_DOCUMENT);

type Reader = (ref: CanonicalRef) => Promise<Uint8Array | null>;

async function load(read: Reader, ref: CanonicalRef): Promise<unknown> {
  const bytes = await read(ref);
  if (bytes === null || !matchesRef(bytes, ref)) return undefined;
  const decoded = decodeJson(bytes, ARTEFACT_JSON_LIMITS);
  return decoded.ok ? decoded.value : undefined;
}

type Collected = { ok: true; policies: VPolicy[] } | { ok: false; reason: string };

/**
 * Whether the managed policies attached to the caller, and its boundary, are
 * read. The verification of a path does not read them: its policy set stays
 * what it was specified for, and one of them stops it.
 */
export type AttachedPolicies = 'read' | 'not-read';

/** The document of the default version of a managed policy, as the snapshot states both: observations that disagree about either are a conflict there. */
async function managedDocument(ev: EvidenceView, read: Reader, policyArn: string): Promise<{ ok: true; document: unknown; sha256: string } | { ok: false; reason: string }> {
  const fail = (what: string): { ok: false; reason: string } => ({ ok: false, reason: `managed policy ${policyArn}: ${what}` });
  const policy = ev.current('managed-policy', policyArn);
  if (policy === null) return fail('not one current policy');
  const version = ev.text(policy.identityId, 'iam.defaultVersionId');
  if (version === null || !/^v[1-9][0-9]{0,4}$/u.test(version)) return fail('its default version is not established');
  const digest = ev.text(policy.identityId, 'policy.document');
  if (digest?.startsWith('sha256:') !== true) return fail('its document is not established');
  const ref = ev.acceptedDocument(digest.slice('sha256:'.length), policy.evidence);
  if (ref === null) return fail('its document is not an accepted one');
  const document = await load(read, ref);
  return document === undefined ? fail('its document is not readable') : { ok: true, document, sha256: ref.sha256 };
}

async function identityPolicies(ev: EvidenceView, read: Reader, owner: ScopedIdentity, attached: AttachedPolicies): Promise<Collected> {
  const out: VPolicy[] = [];
  for (const slotClass of ['identity-inline', 'identity-managed-attachment'] as const) {
    if (!ev.listingComplete(owner.identityId, slotClass)) return { ok: false, reason: `${slotClass} listing of the caller role not currently complete` };
    const slots = ev.slots(owner.identityId, slotClass);
    for (const item of ev.listingItems(owner.identityId, slotClass)) {
      if (!slots.some((s) => JSON.stringify(s.slotKey) === JSON.stringify(item))) return { ok: false, reason: `${slotClass} listing item without a slot` };
    }
    for (const slot of slots) {
      const status = ev.slotStatus(slot);
      if (status === 'known-absent') continue;
      if (slotClass === 'identity-managed-attachment') {
        if (attached === 'not-read') return { ok: false, reason: 'managed policy attachments are outside the M3 verifier seed' };
        const { slotKey, content } = slot;
        if (slotKey.by !== 'policy-arn' || (status !== 'present' && status !== 'present-content-unknown')) return { ok: false, reason: `managed policy attachment not currently established (${status})` };
        if (content.state === 'attached-policy' && (content.target.by !== 'policy-arn' || content.target.policyArn !== slotKey.policyArn)) return { ok: false, reason: 'a managed policy attachment names two policies' };
        const managed = await managedDocument(ev, read, slotKey.policyArn);
        if (!managed.ok) return managed;
        out.push({ policyClass: 'identity', level: null, name: `v:identity:${String(out.length)}`, entry: `identity:managed:${slotKey.policyArn}`, document: managed.document, sha256: managed.sha256, policyArn: slotKey.policyArn });
        continue;
      }
      if (status !== 'present' || slot.content.state !== 'document' || slot.content.document.state !== 'accepted') return { ok: false, reason: `inline policy slot not currently present with an accepted document (${status})` };
      const document = await load(read, slot.content.document.canonical);
      if (document === undefined) return { ok: false, reason: 'inline policy document not readable' };
      out.push({ policyClass: 'identity', level: null, name: `v:identity:${String(out.length)}`, entry: `identity:inline:${slot.slotKey.by === 'name' ? slot.slotKey.name : slot.slotId}`.slice(0, 256), document, sha256: slot.content.document.canonical.sha256 });
    }
  }
  return { ok: true, policies: out };
}

async function boundary(ev: EvidenceView, read: Reader, owner: ScopedIdentity, attached: AttachedPolicies): Promise<Collected> {
  const slots = ev.slots(owner.identityId, 'permissions-boundary');
  const only = slots[0];
  if (slots.length !== 1 || only === undefined) return { ok: false, reason: 'permissions boundary of the caller not evidenced' };
  const status = ev.slotStatus(only);
  if (status === 'known-absent') return { ok: true, policies: [] };
  if (attached === 'not-read') return { ok: false, reason: 'a permissions boundary that is set is outside the M3 verifier seed' };
  if (status !== 'present' || only.content.state !== 'attached-policy' || only.content.target.by !== 'policy-arn') return { ok: false, reason: `permissions boundary of the caller not currently established (${status})` };
  const managed = await managedDocument(ev, read, only.content.target.policyArn);
  if (!managed.ok) return managed;
  return { ok: true, policies: [{ policyClass: 'permissions-boundary', level: null, name: 'v:boundary', entry: `boundary:${only.content.target.policyArn}`, document: managed.document, sha256: managed.sha256, policyArn: only.content.target.policyArn }] };
}

/** The account of an IAM or STS ARN, its type and the name in it: the last part, or for a session the name of its role. */
function nameIn(arn: string): { readonly account: string; readonly type: string; readonly name: string } | null {
  const [, , , , account = '', resource = ''] = arn.split(':');
  const parts = resource.split('/');
  const session = parts[0] === 'assumed-role';
  const name = session ? parts[1] : parts.at(-1);
  return parts.length < 2 || name === undefined ? null : { account, type: session ? 'role' : (parts[0] ?? ''), name };
}

/**
 * Why an entry under `AWS` may be the caller in a form the evaluator takes for
 * somebody else, or null. Everyone, an account and the ARN of the caller are
 * read as they stand. A unique id is never matched: it is somebody else's only
 * when the evidence has another id for the caller. An ARN with the name of the
 * caller and another path or other capitals is nobody else's: a name is unique
 * in its account whatever they are. One session of the role may be the caller
 * when the name of its own session is not known (`unnamed`).
 */
function mistaken(entry: unknown, caller: ScopedIdentity, unnamed: boolean): string | null {
  if (typeof entry !== 'string') return 'names a principal in a form that is not read';
  if (entry === '*' || /^[0-9]{12}$/u.test(entry)) return null;
  if (!entry.startsWith('arn:')) return caller.uniqueId !== 'unknown' && caller.uniqueId !== entry ? null : 'names a principal by a unique id that is, or may be, the one of the caller';
  const [own, other] = [nameIn(caller.arn ?? ''), nameIn(entry)];
  if (own === null || other === null || own.account !== other.account || own.type !== other.type || own.name.toLowerCase() !== other.name.toLowerCase()) return null;
  // As it is written: the role or the user itself, or a session of the role, whose ARN has no path.
  return entry === caller.arn || (entry.includes(':assumed-role/') && own.name === other.name && !unnamed) ? null : 'names a principal with the name of the caller and not its ARN';
}

async function trust(ev: EvidenceView, read: Reader, target: ScopedIdentity, caller: ScopedIdentity, unnamed: boolean): Promise<Collected> {
  const slots = ev.slots(target.identityId, 'trust-policy');
  const only = slots[0];
  if (slots.length !== 1 || only === undefined) return { ok: false, reason: 'trust policy of the target role not evidenced' };
  if (ev.slotStatus(only) !== 'present' || only.content.state !== 'document' || only.content.document.state !== 'accepted') return { ok: false, reason: 'trust policy not currently present with an accepted document' };
  const document = await load(read, only.content.document.canonical);
  if (document === undefined) return { ok: false, reason: 'trust policy document not readable' };
  // A trust policy cannot use NotPrincipal (IAM-NOTPRIN): what one does with it is not documented. Read here, not left to the grammar both sides share.
  const body = typeof document === 'object' && document !== null ? (document as Record<string, unknown>)['Statement'] : undefined;
  if ((Array.isArray(body) ? body : [body]).some((s: unknown) => typeof s === 'object' && s !== null && Object.hasOwn(s, 'NotPrincipal'))) return { ok: false, reason: 'the trust policy uses NotPrincipal' };
  for (const s of (Array.isArray(body) ? body : [body]) as unknown[]) {
    const principal = typeof s === 'object' && s !== null ? (s as Record<string, unknown>)['Principal'] : undefined;
    const aws = typeof principal === 'object' && principal !== null ? (principal as Record<string, unknown>)['AWS'] : undefined;
    const why = aws === undefined ? [] : (Array.isArray(aws) ? (aws as unknown[]) : [aws]).flatMap((e) => mistaken(e, caller, unnamed) ?? []);
    if (why[0] !== undefined) return { ok: false, reason: `the trust policy ${why[0]}` };
  }
  return { ok: true, policies: [{ policyClass: 'trust', level: null, name: 'v:trust', entry: 'trust', document, sha256: only.content.document.canonical.sha256 }] };
}

interface Membership {
  readonly account: ScopedIdentity | null;
  readonly role: 'member' | 'management' | 'standalone' | 'unknown';
  readonly organizationId: string | null;
}

export function membership(ev: EvidenceView, accountId: string): Membership {
  const account = ev.current('account', accountId);
  if (account === null) return { account: null, role: 'unknown', organizationId: null };
  const role = ev.text(account.identityId, 'org.accountRole');
  if (role === 'standalone') return { account, role: 'standalone', organizationId: null };
  if (role !== 'member' && role !== 'management') return { account, role: 'unknown', organizationId: null };
  return { account, role, organizationId: ev.text(account.identityId, 'org.organizationId') };
}

type OrgCollected = { ok: true; policies: VPolicy[]; levels: OrgLevel[] } | { ok: false; reason: string };

async function orgPolicies(ev: EvidenceView, read: Reader, accountId: string, kind: 'scp' | 'rcp'): Promise<OrgCollected> {
  const type = kind === 'scp' ? 'SERVICE_CONTROL_POLICY' : 'RESOURCE_CONTROL_POLICY';
  const m = membership(ev, accountId);
  if (m.role === 'standalone') return { ok: true, policies: [], levels: [] };
  if (m.role === 'unknown' || m.account === null || m.organizationId === null) return { ok: false, reason: `organisation membership of ${accountId} not established` };
  const org = ev.current('organization', m.organizationId);
  if (org === null) return { ok: false, reason: `organisation ${m.organizationId} not current` };
  // ORG-SCP / ORG-RCP: these policies do not affect the management account.
  const management = ev.text(org.identityId, 'org.managementAccountId');
  if (management === null) return { ok: false, reason: 'management account not evidenced' };
  if (management === accountId) return { ok: true, policies: [], levels: [] };
  const enabled = ev.text(org.identityId, `org.policyType.${type}`);
  if (enabled === null) return { ok: false, reason: `${type} enablement not evidenced` };
  if (enabled !== 'ENABLED') return { ok: true, policies: [], levels: [] };
  const levels = ev.orgPath(m.account, m.organizationId);
  if (levels === null) return { ok: false, reason: `organisation path of ${accountId} not established` };
  const slotClass = kind === 'scp' ? 'scp-attachment' : 'rcp-attachment';
  const out: VPolicy[] = [];
  for (const level of levels) {
    if (!ev.listingComplete(level.owner, slotClass)) return { ok: false, reason: `${slotClass} listing of ${level.target} not currently complete` };
    for (const slot of ev.slots(level.owner, slotClass)) {
      const status = ev.slotStatus(slot);
      if (status === 'known-absent') continue;
      if (slot.slotKey.by !== 'org-policy-id' || (status !== 'present' && status !== 'present-content-unknown')) return { ok: false, reason: `${slotClass} slot of ${level.target} not currently established` };
      const policy = ev.current('org-policy', slot.slotKey.policyId);
      if (policy === null || ev.text(policy.identityId, 'org.policyType') !== type) return { ok: false, reason: `${slot.slotKey.policyId}: policy or its type not established` };
      const digest = ev.text(policy.identityId, 'policy.document');
      const ref = digest?.startsWith('sha256:') === true ? ev.acceptedDocument(digest.slice('sha256:'.length), policy.evidence) : null;
      if (ref === null) return { ok: false, reason: `${slot.slotKey.policyId}: document not established` };
      const document = await load(read, ref);
      if (document === undefined) return { ok: false, reason: `${slot.slotKey.policyId}: document not readable` };
      if (kind === 'rcp') {
        const awsManaged = ev.value(policy.identityId, 'org.awsManaged');
        if (awsManaged.state !== 'present' || typeof awsManaged.value !== 'boolean') return { ok: false, reason: `${slot.slotKey.policyId}: AWS managed provenance not established` };
        if (awsManaged.value) {
          if (ref.sha256 !== RCP_FULL_AWS_ACCESS_SHA256) return { ok: false, reason: `${slot.slotKey.policyId}: AWS managed RCP with unexpected content` };
          continue; // P4: the evaluator supplies RCPFullAWSAccess itself.
        }
      }
      out.push({ policyClass: kind, level: { index: level.index, target: level.target }, name: `v:${kind}:${String(level.index)}:${String(out.length)}`, entry: `${kind}:${String(level.index)}:${slot.slotKey.policyId}`, document, sha256: ref.sha256 });
    }
  }
  return { ok: true, policies: out, levels };
}

export async function policySet(ev: EvidenceView, read: Reader, caller: ScopedIdentity, target: ScopedIdentity | null, callerAccount: string, targetAccount: string, attached: AttachedPolicies, takesPart: { readonly trust: boolean; readonly rcp: boolean; readonly resource?: 'bucket' | 'key' | null; readonly unnamed?: boolean; readonly unsettled?: boolean } = { trust: true, rcp: true }): Promise<Reconstructed<PolicySet>> {
  // Who asks for it can go on without a class that only denies or limits, and has to say which ones these are.
  const unsettled = new Map<LimitingClass, string>();
  const without = (policyClass: LimitingClass, reason: string): boolean => takesPart.unsettled === true && unsettled.set(policyClass, reason).size > 0;
  const identity = await identityPolicies(ev, read, caller, attached);
  if (!identity.ok) return no(identity.reason);
  const pb = await boundary(ev, read, caller, attached);
  if (!pb.ok && !without('permissions-boundary', pb.reason)) return no(pb.reason);
  const kind = takesPart.resource ?? null;
  if ((takesPart.trust || kind !== null) && target === null) return no('the role, the bucket or the key has no identity in the evidence');
  const unnamed = takesPart.unnamed === true;
  const t = target === null ? { ok: true as const, policies: [] } : takesPart.trust ? await trust(ev, read, target, caller, unnamed) : kind !== null ? await resourcePolicy(ev, read, target, caller, unnamed, kind) : { ok: true as const, policies: [] };
  if (!t.ok) return no(t.reason);
  const scp = await orgPolicies(ev, read, callerAccount, 'scp');
  if (!scp.ok && !without('scp', scp.reason)) return no(scp.reason);
  const rcp = takesPart.rcp ? await orgPolicies(ev, read, targetAccount, 'rcp') : { ok: true as const, policies: [], levels: [] };
  if (!rcp.ok && !without('rcp', rcp.reason)) return no(rcp.reason);
  const of = (c: Collected | OrgCollected): readonly VPolicy[] => (c.ok ? c.policies : []);
  return { ok: true, value: { policies: [...identity.policies, ...of(pb), ...t.policies, ...of(scp), ...of(rcp)], scpLevels: scp.ok ? scp.levels : [], rcpLevels: rcp.ok ? rcp.levels : [], unsettled } };
}

/**
 * The policy of a bucket or of a key. A bucket can have none, and a key always
 * has one. A statement that names its
 * principal by exclusion, or by something other than an AWS principal or a
 * service, is not read: who it is about is not established here.
 */
async function resourcePolicy(ev: EvidenceView, read: Reader, resource: ScopedIdentity, caller: ScopedIdentity, unnamed: boolean, kind: 'bucket' | 'key'): Promise<Collected> {
  const [slot, ...others] = ev.slots(resource.identityId, 'resource-policy');
  if (slot === undefined || others.length > 0) return { ok: false, reason: `the policy of the ${kind} is not evidenced` };
  const status = ev.slotStatus(slot);
  if (status === 'known-absent' && kind === 'bucket') return { ok: true, policies: [] };
  if (status !== 'present' || slot.content.state !== 'document' || slot.content.document.state !== 'accepted') return { ok: false, reason: `the policy of the ${kind} is not established` };
  const { canonical } = slot.content.document;
  const document = await load(read, canonical);
  const body = typeof document === 'object' && document !== null ? (document as Record<string, unknown>)['Statement'] : undefined;
  for (const s of (Array.isArray(body) ? body : [body]) as unknown[]) {
    const principal: unknown = typeof s === 'object' && s !== null ? (s as Record<string, unknown>)['Principal'] : undefined;
    if (principal === '*') continue;
    if (typeof principal !== 'object' || principal === null || Object.keys(principal).some((k) => k !== 'AWS' && k !== 'Service')) return { ok: false, reason: `a statement of the policy of the ${kind} names nobody that is read` };
    const why = [(principal as Record<string, unknown>)['AWS'] ?? []].flat().map((e) => mistaken(e, caller, unnamed)).find((w) => w !== null);
    if (why != null) return { ok: false, reason: `the policy of the ${kind} ${why}` };
  }
  return { ok: true, policies: [{ policyClass: 'resource', level: null, name: 'v:resource', entry: 'resource', document, sha256: canonical.sha256 }] };
}

/**
 * Whether a text of a policy that names an action can mean `sts:AssumeRole`.
 * Only the last run is ever tried again, one character further on, so the work
 * is at most the length of the text times that of the name.
 */
function meansAssuming(named: unknown): boolean {
  if (typeof named !== 'string') return true;
  const [text, name] = [named.toLowerCase(), 'sts:assumerole'];
  let [i, at, run, from] = [0, 0, -1, 0];
  while (at < name.length) {
    if (text[i] === '*') {
      [run, from] = [i, at];
      i += 1;
    } else if (text[i] === '?' || text[i] === name[at]) {
      i += 1;
      at += 1;
    } else if (run >= 0) {
      from += 1;
      [i, at] = [run + 1, from];
    } else return false;
  }
  return !/[^*]/u.test(text.slice(i));
}

/**
 * Whether Amazon EC2 can open a session of the role for an instance: the trust
 * policy has an Allow for the service that no condition narrows and no Deny
 * that may be about it, and the account has no resource control policy of its
 * own. The reason when this is not established. No SCP is asked for: they are
 * about the principals of an account, and the service is none.
 */
export async function serviceOpensSession(ev: EvidenceView, read: Reader, role: ScopedIdentity, accountId: string): Promise<string | null> {
  const [slot, ...others] = ev.slots(role.identityId, 'trust-policy');
  if (slot === undefined || others.length > 0 || ev.slotStatus(slot) !== 'present' || slot.content.state !== 'document' || slot.content.document.state !== 'accepted') return 'the trust policy of the role is not established';
  const document = await load(read, slot.content.document.canonical);
  const rcp = await orgPolicies(ev, read, accountId, 'rcp');
  if (!rcp.ok) return rcp.reason;
  if (rcp.policies.length > 0) return 'the account has a resource control policy of its own';
  const body = typeof document === 'object' && document !== null ? (document as Record<string, unknown>)['Statement'] : undefined;
  let allowed = false;
  for (const s of (Array.isArray(body) ? body : [body]) as unknown[]) {
    if (typeof s !== 'object' || s === null) return 'the trust policy cannot be read';
    const has = new Map<string, unknown>(Object.entries(s));
    const by = has.get('Principal');
    const service = typeof by === 'object' && by !== null && !Array.isArray(by) ? [(by as Record<string, unknown>)['Service'] ?? []].flat() : null;
    const actions = has.has('Action') ? [has.get('Action')].flat() : null;
    if (has.get('Effect') === 'Allow') {
      const narrowed = [...has.keys()].some((k) => k !== 'Sid' && k !== 'Effect' && k !== 'Principal' && k !== 'Action');
      if (!narrowed && service?.includes('ec2.amazonaws.com') === true && actions?.some((a) => typeof a === 'string' && meansAssuming(a)) === true) allowed = true;
      continue;
    }
    // A denial counts unless it is about other calls, or about other principals that it names one by one.
    if (actions !== null && !actions.some(meansAssuming)) continue;
    const named = service === null || has.has('NotPrincipal') ? null : Object.values(by as Record<string, unknown>).flat();
    if (named === null || named.some((p) => typeof p !== 'string' || p === '*' || p.toLowerCase().startsWith('ec2.'))) return 'the trust policy may deny the service';
  }
  return allowed ? null : 'the trust policy has no unconditional Allow for the service';
}

// ---------------------------------------------------------------------------
// Context

/** Condition keys referenced by documents (lower case), scanned by the verifier itself. */
export function referencedKeys(documents: Iterable<unknown>): Set<string> {
  const keys = new Set<string>();
  for (const doc of documents) {
    if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) continue;
    const raw = (doc as Record<string, unknown>)['Statement'];
    for (const st of Array.isArray(raw) ? raw : [raw]) {
      if (typeof st !== 'object' || st === null || Array.isArray(st)) continue;
      const cond = (st as Record<string, unknown>)['Condition'];
      if (typeof cond !== 'object' || cond === null || Array.isArray(cond)) continue;
      for (const block of Object.values(cond as Record<string, unknown>)) {
        if (typeof block !== 'object' || block === null || Array.isArray(block)) continue;
        for (const key of Object.keys(block)) keys.add(key.toLowerCase());
      }
    }
  }
  return keys;
}

export type ContextResult = { readonly ok: true; readonly present: ReadonlyMap<string, string> } | { readonly ok: false; readonly unsupported: readonly string[]; readonly undetermined: readonly string[] };

/**
 * The concrete context: every referenced key plus the declared session name,
 * each determined from evidence or from the fixed request; a key the
 * verifier does not support, or whose value the evidence does not
 * determine, makes the context not established. Known-absent keys are
 * omitted (absent), as in Strict evaluation.
 */
export function contextOf(ev: EvidenceView, spec: ValidationSpec, sessionName: string, documents: Iterable<unknown>): ContextResult {
  const callerAccount = accountOf(spec.initialState.session.roleArn);
  const targetAccount = accountOf(spec.transition.request.roleArn);
  const org = (accountId: string): { state: 'present'; value: string } | { state: 'absent' } | { state: 'unknown' } => {
    const m = membership(ev, accountId);
    if (m.role === 'standalone') return { state: 'absent' };
    if (m.role === 'unknown' || m.organizationId === null) return { state: 'unknown' };
    return { state: 'present', value: m.organizationId };
  };
  const supported = new Map<string, () => { state: 'present'; value: string } | { state: 'absent' } | { state: 'unknown' }>([
    ['aws:principalaccount', () => ({ state: 'present', value: callerAccount })],
    ['aws:principalarn', () => ({ state: 'present', value: spec.initialState.session.roleArn })],
    ['aws:principaltype', () => ({ state: 'present', value: 'AssumedRole' })],
    ['aws:principalisawsservice', () => ({ state: 'present', value: 'false' })],
    ['aws:principalorgid', () => org(callerAccount)],
    ['aws:resourceaccount', () => ({ state: 'present', value: targetAccount })],
    ['aws:resourceorgid', () => org(targetAccount)],
    ['sts:rolesessionname', () => ({ state: 'present', value: sessionName })],
  ]);
  const keys = referencedKeys(documents);
  keys.add('sts:rolesessionname');
  const present = new Map<string, string>();
  const unsupported: string[] = [];
  const undetermined: string[] = [];
  for (const key of [...keys].sort()) {
    const f = supported.get(key);
    if (f === undefined) {
      unsupported.push(key);
      continue;
    }
    const v = f();
    if (v.state === 'unknown') undetermined.push(key);
    else if (v.state === 'present') present.set(key, v.value);
  }
  return unsupported.length > 0 || undetermined.length > 0 ? { ok: false, unsupported, undetermined } : { ok: true, present };
}

// ---------------------------------------------------------------------------
// The verifier's own evaluator call

export function callOf(spec: ValidationSpec, set: PolicySet, context: ReadonlyMap<string, string>): EvaluatorCall {
  const target = spec.transition.request.roleArn;
  const named = (p: VPolicy): { name: string; document: unknown } => ({ name: p.name, document: p.document });
  const of = (c: PolicyClassV): VPolicy[] => set.policies.filter((p) => p.policyClass === c);
  const trustPolicy = of('trust')[0];
  return {
    schema: EVALUATOR_CALL_SCHEMA,
    mode: 'Strict',
    request: {
      principal: spec.initialState.session.sessionArn,
      action: 'sts:AssumeRole',
      resource: target,
      resourceAccount: accountOf(target),
      context: [...context].map(([key, value]) => ({ key, value })),
    },
    policies: {
      identity: of('identity').map(named),
      resource: trustPolicy === undefined ? null : { policyClass: 'trust', policy: named(trustPolicy) },
      permissionsBoundary: of('permissions-boundary').map(named),
      session: null,
      scp: set.scpLevels.map((l) => ({ level: l.target, policies: of('scp').filter((p) => p.level?.index === l.index).map(named) })),
      rcp: set.rcpLevels.map((l) => ({ level: l.target, policies: of('rcp').filter((p) => p.level?.index === l.index).map(named) })).filter((l) => l.policies.length > 0),
      vpcEndpoint: [],
    },
  };
}
