// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M2b.4 normative suite: turns the frozen v0.1 vectors (documented mapping,
 * docs/phase-08/m2b/NORMATIVE_SUITE.md#v01-mapping) and the v0.2
 * organisation-consistent vectors into synthetic worlds and request
 * specifications for the production pipeline. Synthetic only.
 */
import { readFileSync } from 'node:fs';
import { REQUEST_SPEC_SCHEMA, type DeclaredContextEntry } from '../../src/domain/index.js';
import type { Vector, VectorFile, NamedPolicy } from '../conformance/vectors.js';
import { MemoryStore } from '../validation/memory-store.js';
import { MGMT, ORG_ID, P_RCP_FULL, RCP_FULL, ROOT_ID, type AccountSpec, type AttachmentSpec, type Doc, type OrgPolicySpec, type PrincipalSpec, type ResourceSpec, type SessionSpec, type WorldSpec } from '../validation/world.js';

export const V02_FILE = new URL('./vectors/normative-vectors.v0.2.json', import.meta.url);
export const EXPECTATIONS_FILE = new URL('./expectations.v0.2.json', import.meta.url);
/** M2b-R: supplementary vectors and the erratum to the v0.2 expectations, frozen before the M2b-R run. */
export const V03_FILE = new URL('./vectors/normative-vectors.v0.3.json', import.meta.url);
export const ERRATUM_FILE = new URL('./expectations.v0.2.1.json', import.meta.url);

export type Fault = 'timeout' | 'crash' | 'exit' | 'malformed-response' | 'oversize-response';
export type SessionDeclaration = { readonly state: 'unknown' } | { readonly state: 'none' } | { readonly state: 'declared'; readonly document: Doc; readonly storeMissing?: boolean };

export interface CaseRequest {
  readonly principalArn: string;
  readonly action: string;
  readonly resourceArn: string;
  readonly resourceAccountId: string;
  readonly sessionPolicy: SessionDeclaration;
  readonly network: 'unknown' | 'not-via-vpc-endpoint';
  readonly declaredContext: readonly DeclaredContextEntry[];
}

export interface NormativeCase {
  /** `v0.1/<id>`, `v0.2/<id>` or `v0.3/<id>`. */
  readonly key: string;
  readonly world: WorldSpec;
  readonly request: CaseRequest;
  readonly fault?: Fault;
}

// ---------------------------------------------------------------------------
// v0.2 and v0.3: worlds are given declaratively

interface V02Vector {
  readonly id: string;
  readonly kind: string;
  readonly world: WorldSpec & { readonly principals?: readonly (PrincipalSpec | (Omit<PrincipalSpec, 'boundary'> & { readonly boundary: 'unobserved' }))[] };
  readonly request: CaseRequest;
  readonly fault?: Fault;
}

export function v02Cases(): NormativeCase[] {
  return declarativeCases(V02_FILE, 'v0.2');
}

export function v03Cases(): NormativeCase[] {
  return declarativeCases(V03_FILE, 'v0.3');
}

function declarativeCases(url: URL, version: 'v0.2' | 'v0.3'): NormativeCase[] {
  const file = JSON.parse(readFileSync(url, 'utf8')) as { readonly schema: string; readonly vectors: readonly V02Vector[] };
  if (file.schema !== `stratovigil.normative-vectors/${version}`) throw new Error(`unexpected ${version} vector schema`);
  return file.vectors.map((v) => {
    // `boundary: "unobserved"` is the JSON spelling of a slot that was not observed.
    const principals = (v.world.principals ?? []).map((p): PrincipalSpec => {
      if (p.boundary !== 'unobserved') return p;
      return Object.fromEntries(Object.entries(p).filter(([k]) => k !== 'boundary')) as unknown as PrincipalSpec;
    });
    const world: WorldSpec = { ...v.world, principals };
    return { key: `${version}/${v.id}`, world, request: v.request, ...(v.fault === undefined ? {} : { fault: v.fault }) };
  });
}

// ---------------------------------------------------------------------------
// v0.1: the documented mapping

const ACCOUNT = /^[0-9]{12}$/;
const OU_SUFFIXES = 'abcdefghijklmnopqrstuvwxyz';
const docOf = (p: NamedPolicy): Doc => p.documentRaw ?? (p.document as object);
const statementsWithoutSid = (d: unknown): string => {
  const statements = (d as { Statement?: unknown }).Statement;
  if (!Array.isArray(statements)) return '';
  return JSON.stringify(statements.map((s) => Object.fromEntries(Object.entries(s as Record<string, unknown>).filter(([k]) => k !== 'Sid'))));
};
/** Whether a v0.1 RCP entry is the AWS managed RCPFullAWSAccess (name and published content, ignoring Sid). */
function isManagedRcp(p: NamedPolicy): boolean {
  return p.name === 'RCPFullAWSAccess' && p.document !== undefined && statementsWithoutSid(p.document) === statementsWithoutSid(RCP_FULL);
}

interface ParsedPrincipal {
  readonly account: string;
  readonly kind: 'user' | 'session';
  readonly name: string;
  readonly session?: string;
}
function parsePrincipal(arn: string): ParsedPrincipal | null {
  const user = /^arn:aws:iam::([0-9]{12}):user\/(.+)$/.exec(arn);
  if (user?.[1] !== undefined && user[2] !== undefined) return { account: user[1], kind: 'user', name: user[2] };
  const session = /^arn:aws:sts::([0-9]{12}):assumed-role\/([^/]+)\/(.+)$/.exec(arn);
  if (session?.[1] !== undefined && session[2] !== undefined && session[3] !== undefined) return { account: session[1], kind: 'session', name: session[2], session: session[3] };
  return null;
}

const BENIGN_TRUST = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }] };

export function v01Case(v: Vector): NormativeCase {
  const r = v.request;
  const p = v.policies;
  const principal = parsePrincipal(r.principal);
  const isAssumeRole = r.action === 'sts:AssumeRole' && /^arn:aws:iam::[0-9]{12}:role\//.test(r.resource);
  const accountIds = new Set<string>([r.resourceAccount]);
  if (principal !== null) accountIds.add(principal.account);
  const hasOrg = (p.scp?.length ?? 0) > 0 || (p.rcp?.length ?? 0) > 0;

  // Organisation topology (mapping items 1-3).
  const accounts: AccountSpec[] = [];
  const orgPolicies: OrgPolicySpec[] = [];
  const attachments: AttachmentSpec[] = [];
  let org: WorldSpec['org'];
  if (hasOrg) {
    const levelNames: string[] = [];
    for (const l of [...(p.scp ?? []), ...(p.rcp ?? [])]) if (!levelNames.includes(l.level)) levelNames.push(l.level);
    const ouNames = levelNames.filter((l) => l !== ROOT_ID && !ACCOUNT.test(l));
    const ouId = new Map(ouNames.map((n, i) => [n, `ou-root-${(OU_SUFFIXES[i] ?? 'z').repeat(8)}`]));
    const ous = ouNames.map((n, i) => ({ id: ouId.get(n) ?? '', parent: i === 0 ? ROOT_ID : (ouId.get(ouNames[i - 1] ?? '') ?? ROOT_ID) }));
    const lastOu = ous.at(-1)?.id ?? ROOT_ID;
    const target = (level: string): string => (level === ROOT_ID || ACCOUNT.test(level) ? level : (ouId.get(level) ?? level));
    const hasScp = (p.scp?.length ?? 0) > 0;
    const hasRcp = (p.rcp?.length ?? 0) > 0;
    org = { id: ORG_ID, management: MGMT, root: ROOT_ID, scp: hasScp ? 'ENABLED' : 'disabled', rcp: hasRcp ? 'ENABLED' : 'disabled', ous };
    accounts.push({ id: MGMT, membership: 'member' });
    for (const a of accountIds) accounts.push({ id: a, membership: 'member', parent: lastOu });
    const pathTargets = [ROOT_ID, ...ous.map((o) => o.id), ...accountIds];
    if (hasScp) {
      const byTarget = new Map<string, string[]>();
      (p.scp ?? []).forEach((level, li) => {
        level.policies.forEach((policy, pi) => {
          const id = `p-scp_${String(li)}_${String(pi)}_v01`;
          orgPolicies.push({ id, type: 'SERVICE_CONTROL_POLICY', name: policy.name, awsManaged: false, doc: docOf(policy) });
          byTarget.set(target(level.level), [...(byTarget.get(target(level.level)) ?? []), id]);
        });
      });
      for (const t of pathTargets) attachments.push({ target: t, kind: 'scp', policies: byTarget.get(t) ?? [] });
    }
    if (hasRcp) {
      orgPolicies.push({ id: P_RCP_FULL, type: 'RESOURCE_CONTROL_POLICY', name: 'RCPFullAWSAccess', awsManaged: true, doc: RCP_FULL });
      const byTarget = new Map<string, string[]>();
      (p.rcp ?? []).forEach((level, li) => {
        level.policies.forEach((policy, pi) => {
          if (isManagedRcp(policy)) return;
          const id = `p-rcp_${String(li)}_${String(pi)}_v01`;
          orgPolicies.push({ id, type: 'RESOURCE_CONTROL_POLICY', name: policy.name, awsManaged: false, doc: docOf(policy) });
          byTarget.set(target(level.level), [...(byTarget.get(target(level.level)) ?? []), id]);
        });
      });
      // RCPFullAWSAccess is attached at every level (ORG-RCPSYN).
      for (const t of pathTargets) attachments.push({ target: t, kind: 'rcp', policies: [P_RCP_FULL, ...(byTarget.get(t) ?? [])] });
    }
  } else {
    for (const a of accountIds) accounts.push({ id: a, membership: 'not-member' });
  }

  // Principals and sessions (mapping items 4-5).
  const principals: PrincipalSpec[] = [];
  const managedPolicies: { arn: string; doc: Doc }[] = [];
  const sessions: SessionSpec[] = [];
  const inline = Object.fromEntries(p.identity.map((x) => [x.name, docOf(x)]));
  const boundaryPolicy = p.permissionsBoundary?.[0];
  let sessionPolicy: SessionDeclaration = { state: 'unknown' };
  if (principal !== null) {
    let boundary: string | null = null;
    if (boundaryPolicy !== undefined) {
      boundary = `arn:aws:iam::${principal.account}:policy/${boundaryPolicy.name}`;
      managedPolicies.push({ arn: boundary, doc: docOf(boundaryPolicy) });
    }
    if (principal.kind === 'user') {
      principals.push({ arn: r.principal, type: 'user', inline, boundary });
    } else {
      const roleArn = `arn:aws:iam::${principal.account}:role/${principal.name}`;
      principals.push({ arn: roleArn, type: 'role', inline, boundary, trust: BENIGN_TRUST });
      sessions.push({ arn: r.principal, roleArn, sessionName: principal.session ?? '' });
      sessionPolicy = p.session === undefined ? { state: 'none' } : { state: 'declared', document: p.session as object };
    }
  }

  // Resources (mapping item 6).
  const resources: ResourceSpec[] = [];
  const service = r.resource.split(':')[2] ?? '';
  const resourcePolicy = p.resource === undefined ? null : (p.resource as object);
  if (isAssumeRole) {
    principals.push({ arn: r.resource, type: 'role', boundary: null, trust: resourcePolicy ?? BENIGN_TRUST });
  } else if (service === 'sqs') {
    resources.push({ arn: r.resource, type: 'queue', account: r.resourceAccount, policy: resourcePolicy });
  } else if (service === 'kms') {
    resources.push({ arn: r.resource, type: 'key', account: r.resourceAccount, policy: resourcePolicy });
  } else if (service === 's3') {
    const bucket = r.resource.split('/')[0] ?? r.resource;
    resources.push({ arn: bucket, type: 'bucket', account: r.resourceAccount, region: null, policy: resourcePolicy });
  }

  // Context and network (mapping items 7-8).
  const declaredContext: DeclaredContextEntry[] = [];
  let n = 0;
  for (const [key, state] of Object.entries(r.context)) {
    n++;
    const justification = { kind: 'declared-assumption' as const, assumptionId: `v01-context-${String(n)}` };
    if (state.state === 'present') declaredContext.push({ key, value: { state: 'present', value: typeof state.value === 'string' ? state.value : [...state.value] }, justification });
    else if (state.state === 'absent') declaredContext.push({ key, value: { state: 'known-absent' }, justification });
  }
  const network = (p.vpcEndpoint?.length ?? 0) > 0 ? 'unknown' : 'not-via-vpc-endpoint';

  const world: WorldSpec = {
    accounts,
    ...(org === undefined ? {} : { org }),
    orgPolicies,
    attachments,
    principals,
    managedPolicies,
    resources,
    sessions,
  };
  return {
    key: `v0.1/${v.id}`,
    world,
    request: { principalArn: r.principal, action: r.action, resourceArn: r.resource, resourceAccountId: r.resourceAccount, sessionPolicy, network, declaredContext },
  };
}

export function v01Cases(file: VectorFile): NormativeCase[] {
  return file.vectors.map(v01Case);
}

/** The request specification for a case; documents of a declared session policy go to the store unless the vector says otherwise. */
export function specFor(c: NormativeCase, store: MemoryStore): unknown {
  const r = c.request;
  let sessionPolicy: unknown = { state: 'unknown' };
  if (r.sessionPolicy.state === 'none') sessionPolicy = { state: 'none', assumptionId: 'normative-no-session-policy' };
  else if (r.sessionPolicy.state === 'declared') {
    const text = typeof r.sessionPolicy.document === 'string' ? r.sessionPolicy.document : JSON.stringify(r.sessionPolicy.document);
    const refs = (r.sessionPolicy.storeMissing === true ? new MemoryStore() : store).add(text);
    if (refs.canonical === null) throw new Error(`${c.key}: a declared session policy must decode`);
    sessionPolicy = { state: 'declared', assumptionId: 'normative-session-policy', document: { raw: refs.raw, canonical: refs.canonical } };
  }
  return {
    schema: REQUEST_SPEC_SCHEMA,
    requestId: c.key.replace('/', ':'),
    principalArn: r.principalArn,
    action: r.action,
    resourceArn: r.resourceArn,
    resourceAccountId: r.resourceAccountId,
    sessionPolicy,
    network: r.network === 'unknown' ? { state: 'unknown' } : { state: 'not-via-vpc-endpoint', assumptionId: 'normative-no-endpoint' },
    declaredContext: r.declaredContext,
  };
}
