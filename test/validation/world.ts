// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Declarative synthetic worlds for M2b tests: an organisation topology,
 * principals, policies and resources are turned into M1 observations and
 * normalised into a snapshot by the real M1 normaliser. Synthetic only; no
 * AWS resource or credential is involved.
 */
import { config, obs, snapshotOf } from '../evidence/helpers.js';
import type { IngestConfig, Snapshot } from '../../src/domain/index.js';

export const MGMT = '333333333333';
export const MEMBER = '111111111111';
export const MEMBER2 = '222222222222';
export const OUTSIDE = '444444444444';
export const ORG_ID = 'o-aaaaaaaaaa';
export const ROOT_ID = 'r-root';
export const OU_ID = 'ou-root-aaaaaaaa';
export const AT = '2026-11-30T00:00:00Z';
export const STALE = '2025-01-01T00:00:00Z';

/** A policy document: an object (serialised as JSON) or raw text (for invalid or duplicate-key JSON). */
export type Doc = object | string;

export interface AccountSpec {
  readonly id: string;
  /** Organisation membership as evidenced; `unknown` emits no membership observation. */
  readonly membership: 'member' | 'not-member' | 'unknown';
  /** Parent (root or OU id) for members. */
  readonly parent?: string;
}

export interface OrgSpec {
  readonly id: string;
  readonly management: string;
  readonly root: string;
  readonly scp: 'ENABLED' | 'disabled' | 'unknown';
  readonly rcp: 'ENABLED' | 'disabled' | 'unknown';
  readonly ous?: readonly { readonly id: string; readonly parent: string }[];
}

export interface PrincipalSpec {
  readonly arn: string;
  readonly type: 'user' | 'role';
  /** Unique identifier (default: not recorded). */
  readonly uniqueId?: string;
  readonly inline?: Readonly<Record<string, Doc>>;
  /** Attached managed policy ARNs. */
  readonly managed?: readonly string[];
  /** Boundary policy ARN; null: evidenced absent; undefined: not observed. */
  readonly boundary?: string | null;
  /** Trust policy (roles); the string 'unknown' omits it. */
  readonly trust?: Doc;
  /** Whether the inline and managed listings are complete (default true). */
  readonly listings?: 'complete' | 'truncated' | 'missing';
  /** Observation time of the principal and its slots (default fresh). */
  readonly at?: string;
}

export interface ManagedPolicySpec {
  readonly arn: string;
  readonly doc: Doc | null;
  readonly awsManaged?: boolean | 'unknown';
  readonly version?: string;
  readonly policyId?: string;
}

export interface OrgPolicySpec {
  readonly id: string;
  readonly type: 'SERVICE_CONTROL_POLICY' | 'RESOURCE_CONTROL_POLICY';
  readonly name: string;
  readonly awsManaged: boolean | 'unknown';
  readonly doc: Doc | null;
}

export interface AttachmentSpec {
  /** Account id, root id or OU id. */
  readonly target: string;
  readonly kind: 'scp' | 'rcp';
  readonly policies: readonly string[];
  readonly listing?: 'complete' | 'truncated';
}

export interface ResourceSpec {
  readonly arn: string;
  readonly type: string;
  readonly account: string;
  readonly region?: string | null;
  /** Resource-based policy; null evidenced absent; the string 'unknown' not observed. */
  readonly policy?: Doc | null;
  /** A value null is an attribute observed to be absent, unless its state is given. */
  readonly attributes?: readonly { readonly name: string; readonly value: string | boolean | null; readonly state?: 'present' | 'present-unknown-value' }[];
  /** Observation time (default fresh). */
  readonly at?: string;
}

export interface SessionSpec {
  readonly arn: string;
  readonly roleArn: string;
  readonly sessionName: string;
}

export interface WorldSpec {
  readonly accounts: readonly AccountSpec[];
  readonly org?: OrgSpec;
  readonly principals?: readonly PrincipalSpec[];
  readonly managedPolicies?: readonly ManagedPolicySpec[];
  readonly orgPolicies?: readonly OrgPolicySpec[];
  readonly attachments?: readonly AttachmentSpec[];
  readonly resources?: readonly ResourceSpec[];
  readonly sessions?: readonly SessionSpec[];
}

export interface World {
  readonly snapshot: Snapshot;
  /** Parsed documents by canonical digest is the caller's concern; the files are kept for loaders. */
  readonly files: Readonly<Record<string, string>>;
  /** What the snapshot was made from, for the adapters that verify it. */
  readonly observations: Record<string, unknown>[];
  readonly config: IngestConfig;
}

const arnAccount = (arn: string): string => arn.split(':')[4] ?? '';
const listing = (items: unknown[], complete = true): Record<string, unknown> => ({
  pagination: { pagesFetched: 1, truncated: !complete },
  filters: [],
  partialResults: false,
  items,
});

function targetRef(target: string): Record<string, unknown> {
  if (target.startsWith('r-')) return { kind: 'org-root', rootId: target };
  if (target.startsWith('ou-')) return { kind: 'organizational-unit', ouId: target };
  return { kind: 'account', accountId: target };
}

export function buildWorld(spec: WorldSpec): World {
  const observations: Record<string, unknown>[] = [];
  const files: Record<string, string> = {};
  let n = 0;
  const file = (doc: Doc): string => {
    n++;
    const name = `doc-${String(n)}.json`;
    files[name] = typeof doc === 'string' ? doc : JSON.stringify(doc);
    return name;
  };
  const accounts = new Set(spec.accounts.map((a) => a.id));
  for (const a of spec.accounts) {
    observations.push(obs({ service: 'organizations', account: a.id, subject: { kind: 'account', accountId: a.id }, content: { displayName: null } }));
    if (a.membership === 'not-member') {
      observations.push(obs({ service: 'organizations', account: a.id, subject: { kind: 'account-membership', accountId: a.id }, content: { state: 'not-member' } }));
    } else if (a.membership === 'member') {
      if (spec.org === undefined) throw new Error('member account without an organisation');
      observations.push(
        obs({
          service: 'organizations',
          account: a.id,
          subject: { kind: 'account-membership', accountId: a.id },
          content: { state: 'member', organizationId: spec.org.id, parentId: a.parent ?? spec.org.root },
        }),
      );
    }
  }
  if (spec.org !== undefined) {
    const o = spec.org;
    const entries: unknown[] = [];
    if (o.scp === 'ENABLED') entries.push({ policyType: 'SERVICE_CONTROL_POLICY', status: 'ENABLED' });
    if (o.rcp === 'ENABLED') entries.push({ policyType: 'RESOURCE_CONTROL_POLICY', status: 'ENABLED' });
    const listingState = o.scp === 'unknown' || o.rcp === 'unknown' ? 'incomplete' : 'complete';
    observations.push(
      obs({
        service: 'organizations',
        account: o.management,
        subject: { kind: 'organization', organizationId: o.id },
        content: { managementAccountId: o.management, rootId: o.root, policyTypes: { listing: listingState, entries } },
      }),
    );
    for (const ou of o.ous ?? []) {
      observations.push(obs({ service: 'organizations', account: null, subject: { kind: 'organizational-unit', ouId: ou.id }, content: { parentId: ou.parent, organizationId: o.id } }));
    }
  }
  for (const p of spec.orgPolicies ?? []) {
    observations.push(
      obs({
        service: 'organizations',
        account: null,
        subject: { kind: 'org-policy', policyId: p.id },
        content: { policyType: p.type, name: p.name, awsManaged: p.awsManaged, documentFile: p.doc === null ? null : file(p.doc) },
      }),
    );
  }
  for (const att of spec.attachments ?? []) {
    const owner = targetRef(att.target);
    const slotClass = att.kind === 'scp' ? 'scp-attachment' : 'rcp-attachment';
    const account = accounts.has(att.target) ? att.target : null;
    observations.push(
      obs({
        service: 'organizations',
        account,
        subject: { kind: 'slot-listing', owner, slotClass },
        content: listing(att.policies.map((id) => ({ by: 'org-policy-id', policyId: id })), att.listing !== 'truncated'),
      }),
    );
  }
  for (const m of spec.managedPolicies ?? []) {
    const account = arnAccount(m.arn);
    observations.push(
      obs({
        account: account === 'aws' ? null : account,
        subject: { kind: 'managed-policy', arn: m.arn },
        content: { policyId: m.policyId ?? 'unknown', awsManaged: m.awsManaged ?? false, defaultVersionId: m.version ?? 'v1', documentFile: m.doc === null ? null : file(m.doc) },
      }),
    );
  }
  for (const p of spec.principals ?? []) {
    const account = arnAccount(p.arn);
    const at = p.at ?? AT;
    const name = p.arn.slice(p.arn.lastIndexOf('/') + 1);
    const resourcePart = p.arn.split(':').slice(5).join(':');
    const path = resourcePart.slice(resourcePart.indexOf('/'), resourcePart.lastIndexOf('/') + 1);
    observations.push(obs({ account, at, subject: { kind: 'principal', principalType: p.type, arn: p.arn }, content: { uniqueId: p.uniqueId ?? 'unknown', name, path } }));
    const owner = { kind: 'principal', principalType: p.type, arn: p.arn, uniqueId: p.uniqueId ?? 'unknown' };
    const inline = Object.entries(p.inline ?? {});
    const managed = p.managed ?? [];
    if (p.listings !== 'missing') {
      const complete = p.listings !== 'truncated';
      observations.push(obs({ account, at, subject: { kind: 'slot-listing', owner, slotClass: 'identity-inline' }, content: listing(inline.map(([k]) => ({ by: 'name', name: k })), complete) }));
      observations.push(
        obs({ account, at, subject: { kind: 'slot-listing', owner, slotClass: 'identity-managed-attachment' }, content: listing(managed.map((a) => ({ by: 'policy-arn', policyArn: a })), complete) }),
      );
    }
    for (const [k, doc] of inline) {
      observations.push(obs({ account, at, subject: { kind: 'policy-slot', owner, slotClass: 'identity-inline', slotKey: { by: 'name', name: k } }, content: { documentFile: file(doc), attachedPolicy: null } }));
    }
    if (p.boundary === null) {
      observations.push(obs({ account, at, outcome: 'not-found', subject: { kind: 'policy-slot', owner, slotClass: 'permissions-boundary', slotKey: { by: 'singleton' } } }));
    } else if (p.boundary !== undefined) {
      observations.push(
        obs({ account, at, subject: { kind: 'policy-slot', owner, slotClass: 'permissions-boundary', slotKey: { by: 'singleton' } }, content: { documentFile: null, attachedPolicy: { by: 'policy-arn', policyArn: p.boundary } } }),
      );
    }
    if (p.type === 'role' && p.trust !== undefined && p.trust !== 'unknown') {
      observations.push(obs({ account, at, subject: { kind: 'policy-slot', owner, slotClass: 'trust-policy', slotKey: { by: 'singleton' } }, content: { documentFile: file(p.trust), attachedPolicy: null } }));
    }
  }
  for (const s of spec.sessions ?? []) {
    observations.push(obs({ service: 'sts', account: arnAccount(s.arn), subject: { kind: 'session', sessionArn: s.arn }, content: { roleArn: s.roleArn, sessionName: s.sessionName } }));
  }
  for (const r of spec.resources ?? []) {
    const region = r.region === undefined ? (r.arn.split(':')[3] ?? '') || null : r.region;
    const service = r.arn.split(':')[2] ?? 'iam';
    observations.push(
      obs({
        service,
        account: r.account,
        region,
        at: r.at ?? AT,
        subject: { kind: 'resource', resourceType: r.type, arn: r.arn },
        content: { region, attributes: (r.attributes ?? []).map((a) => (a.state === 'present-unknown-value' ? { name: a.name, state: a.state } : a.value === null && a.state === undefined ? { name: a.name, state: 'absent' } : { name: a.name, state: 'present', value: a.value })), networkAssociations: [] },
      }),
    );
    const owner = { kind: 'resource', resourceType: r.type, arn: r.arn };
    if (r.policy === null) {
      observations.push(obs({ service, account: r.account, region, outcome: 'not-found', subject: { kind: 'policy-slot', owner, slotClass: 'resource-policy', slotKey: { by: 'singleton' } } }));
    } else if (r.policy !== undefined && r.policy !== 'unknown') {
      observations.push(
        obs({ service, account: r.account, region, subject: { kind: 'policy-slot', owner, slotClass: 'resource-policy', slotKey: { by: 'singleton' } }, content: { documentFile: file(r.policy), attachedPolicy: null } }),
      );
    }
  }
  const ids = [...new Set([...spec.accounts.map((a) => a.id), MEMBER, MEMBER2])];
  const cfg = config({ scope: { partition: 'aws', accountIds: ids, regions: [], evidenceClasses: [] } });
  return { snapshot: snapshotOf(observations, files, cfg), files, observations, config: cfg };
}

/** An organisation with SCPs and RCPs enabled, FullAWSAccess SCP and the AWS managed RCP at every level. */
export const FULL_SCP = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] };
export const RCP_FULL = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' }] };
export const P_FULL_SCP = 'p-FullAWSAccess';
export const P_RCP_FULL = 'p-RCPFullAWSAccess';

export function standardOrg(overrides: Partial<OrgSpec> = {}): OrgSpec {
  return { id: ORG_ID, management: MGMT, root: ROOT_ID, scp: 'ENABLED', rcp: 'ENABLED', ...overrides };
}

export function standardOrgPolicies(extra: readonly OrgPolicySpec[] = []): OrgPolicySpec[] {
  return [
    { id: P_FULL_SCP, type: 'SERVICE_CONTROL_POLICY', name: 'FullAWSAccess', awsManaged: true, doc: FULL_SCP },
    { id: P_RCP_FULL, type: 'RESOURCE_CONTROL_POLICY', name: 'RCPFullAWSAccess', awsManaged: true, doc: RCP_FULL },
    ...extra,
  ];
}

/** FullAWSAccess SCP and the AWS managed RCP attached at the root and at each listed account, plus extras. */
export function standardAttachments(targets: readonly string[], extra: { scp?: Record<string, string[]>; rcp?: Record<string, string[]> } = {}): AttachmentSpec[] {
  const out: AttachmentSpec[] = [];
  for (const t of [ROOT_ID, ...targets]) {
    out.push({ target: t, kind: 'scp', policies: [P_FULL_SCP, ...(extra.scp?.[t] ?? [])] });
    out.push({ target: t, kind: 'rcp', policies: [P_RCP_FULL, ...(extra.rcp?.[t] ?? [])] });
  }
  return out;
}
