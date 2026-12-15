// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Synthetic world builder for the IAM group evidence tests. Every value is
 * invented; nothing comes from a real account.
 */
import {
  GROUP_EVIDENCE_BUNDLE_SCHEMA,
  GROUP_EVIDENCE_CONFIG_SCHEMA,
  GroupEvidence as GroupEvidenceSchema,
  AccessReviewSummary as SummarySchema,
  type AccessReviewSummary,
  type DocumentDisposition,
  type GroupEvidence,
  type GroupEvidenceConfig,
  type GroupSubject,
} from '../../src/domain/index.js';
import { accessReviewSummary, classifyDocument, expectedOperation, normalizeGroupEvidence, validateGroupBundle } from '../../src/evidence/index.js';
import { canonicalBytes, sha256Hex, type JsonValue } from '../../src/foundation/index.js';

export const ACCT = '111111111111';
export const OTHER = '222222222222';
export const AS_OF = '2026-12-01T00:00:00Z';
/** Fresh (12 h before the analysis time; default max age 1 day). */
export const FRESH = '2026-11-30T12:00:00Z';
export const FRESH_LATER = '2026-11-30T18:00:00Z';
/** Stale (10 days before). */
export const STALE = '2026-11-21T00:00:00Z';
export const STALE_LATER = '2026-11-25T00:00:00Z';
export const AFTER = '2026-12-02T00:00:00Z';

export const G = (name: string, account = ACCT, path = '/'): string => `arn:aws:iam::${account}:group${path}${name}`;
export const U = (name: string, account = ACCT): string => `arn:aws:iam::${account}:user/${name}`;
export const P = (name: string, account = ACCT): string => `arn:aws:iam::${account}:policy/${name}`;
/** IAM-shaped unique ids (invented). */
export const gid = (n: number): string => `AGPA${String(n).padStart(17, '0')}`;
export const uid = (n: number): string => `AIDA${String(n).padStart(17, '0')}`;
export const pid = (n: number): string => `ANPA${String(n).padStart(17, '0')}`;

export const CONFIG: GroupEvidenceConfig = {
  schema: GROUP_EVIDENCE_CONFIG_SCHEMA,
  analysisAsOf: AS_OF,
  scope: { partition: 'aws', accountIds: [ACCT] },
  freshness: { policyVersion: 'group-test-1', defaultMaxAgeSeconds: 86_400, perClass: [] },
  consistencyWindowSeconds: 300,
  inputBoundsProfile: 'm1-default',
};

type Outcome = 'success' | 'access-denied' | 'not-found' | 'throttled' | 'error' | 'not-attempted';

export interface ObsOptions {
  readonly at?: string;
  readonly id?: string;
  readonly account?: string | null;
  readonly partition?: 'aws' | 'aws-cn' | 'aws-us-gov';
  readonly operation?: string;
  readonly region?: string | null;
}

export class World {
  private n = 0;
  readonly observations: Record<string, unknown>[] = [];
  readonly documents = new Map<string, Uint8Array>();

  add(subject: GroupSubject, outcome: Outcome, content: unknown, o: ObsOptions = {}): string {
    this.n += 1;
    const observationId = o.id ?? `o${String(this.n).padStart(3, '0')}`;
    const at = o.at ?? FRESH;
    const code = outcome === 'success' ? null : outcome === 'not-found' ? 'NoSuchEntity' : outcome === 'access-denied' ? 'AccessDenied' : 'ServiceFailure';
    this.observations.push({
      observationId,
      sourceId: 'syn',
      request: { service: 'iam', operation: o.operation ?? expectedOperation(subject), partition: o.partition ?? 'aws', accountId: o.account === undefined ? ACCT : o.account, region: o.region ?? null },
      subject,
      transport: { outcome, code },
      observedAt: at,
      collectedAt: at,
      content: outcome === 'success' ? content : null,
    });
    return observationId;
  }

  doc(file: string, text: string): string {
    this.documents.set(file, new TextEncoder().encode(text));
    return file;
  }

  group(arn: string, groupId: string, o: ObsOptions & { outcome?: Outcome } = {}): string {
    const m = /group(\/.*\/|\/)([^/]+)$/.exec(arn);
    return this.add({ kind: 'group', arn }, o.outcome ?? 'success', { groupId, name: m?.[2] ?? '', path: m?.[1] ?? '/' }, { account: arn.split(':')[4] ?? ACCT, ...o });
  }

  user(arn: string, userId: string, o: ObsOptions & { outcome?: Outcome } = {}): string {
    const name = arn.split('/').pop() ?? '';
    return this.add({ kind: 'user', arn }, o.outcome ?? 'success', { userId, name, path: '/' }, { account: arn.split(':')[4] ?? ACCT, ...o });
  }

  members(group: string, items: readonly { arn: string; userId: string }[], o: ObsOptions & { outcome?: Outcome; groupId?: string; truncated?: boolean | 'unknown'; pages?: number } = {}): string {
    return this.add(
      { kind: 'group-members', group: { arn: group, groupId: o.groupId ?? 'unknown' } },
      o.outcome ?? 'success',
      { pagination: { pagesFetched: o.pages ?? 1, truncated: o.truncated ?? false }, items },
      { account: group.split(':')[4] ?? ACCT, ...o },
    );
  }

  userGroups(user: string, items: readonly { arn: string; groupId: string }[], o: ObsOptions & { outcome?: Outcome; userId?: string; truncated?: boolean | 'unknown' } = {}): string {
    return this.add(
      { kind: 'user-groups', user: { arn: user, userId: o.userId ?? 'unknown' } },
      o.outcome ?? 'success',
      { pagination: { pagesFetched: 1, truncated: o.truncated ?? false }, items },
      { account: user.split(':')[4] ?? ACCT, ...o },
    );
  }

  inlineListing(group: string, names: readonly string[], o: ObsOptions & { outcome?: Outcome; groupId?: string; truncated?: boolean | 'unknown' } = {}): string {
    return this.add(
      { kind: 'group-policy-listing', group: { arn: group, groupId: o.groupId ?? 'unknown' }, policyClass: 'group-inline' },
      o.outcome ?? 'success',
      { pagination: { pagesFetched: 1, truncated: o.truncated ?? false }, pathPrefix: null, items: names.map((name) => ({ by: 'name', name })) },
      { account: group.split(':')[4] ?? ACCT, ...o },
    );
  }

  managedListing(group: string, arns: readonly string[], o: ObsOptions & { outcome?: Outcome; groupId?: string; truncated?: boolean | 'unknown'; pathPrefix?: string } = {}): string {
    return this.add(
      { kind: 'group-policy-listing', group: { arn: group, groupId: o.groupId ?? 'unknown' }, policyClass: 'group-managed-attachment' },
      o.outcome ?? 'success',
      { pagination: { pagesFetched: 1, truncated: o.truncated ?? false }, pathPrefix: o.pathPrefix ?? '/', items: arns.map((policyArn) => ({ by: 'policy-arn', policyArn })) },
      { account: group.split(':')[4] ?? ACCT, ...o },
    );
  }

  inlinePolicy(group: string, policyName: string, documentFile: string | null, o: ObsOptions & { outcome?: Outcome; groupId?: string } = {}): string {
    return this.add({ kind: 'group-inline-policy', group: { arn: group, groupId: o.groupId ?? 'unknown' }, policyName }, o.outcome ?? 'success', { documentFile }, { account: group.split(':')[4] ?? ACCT, ...o });
  }

  policy(arn: string, policyId: string, defaultVersionId: string, o: ObsOptions & { outcome?: Outcome; awsManaged?: boolean } = {}): string {
    return this.add({ kind: 'managed-policy', arn }, o.outcome ?? 'success', { policyId, awsManaged: o.awsManaged ?? false, defaultVersionId }, { account: ACCT, ...o });
  }

  version(arn: string, versionId: string, isDefaultVersion: boolean | 'unknown', documentFile: string | null, o: ObsOptions & { outcome?: Outcome } = {}): string {
    return this.add({ kind: 'managed-policy-version', policyArn: arn, versionId }, o.outcome ?? 'success', { isDefaultVersion, documentFile }, { account: ACCT, ...o });
  }

  bundle(): Record<string, unknown> {
    return {
      schema: GROUP_EVIDENCE_BUNDLE_SCHEMA,
      bundleId: 'group-test',
      origin: 'synthetic',
      description: 'synthetic IAM group evidence (tests)',
      sources: [{ sourceId: 'syn', sourceKind: 'synthetic-api', tool: 'group-world', toolVersion: '1', knownGaps: [] }],
      observations: this.observations,
    };
  }
}

export function dispositionsOf(files: readonly string[], documents: ReadonlyMap<string, Uint8Array>): Map<string, DocumentDisposition> {
  const out = new Map<string, DocumentDisposition>();
  for (const file of files) {
    const bytes = documents.get(file);
    if (bytes === undefined) {
      out.set(file, { state: 'not-retained', file, reason: 'missing-file', observedSize: null, message: 'missing' });
      continue;
    }
    const raw = { kind: 'raw' as const, sha256: sha256Hex(bytes), size: bytes.byteLength };
    const c = classifyDocument(bytes);
    if (c.state === 'accepted') out.set(file, { state: 'accepted', file, raw, canonical: { kind: 'canonical', sha256: sha256Hex(c.canonical), size: c.canonical.byteLength }, grammar: 'not-validated' });
    else out.set(file, { state: 'rejected', file, raw, category: c.error.category, code: c.error.code, message: c.error.message, pointer: c.error.pointer });
  }
  return out;
}

export interface Reviewed {
  readonly evidence: GroupEvidence;
  readonly summary: AccessReviewSummary;
  readonly bytes: Uint8Array;
}

export function review(world: World, config: GroupEvidenceConfig = CONFIG, bundle: Record<string, unknown> = world.bundle()): Reviewed {
  const validated = validateGroupBundle(bundle as unknown as JsonValue);
  if (!validated.ok) throw new Error(`invalid bundle: ${JSON.stringify(validated.issues)}`);
  const bundleBytes = new TextEncoder().encode(JSON.stringify(bundle));
  const evidence = normalizeGroupEvidence({
    config,
    validated: validated.value,
    bundleRaw: { kind: 'raw', sha256: sha256Hex(bundleBytes), size: bundleBytes.byteLength },
    documents: dispositionsOf(validated.value.documentFiles, world.documents),
  });
  GroupEvidenceSchema.parse(evidence);
  const bytes = canonicalBytes(evidence);
  if (!bytes.ok) throw new Error(bytes.error);
  const summary = accessReviewSummary(evidence, { kind: 'canonical', sha256: sha256Hex(bytes.value), size: bytes.value.byteLength });
  SummarySchema.parse(summary);
  return { evidence, summary, bytes: bytes.value };
}

export function issuesOf(world: World, bundle: Record<string, unknown> = world.bundle()): string[] {
  const validated = validateGroupBundle(bundle as unknown as JsonValue);
  return validated.ok ? [] : validated.issues.map((i) => i.code);
}

export const groupReview = (r: Reviewed, arn: string, groupId?: string): AccessReviewSummary['groups'][number] => {
  const g = r.summary.groups.find((x) => x.arn === arn && (groupId === undefined || x.groupId === groupId));
  if (g === undefined) throw new Error(`no review for ${arn}`);
  return g;
};

export const POLICY_DOC = (action: string): string => JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: action, Resource: '*' }] });
