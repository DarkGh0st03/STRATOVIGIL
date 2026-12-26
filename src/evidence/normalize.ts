// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Normalisation of a validated fixture bundle into an immutable snapshot
 * (M1c; FR04–FR09, MC6, ST02 subset).
 *
 * Principles enforced here:
 *  - evidence is never upgraded: missing is unknown, not empty or absent; an
 *    incomplete listing never makes an unlisted slot absent; an absence needs
 *    a not-found response for the identified subject or a complete listing;
 *  - stale, time-unknown and future evidence is kept but is not used as
 *    current evidence (FR09);
 *  - conflicting values are preserved; only a declared source precedence
 *    resolves them, otherwise the value is unknown;
 *  - P3/P4 prerequisites (organization membership, account role, policy type
 *    state, Organizations policy id, AWS-managed flag) come only from
 *    explicit evidence, never from display names;
 *  - no authorisation semantics and no mutation of inputs.
 */
import type {
  AssertedValue,
  Blocker,
  Conflict,
  CoverageEntry,
  DocumentDisposition,
  EffectiveValue,
  EvidenceAssertion,
  EvidenceClass,
  Freshness,
  IngestConfig,
  ListingCoverage,
  PolicySlot,
  RawRef,
  SlotClass,
  SlotDocument,
  SlotKey,
  Snapshot,
  SourceObservation,
  Subject,
  TargetRef,
  TimeOrUnknown,
} from '../domain/index.js';
import { SNAPSHOT_SCHEMA } from '../domain/index.js';
import { canonicalize } from '../foundation/index.js';
import { applicabilityOf, currentListingCompleteness } from './applicability.js';
import { IdentityRegistry, aliasKey, type AliasKind } from './identities.js';
import {
  NORMALIZER_VERSION,
  RULE_ACCOUNT_ROLE,
  RULE_OBSERVED,
  acquisitionStatus,
  freshness,
  quality,
} from './rules.js';
import type { ValidatedBundle, ValidatedObservation } from './validate.js';

export interface NormalizeInput {
  readonly validated: ValidatedBundle;
  readonly bundleRaw: RawRef;
  readonly config: IngestConfig;
  readonly semanticConfigDigest: string;
  /** Disposition of every document file named by the bundle. */
  readonly documents: ReadonlyMap<string, DocumentDisposition>;
}

const compare = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function canonicalText(value: unknown): string {
  const text = canonicalize(value);
  if (!text.ok) throw new Error(`internal: ${text.error}`);
  return text.value;
}

function evidenceClassOf(subject: Subject): EvidenceClass {
  return subject.kind === 'policy-slot' ? subject.slotClass : subject.kind;
}

function arnAccount(arn: string): string | null {
  const account = arn.split(':')[4] ?? '';
  return /^[0-9]{12}$/.test(account) ? account : null;
}

/** Native id or ARN under which a target is referenced. */
export function aliasOfTarget(target: TargetRef): string {
  switch (target.kind) {
    case 'account':
      return target.accountId;
    case 'org-root':
      return target.rootId;
    case 'organizational-unit':
      return target.ouId;
    case 'principal':
    case 'resource':
      return target.arn;
  }
}

/** Alias kind of a target reference. */
export function kindOfTarget(target: TargetRef): AliasKind {
  switch (target.kind) {
    case 'account':
      return 'account';
    case 'org-root':
      return 'org-root';
    case 'organizational-unit':
      return 'organizational-unit';
    case 'principal':
      return 'principal';
    case 'resource':
      return 'resource';
  }
}

/** Scoped alias key of a target reference in `partition`. */
export function targetKey(partition: string, target: TargetRef): string {
  return aliasKey(partition, kindOfTarget(target), aliasOfTarget(target));
}

function aliasOfSubject(partition: string, subject: Subject): string | null {
  switch (subject.kind) {
    case 'account':
    case 'account-membership':
      return aliasKey(partition, 'account', subject.accountId);
    case 'organization':
      return aliasKey(partition, 'organization', subject.organizationId);
    case 'organizational-unit':
      return aliasKey(partition, 'organizational-unit', subject.ouId);
    case 'principal':
      return aliasKey(partition, 'principal', subject.arn);
    case 'managed-policy':
      return aliasKey(partition, 'managed-policy', subject.arn);
    case 'resource':
      return aliasKey(partition, 'resource', subject.arn);
    case 'org-policy':
      return aliasKey(partition, 'org-policy', subject.policyId);
    case 'session':
      return aliasKey(partition, 'session', subject.sessionArn);
    default:
      return null;
  }
}

/** Account an observation is about (not the account it was collected from); null for organization-wide subjects. */
function subjectAccount(subject: Subject): string | null {
  const ofTarget = (t: TargetRef): string | null =>
    t.kind === 'account' ? t.accountId : t.kind === 'principal' || t.kind === 'resource' ? arnAccount(t.arn) : null;
  switch (subject.kind) {
    case 'account':
    case 'account-membership':
      return subject.accountId;
    case 'principal':
    case 'managed-policy':
    case 'resource':
      return arnAccount(subject.arn);
    case 'session':
      return arnAccount(subject.sessionArn);
    case 'policy-slot':
    case 'slot-listing':
      return ofTarget(subject.owner);
    default:
      return null;
  }
}

/**
 * Declared-scope check (M1-R3): partition, subject account and region. The
 * request account is the collection vantage point (for example the
 * management account for Organizations calls) and is not the scope test.
 */
function scopeOf(config: IngestConfig, v: ValidatedObservation): SourceObservation['scope'] {
  const { scope } = config;
  const reasons: string[] = [];
  const { request, subject } = v.input;
  if (request.partition !== scope.partition) reasons.push(`partition ${request.partition} is outside the declared scope`);
  const account = subjectAccount(subject);
  if (account !== null && !scope.accountIds.includes(account)) reasons.push(`account ${account} is outside the declared scope`);
  if (scope.regions.length > 0) {
    const regions = new Set<string>();
    if (request.region !== null) regions.add(request.region);
    if (v.content?.kind === 'resource' && v.content.value.region !== null) regions.add(v.content.value.region);
    for (const region of [...regions].sort(compare)) {
      if (!scope.regions.includes(region)) reasons.push(`region ${region} is outside the declared scope`);
    }
  }
  return { state: reasons.length === 0 ? 'in-scope' : 'out-of-scope', reasons };
}

/** Most recent known time first; unknown times last. */
function byRecency(a: SourceObservation, b: SourceObservation): number {
  if (a.observedAt === 'unknown' || b.observedAt === 'unknown') {
    return a.observedAt === b.observedAt ? 0 : a.observedAt === 'unknown' ? 1 : -1;
  }
  return compare(b.observedAt, a.observedAt);
}

function worstFreshness(values: readonly Freshness[]): Freshness {
  for (const f of ['after-analysis-time', 'time-unknown', 'stale'] as const) if (values.includes(f)) return f;
  return 'fresh';
}

function latest(times: readonly TimeOrUnknown[]): TimeOrUnknown {
  const known = times.filter((t): t is string => t !== 'unknown').sort(compare);
  return known.length === 0 ? 'unknown' : (known[known.length - 1] ?? 'unknown');
}

interface Context {
  readonly config: IngestConfig;
  readonly registry: IdentityRegistry;
  readonly assertions: EvidenceAssertion[];
  readonly observations: Map<string, SourceObservation>;
  readonly sourceOf: Map<string, string>;
}

/** The normalised observation of `v` when it is in the declared scope; out-of-scope evidence is not analysed. */
function inScope(ctx: Context, v: ValidatedObservation): SourceObservation | undefined {
  const obs = ctx.observations.get(v.input.observationId);
  return obs?.scope.state === 'in-scope' ? obs : undefined;
}

function present(value: string | number | boolean | null): AssertedValue {
  return { state: 'present', value };
}

function reportedUnknown(value: unknown): value is 'unknown' {
  return value === 'unknown';
}

function assertObserved(
  ctx: Context,
  obs: SourceObservation,
  subject: string,
  predicate: string,
  value: AssertedValue,
): void {
  ctx.assertions.push({
    assertionId: `${obs.observationId}/${predicate}`,
    subject,
    predicate,
    value,
    origin: 'observed',
    derivation: { ...RULE_OBSERVED },
    evidence: [obs.observationId],
    applicability: { partition: obs.request.partition, accountId: obs.request.accountId, region: obs.request.region },
    observedAt: obs.observedAt,
    freshness: obs.freshness,
  });
}

function documentValue(disposition: DocumentDisposition | undefined): AssertedValue {
  if (disposition?.state === 'accepted') return present(`sha256:${disposition.canonical.sha256}`);
  return { state: 'present-unknown-value' };
}

/** Builds identities and observed assertions for one successful or absent observation. */
function ingestObservation(ctx: Context, v: ValidatedObservation, obs: SourceObservation, documents: ReadonlyMap<string, DocumentDisposition>): void {
  const { subject } = v.input;
  const { partition } = v.input.request;
  const at = obs.observedAt;
  const registry = ctx.registry;
  const fr = obs.freshness;
  const key = (kind: AliasKind, id: string): string => aliasKey(partition, kind, id);
  if (obs.status === 'evidenced-absent') {
    const alias = aliasOfSubject(partition, subject);
    if (alias !== null) registry.observeAbsence(alias, obs.observationId, at, fr);
    return;
  }
  if (obs.status !== 'ok' || v.content === null) return;
  const content = v.content;
  const assert = (id: string, predicate: string, value: AssertedValue): void => {
    assertObserved(ctx, obs, id, predicate, value);
  };
  switch (content.kind) {
    case 'account': {
      if (subject.kind !== 'account') return;
      const id = registry.observe(
        { partition, accountId: subject.accountId, region: null, entityType: 'account', nativeId: subject.accountId, arn: null, uniqueId: 'not-applicable', alias: key('account', subject.accountId) },
        obs.observationId,
        at,
        fr,
      );
      // Display name is recorded as data only; no rule reads it.
      assert(id, 'account.displayName', present(content.value.displayName));
      return;
    }
    case 'organization': {
      if (subject.kind !== 'organization') return;
      const id = registry.observe(
        { partition, accountId: null, region: null, entityType: 'organization', nativeId: subject.organizationId, arn: null, uniqueId: 'not-applicable', alias: key('organization', subject.organizationId) },
        obs.observationId,
        at,
        fr,
      );
      const { managementAccountId, rootId, policyTypes } = content.value;
      assert(id, 'org.managementAccountId', reportedUnknown(managementAccountId) ? { state: 'present-unknown-value' } : present(managementAccountId));
      assert(id, 'org.rootId', reportedUnknown(rootId) ? { state: 'present-unknown-value' } : present(rootId));
      if (!reportedUnknown(rootId)) {
        registry.observe(
          { partition, accountId: null, region: null, entityType: 'org-root', nativeId: rootId, arn: null, uniqueId: 'not-applicable', alias: key('org-root', rootId) },
          obs.observationId,
          at,
          fr,
        );
      }
      for (const type of ['SERVICE_CONTROL_POLICY', 'RESOURCE_CONTROL_POLICY'] as const) {
        const entry = policyTypes.entries.find((e) => e.policyType === type);
        const predicate = `org.policyType.${type}`;
        if (entry !== undefined) {
          assert(id, predicate, present(entry.status));
        } else if (policyTypes.listing === 'complete') {
          assert(id, predicate, { state: 'known-absent', justification: 'not listed in a complete policy-type listing (not enabled)' });
        } else {
          assert(id, predicate, { state: 'unknown-presence', reason: 'policy-type listing incomplete' });
        }
      }
      return;
    }
    case 'organizational-unit': {
      if (subject.kind !== 'organizational-unit') return;
      const id = registry.observe(
        { partition, accountId: null, region: null, entityType: 'organizational-unit', nativeId: subject.ouId, arn: null, uniqueId: 'not-applicable', alias: key('organizational-unit', subject.ouId) },
        obs.observationId,
        at,
        fr,
      );
      assert(id, 'org.parentId', present(content.value.parentId));
      assert(id, 'org.organizationId', present(content.value.organizationId));
      return;
    }
    case 'account-membership': {
      if (subject.kind !== 'account-membership') return;
      const id = registry.observe(
        { partition, accountId: subject.accountId, region: null, entityType: 'account', nativeId: subject.accountId, arn: null, uniqueId: 'not-applicable', alias: key('account', subject.accountId) },
        obs.observationId,
        at,
        fr,
      );
      const membership = content.value;
      if (membership.state === 'not-member') {
        assert(id, 'org.membership', present('not-member'));
      } else {
        assert(id, 'org.membership', present('member'));
        assert(id, 'org.organizationId', present(membership.organizationId));
        assert(id, 'org.parentId', reportedUnknown(membership.parentId) ? { state: 'present-unknown-value' } : present(membership.parentId));
      }
      return;
    }
    case 'principal': {
      if (subject.kind !== 'principal') return;
      const id = registry.observe(
        { partition, accountId: arnAccount(subject.arn), region: null, entityType: subject.principalType, nativeId: subject.arn, arn: subject.arn, uniqueId: content.value.uniqueId, alias: key('principal', subject.arn) },
        obs.observationId,
        at,
        fr,
      );
      assert(id, 'iam.name', present(content.value.name));
      assert(id, 'iam.path', present(content.value.path));
      return;
    }
    case 'managed-policy': {
      if (subject.kind !== 'managed-policy') return;
      const { policyId, awsManaged, defaultVersionId, documentFile } = content.value;
      const id = registry.observe(
        { partition, accountId: arnAccount(subject.arn), region: null, entityType: 'managed-policy', nativeId: subject.arn, arn: subject.arn, uniqueId: policyId, alias: key('managed-policy', subject.arn) },
        obs.observationId,
        at,
        fr,
      );
      assert(id, 'iam.awsManaged', reportedUnknown(awsManaged) ? { state: 'present-unknown-value' } : present(awsManaged));
      assert(id, 'iam.defaultVersionId', reportedUnknown(defaultVersionId) ? { state: 'present-unknown-value' } : present(defaultVersionId));
      assert(
        id,
        'policy.document',
        documentFile === null ? { state: 'unknown-presence', reason: 'document not collected' } : documentValue(documents.get(documentFile)),
      );
      return;
    }
    case 'org-policy': {
      if (subject.kind !== 'org-policy') return;
      const { policyType, name, awsManaged, documentFile } = content.value;
      const id = registry.observe(
        { partition, accountId: null, region: null, entityType: 'org-policy', nativeId: subject.policyId, arn: null, uniqueId: 'not-applicable', alias: key('org-policy', subject.policyId) },
        obs.observationId,
        at,
        fr,
      );
      assert(id, 'org.policyType', present(policyType));
      // Display name only: never used to identify RCPFullAWSAccess or any policy (P4).
      assert(id, 'org.policyName', present(name));
      assert(id, 'org.awsManaged', reportedUnknown(awsManaged) ? { state: 'present-unknown-value' } : present(awsManaged));
      assert(
        id,
        'policy.document',
        documentFile === null ? { state: 'unknown-presence', reason: 'document not collected' } : documentValue(documents.get(documentFile)),
      );
      return;
    }
    case 'session': {
      if (subject.kind !== 'session') return;
      const id = registry.observe(
        { partition, accountId: arnAccount(subject.sessionArn), region: null, entityType: 'session', nativeId: subject.sessionArn, arn: subject.sessionArn, uniqueId: 'not-applicable', alias: key('session', subject.sessionArn) },
        obs.observationId,
        at,
        fr,
      );
      assert(id, 'sts.roleArn', present(content.value.roleArn));
      assert(id, 'sts.sessionName', present(content.value.sessionName));
      return;
    }
    case 'resource': {
      if (subject.kind !== 'resource') return;
      const id = registry.observe(
        {
          partition,
          accountId: arnAccount(subject.arn) ?? v.input.request.accountId,
          region: content.value.region,
          entityType: 'resource',
          nativeId: subject.arn,
          arn: subject.arn,
          uniqueId: 'not-applicable',
          alias: key('resource', subject.arn),
        },
        obs.observationId,
        at,
        fr,
      );
      assert(id, 'resource.type', present(subject.resourceType));
      for (const attribute of content.value.attributes) {
        const predicate = `resource.attr.${attribute.name}`;
        if (attribute.state === 'present') assert(id, predicate, present(attribute.value));
        else if (attribute.state === 'present-unknown-value') assert(id, predicate, { state: 'present-unknown-value' });
        else assert(id, predicate, { state: 'known-absent', justification: 'absent in the response' });
      }
      for (const association of content.value.networkAssociations) {
        assert(id, `resource.networkAssociation:${association.targetArn}`, present(association.targetArn));
      }
      return;
    }
    case 'policy-slot':
    case 'slot-listing':
      return; // handled by slot and listing passes
  }
}

function precedenceRank(config: IngestConfig, sourceId: string): number {
  const rank = config.sourcePrecedence.indexOf(sourceId);
  return rank < 0 ? Number.POSITIVE_INFINITY : rank;
}

function computeEffective(ctx: Context, conflicts: Conflict[]): EffectiveValue[] {
  const groups = new Map<string, EvidenceAssertion[]>();
  for (const a of ctx.assertions) {
    const key = `${a.subject}\u0000${a.predicate}`;
    const list = groups.get(key) ?? [];
    list.push(a);
    groups.set(key, list);
  }
  const effective: EffectiveValue[] = [];
  for (const key of [...groups.keys()].sort(compare)) {
    const all = groups.get(key) ?? [];
    const first = all[0];
    if (first === undefined) continue;
    const ids = all.map((a) => a.assertionId).sort(compare);
    const fresh = all.filter((a) => a.freshness === 'fresh');
    if (fresh.length === 0) {
      effective.push({
        subject: first.subject,
        predicate: first.predicate,
        value: { state: 'unknown-presence', reason: `no fresh evidence (${worstFreshness(all.map((a) => a.freshness))})` },
        basis: 'not-fresh',
        assertions: ids,
      });
      continue;
    }
    const byValue = new Map<string, EvidenceAssertion[]>();
    for (const a of fresh) {
      const text = canonicalText(a.value);
      const same = byValue.get(text);
      if (same === undefined) byValue.set(text, [a]);
      else same.push(a);
    }
    if (byValue.size === 1) {
      effective.push({
        subject: first.subject,
        predicate: first.predicate,
        value: fresh[0]?.value ?? first.value,
        basis: fresh.length === 1 ? 'single' : 'agreeing',
        assertions: fresh.map((a) => a.assertionId).sort(compare),
      });
      continue;
    }
    const values = [...byValue.entries()]
      .sort(([a], [b]) => compare(a, b))
      .map(([, list]) => {
        const sources = [...new Set(list.flatMap((a) => a.evidence.map((e) => ctx.sourceOf.get(e) ?? '')))].sort(compare);
        return {
          value: list[0]?.value ?? first.value,
          assertions: list.map((a) => a.assertionId).sort(compare),
          sources,
          rank: Math.min(...sources.map((s) => precedenceRank(ctx.config, s))),
        };
      });
    const best = Math.min(...values.map((v) => v.rank));
    const winners = values.filter((v) => v.rank === best);
    const winner = winners[0];
    const resolved = Number.isFinite(best) && winners.length === 1 && winner !== undefined;
    const winningSource = resolved ? (ctx.config.sourcePrecedence[best] ?? '') : '';
    conflicts.push({
      subject: first.subject,
      predicate: first.predicate,
      material: true,
      values: values.map(({ value, assertions, sources }) => ({ value, assertions, sources })),
      resolution: resolved ? { state: 'precedence', winningSource } : { state: 'unresolved', reason: 'no declared source precedence separates the values' },
    });
    effective.push(
      resolved
        ? { subject: first.subject, predicate: first.predicate, value: winner.value, basis: 'precedence', assertions: ids }
        : {
            subject: first.subject,
            predicate: first.predicate,
            value: { state: 'unknown-presence', reason: 'unresolved material conflict' },
            basis: 'conflict-unresolved',
            assertions: ids,
          },
    );
  }
  return effective;
}

function effectiveLookup(effective: readonly EffectiveValue[]): (subject: string, predicate: string) => EffectiveValue | undefined {
  const map = new Map(effective.map((e) => [`${e.subject}\u0000${e.predicate}`, e]));
  return (subject, predicate) => map.get(`${subject}\u0000${predicate}`);
}

/** P3 prerequisite: account role in its organization, from evidence only. */
function deriveAccountRoles(ctx: Context, effective: readonly EffectiveValue[]): void {
  const get = effectiveLookup(effective);
  const assertionsById = new Map(ctx.assertions.map((a) => [a.assertionId, a]));
  for (const identity of ctx.registry.identities().filter((i) => i.entityType === 'account')) {
    const used: EffectiveValue[] = [];
    const take = (subject: string, predicate: string): EffectiveValue | undefined => {
      const value = get(subject, predicate);
      if (value !== undefined) used.push(value);
      return value;
    };
    let value: AssertedValue;
    const membership = take(identity.identityId, 'org.membership');
    if (membership?.value.state === 'present' && membership.value.value === 'not-member') {
      value = present('standalone');
    } else if (membership?.value.state === 'present' && membership.value.value === 'member') {
      const orgId = take(identity.identityId, 'org.organizationId');
      const orgIdentity =
        orgId?.value.state === 'present' && typeof orgId.value.value === 'string'
          ? ctx.registry.resolve(aliasKey(identity.partition, 'organization', orgId.value.value)).identity
          : null;
      const management = orgIdentity === null ? undefined : take(orgIdentity, 'org.managementAccountId');
      if (management?.value.state === 'present' && typeof management.value.value === 'string') {
        value = present(management.value.value === identity.nativeId ? 'management' : 'member');
      } else {
        value = { state: 'unknown-presence', reason: 'management account of the organization not evidenced' };
      }
    } else {
      value = { state: 'unknown-presence', reason: 'organization membership not evidenced' };
    }
    const evidence = new Set<string>();
    for (const e of used) for (const id of e.assertions) for (const o of assertionsById.get(id)?.evidence ?? []) evidence.add(o);
    if (evidence.size === 0) for (const o of identity.evidence) evidence.add(o);
    const times = used.flatMap((e) => e.assertions.map((id) => assertionsById.get(id)?.observedAt ?? 'unknown'));
    ctx.assertions.push({
      assertionId: `derived/${identity.identityId}/org.accountRole`,
      subject: identity.identityId,
      predicate: 'org.accountRole',
      value,
      origin: 'derived',
      derivation: { ...RULE_ACCOUNT_ROLE },
      evidence: [...evidence].sort(compare),
      applicability: { partition: identity.partition, accountId: identity.accountId, region: null },
      observedAt: latest(times),
      freshness: 'fresh',
    });
  }
}

/**
 * Owner of a slot or listing observation: the incarnation that existed when
 * the observation was made (M1-R1). A principal owner pinned by unique id
 * resolves to exactly that incarnation, which may be historical.
 */
function ownerOf(ctx: Context, obs: SourceObservation, owner: TargetRef): { id: string; resolved: boolean } {
  const key = targetKey(obs.request.partition, owner);
  const pinned = owner.kind === 'principal' ? owner.uniqueId : null;
  const result = ctx.registry.resolveAt(key, obs.observedAt, obs.freshness, pinned);
  return result.identity === null ? { id: `unresolved:${key}`, resolved: false } : { id: result.identity, resolved: true };
}

function listingCompleteness(content: { pagination: { pagesFetched: number; truncated: boolean | 'unknown' }; filters: readonly unknown[]; partialResults: boolean | 'unknown' }): { completeness: 'complete' | 'incomplete' | 'unknown'; reasons: string[] } {
  const reasons: string[] = [];
  let unknown = false;
  if (content.pagination.truncated === true) reasons.push('truncated');
  if (content.pagination.truncated === 'unknown') {
    reasons.push('truncation unknown');
    unknown = true;
  }
  if (content.filters.length > 0) reasons.push('filtered');
  if (content.partialResults === true) reasons.push('partial results');
  if (content.partialResults === 'unknown') {
    reasons.push('partial results unknown');
    unknown = true;
  }
  if (content.pagination.pagesFetched === 0) reasons.push('no page fetched');
  if (reasons.length === 0) return { completeness: 'complete', reasons };
  return { completeness: unknown && reasons.every((r) => r.endsWith('unknown')) ? 'unknown' : 'incomplete', reasons };
}

/**
 * Listing coverage per owner and slot class (M1-R2). Every listing
 * observation is kept as a part. Items are the union of the usable parts, so
 * positive evidence is never dropped. Completeness is `complete` only when
 * every usable part agrees with the complete listing(s); disagreeing
 * complete listings, or items seen outside a complete listing, are a
 * material conflict and leave completeness unknown (no known absence).
 */
function buildListings(ctx: Context, validated: readonly ValidatedObservation[], conflicts: Conflict[]): ListingCoverage[] {
  const groups = new Map<string, { owner: string; slotClass: SlotClass; entries: { v: ValidatedObservation; obs: SourceObservation }[] }>();
  for (const v of validated) {
    const { subject } = v.input;
    if (subject.kind !== 'slot-listing') continue;
    const obs = inScope(ctx, v);
    if (obs === undefined) continue;
    const owner = ownerOf(ctx, obs, subject.owner).id;
    const key = `${owner}\u0000${subject.slotClass}`;
    const group = groups.get(key) ?? { owner, slotClass: subject.slotClass, entries: [] };
    group.entries.push({ v, obs });
    groups.set(key, group);
  }
  const itemText = (items: readonly SlotKey[]): string => canonicalText([...items.map((i) => canonicalText(i))].sort(compare));
  const existenceOf = ownerExistenceMap(ctx);
  const listings: ListingCoverage[] = [];
  for (const key of [...groups.keys()].sort(compare)) {
    const group = groups.get(key);
    if (group === undefined) continue;
    const entries = [...group.entries].sort((a, b) => compare(a.obs.observationId, b.obs.observationId));
    const evidence = entries.map((e) => e.obs.observationId);
    const listingId = `listing:${group.owner}:${group.slotClass}`;
    const parts = entries.map((e) => {
      const content = e.v.content?.kind === 'slot-listing' ? e.v.content.value : null;
      if (e.obs.status !== 'ok' || e.obs.freshness !== 'fresh' || content === null) {
        const why = e.obs.status !== 'ok' ? (e.obs.reason ?? e.obs.status) : e.obs.freshness !== 'fresh' ? `not fresh (${e.obs.freshness})` : 'no listing content';
        return { entry: e, content, part: { observationId: e.obs.observationId, usable: false, completeness: 'not-usable' as const, reasons: [why], itemCount: content?.items.length ?? 0 } };
      }
      const c = listingCompleteness(content);
      return { entry: e, content, part: { observationId: e.obs.observationId, usable: true, completeness: c.completeness, reasons: c.reasons, itemCount: content.items.length } };
    });
    const usable = parts.filter((p) => p.part.usable);
    const ownerExistence = existenceOf.get(group.owner) ?? 'unresolved';
    const base = { listingId, owner: group.owner, ownerExistence, slotClass: group.slotClass, evidence, parts: parts.map((p) => p.part) };
    if (usable.length === 0) {
      const latestEntry = [...entries].sort((a, b) => byRecency(a.obs, b.obs))[0];
      listings.push({
        ...base,
        status: latestEntry?.obs.status ?? 'error',
        completeness: 'unknown',
        reasons: parts.flatMap((p) => p.part.reasons),
        pagination: null,
        filters: [],
        partialResults: null,
        items: [],
        freshness: worstFreshness(entries.map((e) => e.obs.freshness)),
        applicability: applicabilityOf(ownerExistence, worstFreshness(entries.map((e) => e.obs.freshness))),
      });
      continue;
    }
    const union = new Map<string, SlotKey>();
    for (const p of usable) for (const item of p.content?.items ?? []) union.set(canonicalText(item), item);
    const items = [...union.entries()].sort(([a], [b]) => compare(a, b)).map(([, item]) => item);
    const complete = usable.filter((p) => p.part.completeness === 'complete');
    const completeSets = new Set(complete.map((p) => itemText(p.content?.items ?? [])));
    const completeItems = new Set(complete.flatMap((p) => (p.content?.items ?? []).map((i) => canonicalText(i))));
    const outside = complete.length > 0 && [...union.keys()].some((k) => !completeItems.has(k));
    let completeness: ListingCoverage['completeness'];
    let reasons: string[];
    if (completeSets.size > 1 || outside) {
      completeness = 'unknown';
      reasons = [completeSets.size > 1 ? 'conflicting complete listings' : 'items listed outside a complete listing'];
      const byText = new Map<string, typeof usable>();
      for (const p of usable) {
        const text = itemText(p.content?.items ?? []);
        byText.set(text, [...(byText.get(text) ?? []), p]);
      }
      conflicts.push({
        subject: listingId,
        predicate: 'listing.items',
        material: true,
        values: [...byText.entries()]
          .sort(([a], [b]) => compare(a, b))
          .map(([text, list]) => ({
            value: present(text),
            assertions: list.map((p) => p.part.observationId).sort(compare),
            sources: [...new Set(list.map((p) => p.entry.obs.sourceId))].sort(compare),
          })),
        resolution: { state: 'unresolved', reason: reasons[0] ?? 'listing contradiction' },
      });
    } else if (complete.length > 0) {
      completeness = 'complete';
      reasons = [];
    } else {
      completeness = usable.some((p) => p.part.completeness === 'incomplete') ? 'incomplete' : 'unknown';
      reasons = [...new Set(usable.flatMap((p) => p.part.reasons))].sort(compare);
    }
    const single = usable.length === 1 ? usable[0]?.content : null;
    listings.push({
      ...base,
      status: 'ok',
      completeness,
      reasons,
      pagination: single?.pagination ?? null,
      filters: single?.filters ?? [],
      partialResults: single?.partialResults ?? null,
      items,
      freshness: 'fresh',
      applicability: applicabilityOf(ownerExistence, 'fresh'),
    });
  }
  return listings;
}

/** Existence of each identity at the analysis time; an owner id that is not an identity is unresolved. */
function ownerExistenceMap(ctx: Context): Map<string, PolicySlot['ownerExistence']> {
  return new Map<string, PolicySlot['ownerExistence']>(ctx.registry.identities().map((i) => [i.identityId, i.existence] as const));
}

function slotKeyText(key: SlotKey): string {
  return canonicalText(key);
}

/**
 * Policy slots, and the listings as corrected by direct slot evidence
 * (M1-R2.1): a fresh, in-scope direct observation of a slot that a complete
 * listing omits contradicts that listing. The contradiction is a material
 * unresolved Conflict (`listing.completeness`), the listing completeness
 * becomes `unknown`, and the listing justifies no known absence. Every
 * observation is kept.
 */
function buildSlots(
  ctx: Context,
  validated: readonly ValidatedObservation[],
  observedListings: readonly ListingCoverage[],
  documents: ReadonlyMap<string, DocumentDisposition>,
  conflicts: Conflict[],
): { slots: PolicySlot[]; listings: ListingCoverage[] } {
  interface Draft {
    owner: string;
    ownerResolved: boolean;
    slotClass: SlotClass;
    slotKey: SlotKey;
    entries: { obs: SourceObservation; content: SlotDocument | null }[];
  }
  const drafts = new Map<string, Draft>();
  const keyOf = (owner: string, slotClass: SlotClass, slotKey: SlotKey): string => `${owner}\u0000${slotClass}\u0000${slotKeyText(slotKey)}`;
  for (const v of validated) {
    const { subject } = v.input;
    if (subject.kind !== 'policy-slot') continue;
    const obs = inScope(ctx, v);
    if (obs === undefined) continue;
    const owner = ownerOf(ctx, obs, subject.owner);
    const key = keyOf(owner.id, subject.slotClass, subject.slotKey);
    const draft = drafts.get(key) ?? { owner: owner.id, ownerResolved: owner.resolved, slotClass: subject.slotClass, slotKey: subject.slotKey, entries: [] };
    let content: SlotDocument | null = null;
    if (v.content?.kind === 'policy-slot') {
      const { documentFile, attachedPolicy } = v.content.value;
      if (documentFile !== null) {
        const disposition = documents.get(documentFile);
        content =
          disposition === undefined
            ? { state: 'none', reason: 'document disposition missing' }
            : { state: 'document', document: disposition };
      } else if (attachedPolicy !== null) {
        content = { state: 'attached-policy', target: attachedPolicy };
      }
    }
    draft.entries.push({ obs, content });
    drafts.set(key, draft);
  }
  // The slots and the listing of one owner and class are found by name: a bundle may hold many of each.
  const groupOf = (x: { readonly owner: string; readonly slotClass: SlotClass }): string => `${x.owner}\u0000${x.slotClass}`;
  const observedSlots = new Map<string, Draft[]>();
  for (const d of drafts.values()) {
    const group = observedSlots.get(groupOf(d));
    if (group === undefined) observedSlots.set(groupOf(d), [d]);
    else group.push(d);
  }
  const listings = observedListings.map((listing): ListingCoverage => {
    if (listing.completeness !== 'complete') return listing;
    const listedKeys = new Set(listing.items.map((i) => slotKeyText(i)));
    const contradicting = (observedSlots.get(groupOf(listing)) ?? [])
      .filter((d) => !listedKeys.has(slotKeyText(d.slotKey)))
      .flatMap((d) => d.entries.filter((e) => e.obs.status === 'ok' && e.obs.freshness === 'fresh').map((e) => ({ key: slotKeyText(d.slotKey), obs: e.obs })))
      .sort((a, b) => compare(a.obs.observationId, b.obs.observationId));
    if (contradicting.length === 0) return listing;
    const completeParts = listing.parts.filter((p) => p.usable && p.completeness === 'complete').map((p) => p.observationId);
    const byKey = new Map<string, typeof contradicting>();
    for (const c of contradicting) {
      const same = byKey.get(c.key);
      if (same === undefined) byKey.set(c.key, [c]);
      else same.push(c);
    }
    conflicts.push({
      subject: listing.listingId,
      predicate: 'listing.completeness',
      material: true,
      values: [
        { value: present('complete'), assertions: completeParts, sources: [...new Set(completeParts.map((o) => ctx.sourceOf.get(o) ?? ''))].sort(compare) },
        ...[...byKey].map(([key, list]) => ({
          value: present(`unlisted slot observed present: ${key}`),
          assertions: list.map((c) => c.obs.observationId),
          sources: [...new Set(list.map((c) => c.obs.sourceId))].sort(compare),
        })),
      ],
      resolution: { state: 'unresolved', reason: 'direct slot evidence contradicts a complete listing' },
    });
    return { ...listing, completeness: 'unknown', reasons: [...listing.reasons, 'contradicted by direct slot evidence'] };
  });
  const completeListings = new Map<string, ListingCoverage>();
  /** The first usable listing of each owner and class, with the keys that it lists. */
  const usableListings = new Map<string, { readonly listing: ListingCoverage; readonly keys: ReadonlySet<string> }>();
  for (const listing of listings) {
    if (listing.completeness === 'complete') completeListings.set(groupOf(listing), listing);
    // Listed slots exist even when no slot observation was collected.
    if (listing.status === 'ok') {
      if (!usableListings.has(groupOf(listing))) usableListings.set(groupOf(listing), { listing, keys: new Set(listing.items.map((i) => slotKeyText(i))) });
      for (const item of listing.items) {
        const key = keyOf(listing.owner, listing.slotClass, item);
        if (!drafts.has(key)) {
          drafts.set(key, { owner: listing.owner, ownerResolved: !listing.owner.startsWith('unresolved:'), slotClass: listing.slotClass, slotKey: item, entries: [] });
        }
      }
    }
  }
  const existenceOf = ownerExistenceMap(ctx);
  const slots: PolicySlot[] = [];
  for (const key of [...drafts.keys()].sort(compare)) {
    const draft = drafts.get(key);
    if (draft === undefined) continue;
    const ownerExistence = existenceOf.get(draft.owner) ?? 'unresolved';
    // The observed status is kept; whether it applies now is recorded separately (M1-R1.1).
    const push = (slot: Omit<PolicySlot, 'applicability'>): void => {
      slots.push({ ...slot, applicability: applicabilityOf(ownerExistence, slot.freshness) });
    };
    const listing = completeListings.get(groupOf(draft));
    const usable = usableListings.get(groupOf(draft));
    const anyListing = usable?.listing;
    const listed = usable?.keys.has(slotKeyText(draft.slotKey)) ?? false;
    const fresh = draft.entries.filter((e) => e.obs.freshness === 'fresh');
    const presentEntries = fresh.filter((e) => e.obs.status === 'ok');
    const absentEntries = fresh.filter((e) => e.obs.status === 'evidenced-absent');
    const evidence = [
      ...new Set([
        ...draft.entries.map((e) => e.obs.observationId),
        ...(listed ? (anyListing?.evidence ?? []) : []),
        ...(listing?.evidence ?? []),
      ]),
    ].sort(compare);
    if (evidence.length === 0) throw new Error('internal: slot without evidence');
    const slotFreshness: Freshness =
      draft.entries.length === 0
        ? (anyListing?.freshness ?? 'fresh')
        : fresh.length > 0
          ? 'fresh'
          : worstFreshness(draft.entries.map((e) => e.obs.freshness));
    const base = {
      slotId: `slot:${draft.owner}:${draft.slotClass}:${slotKeyText(draft.slotKey)}`,
      owner: draft.owner,
      ownerResolution: draft.ownerResolved ? ('resolved' as const) : ('unresolved' as const),
      ownerExistence,
      slotClass: draft.slotClass,
      slotKey: draft.slotKey,
      observedAt: latest(draft.entries.map((e) => e.obs.observedAt)),
      freshness: slotFreshness,
      evidence,
    };
    const byContent = new Map<string, typeof presentEntries>();
    for (const e of presentEntries) {
      const text = canonicalText(e.content);
      const same = byContent.get(text);
      if (same === undefined) byContent.set(text, [e]);
      else same.push(e);
    }
    const content: SlotDocument = presentEntries[0]?.content ?? draft.entries.find((e) => e.content !== null)?.content ?? { state: 'none', reason: 'no content observed' };
    const presentSignals = presentEntries.length > 0 || listed;
    const absentSignals = absentEntries.length > 0 || (listing !== undefined && !listed);
    if (presentSignals && absentSignals) {
      conflicts.push({
        subject: base.slotId,
        predicate: 'slot.presence',
        material: true,
        values: [
          { value: { state: 'present', value: 'present' }, assertions: [base.slotId], sources: [...new Set([...presentEntries.map((e) => e.obs.sourceId), ...(listed ? (anyListing?.evidence ?? []).map((o) => ctx.sourceOf.get(o) ?? '') : [])])].sort(compare) },
          { value: { state: 'known-absent', justification: 'not-found or complete listing' }, assertions: [base.slotId], sources: [...new Set([...absentEntries.map((e) => e.obs.sourceId), ...(listing !== undefined && !listed ? listing.evidence.map((o) => ctx.sourceOf.get(o) ?? '') : [])])].sort(compare) },
        ],
        resolution: { state: 'unresolved', reason: 'slot presence evidence conflicts' },
      });
      push({ ...base, status: 'unknown', reason: 'conflicting presence evidence', content, absenceJustification: null });
      continue;
    }
    if (presentSignals) {
      if (byContent.size > 1) {
        conflicts.push({
          subject: base.slotId,
          predicate: 'slot.content',
          material: true,
          values: [...byContent].map(([text, matching]) => ({
            value: { state: 'present' as const, value: text },
            assertions: matching.map((e) => e.obs.observationId).sort(compare),
            sources: [...new Set(matching.map((e) => e.obs.sourceId))].sort(compare),
          })),
          resolution: { state: 'unresolved', reason: 'different contents observed for one slot' },
        });
        push({ ...base, status: 'present-content-unknown', reason: 'conflicting slot contents', content: { state: 'none', reason: 'conflicting contents' }, absenceJustification: null });
        continue;
      }
      if (presentEntries.length === 0) {
        push({ ...base, status: 'present-content-unknown', reason: 'listed; content not collected', content: { state: 'none', reason: 'not collected' }, absenceJustification: null });
        continue;
      }
      const unusable =
        content.state === 'document' && content.document.state !== 'accepted'
          ? `document ${content.document.state}${content.document.state === 'rejected' ? `: ${content.document.code}` : `: ${content.document.reason}`}`
          : null;
      push({ ...base, status: unusable === null ? 'present' : 'present-content-unknown', reason: unusable, content, absenceJustification: null });
      continue;
    }
    if (absentEntries.length > 0) {
      push({ ...base, status: 'known-absent', reason: null, content: { state: 'none', reason: 'absent' }, absenceJustification: { kind: 'not-found-response', evidence: absentEntries.map((e) => e.obs.observationId).sort(compare) } });
      continue;
    }
    if (listing !== undefined) {
      push({ ...base, status: 'known-absent', reason: null, content: { state: 'none', reason: 'absent' }, absenceJustification: { kind: 'complete-listing', evidence: listing.evidence } });
      continue;
    }
    const why = draft.entries.map((e) => (e.obs.freshness !== 'fresh' ? `not fresh (${e.obs.freshness})` : (e.obs.reason ?? e.obs.status)));
    push({ ...base, status: 'unknown', reason: why.join('; ') || 'no usable evidence', content, absenceJustification: null });
  }
  return { slots, listings };
}

function buildCoverage(ctx: Context, listings: readonly ListingCoverage[]): CoverageEntry[] {
  const cells = new Map<string, SourceObservation[]>();
  const analysed = [...ctx.observations.values()].filter((o) => o.scope.state === 'in-scope');
  for (const obs of analysed) {
    const key = canonicalText([obs.evidenceClass, obs.request.partition, obs.request.accountId, obs.request.region, obs.subjectKey]);
    const cell = cells.get(key);
    if (cell === undefined) cells.set(key, [obs]);
    else cell.push(obs);
  }
  const listingOf = new Map<string, ListingCoverage>();
  for (const listing of listings) for (const id of listing.evidence) if (!listingOf.has(id)) listingOf.set(id, listing);
  const entries: CoverageEntry[] = [];
  for (const key of [...cells.keys()].sort(compare)) {
    const list = cells.get(key) ?? [];
    const first = list[0];
    if (first === undefined) continue;
    const fresh = list.filter((o) => o.freshness === 'fresh');
    const pick = fresh.find((o) => o.status === 'ok') ?? fresh.find((o) => o.status === 'evidenced-absent') ?? [...list].sort(byRecency)[0] ?? first;
    let completeness: CoverageEntry['completeness'] = 'not-applicable';
    if (first.evidenceClass === 'slot-listing') {
      const listing = listingOf.get(first.observationId);
      // Coverage reports the completeness that applies at the analysis time.
      completeness = listing === undefined ? 'unknown' : currentListingCompleteness(listing);
    }
    entries.push({
      evidenceClass: first.evidenceClass,
      partition: first.request.partition,
      accountId: first.request.accountId,
      region: first.request.region,
      selector: first.subjectKey,
      status: pick.status,
      reason: pick.freshness === 'fresh' ? pick.reason : `${pick.reason ?? pick.status}; evidence not fresh (${pick.freshness})`,
      completeness,
      freshness: pick.freshness,
      observedAt: pick.observedAt,
      evidence: list.map((o) => o.observationId).sort(compare),
    });
  }
  // Declared scope cells with no observation at all are explicit gaps.
  const { scope } = ctx.config;
  for (const accountId of scope.accountIds) {
    for (const evidenceClass of scope.evidenceClasses) {
      const regions: (string | null)[] = evidenceClass === 'resource' ? (scope.regions.length > 0 ? scope.regions : [null]) : [null];
      for (const region of regions) {
        const seen = analysed.some(
          (o) => o.evidenceClass === evidenceClass && o.request.accountId === accountId && (region === null || o.request.region === region),
        );
        if (!seen) {
          entries.push({
            evidenceClass,
            partition: scope.partition,
            accountId,
            region,
            selector: '*',
            status: 'not-attempted',
            reason: 'no observation in the declared scope',
            completeness: 'unknown',
            freshness: 'not-applicable',
            observedAt: 'unknown',
            evidence: [],
          });
        }
      }
    }
  }
  return entries;
}

function buildBlockers(observations: readonly SourceObservation[], conflicts: readonly Conflict[], slots: readonly PolicySlot[], listings: readonly ListingCoverage[], identities: ReturnType<IdentityRegistry['identities']>, coverage: readonly CoverageEntry[]): Blocker[] {
  const blockers: Blocker[] = [];
  const add = (code: string, message: string, evidence: string[]): void => {
    if (evidence.length > 0) blockers.push({ code, message, evidence: [...new Set(evidence)].sort(compare) });
  };
  add('emulator-gap', 'observations from operations the emulator does not implement faithfully', observations.filter((o) => o.reason?.startsWith('emulator-gap') === true).map((o) => o.observationId));
  add('collection-access-denied', 'collection was denied; coverage gap, not an IAM decision', observations.filter((o) => o.status === 'access-denied').map((o) => o.observationId));
  add('collection-error', 'collection errors or not-attempted requests', observations.filter((o) => (o.status === 'error' && o.reason?.startsWith('emulator-gap') !== true) || o.status === 'not-attempted').map((o) => o.observationId));
  add('evidence-not-fresh', 'stale, time-unknown or post-analysis evidence not used as current', observations.filter((o) => o.freshness !== 'fresh').map((o) => o.observationId));
  add('unresolved-conflict', 'material conflicts without a declared precedence', conflicts.filter((c) => c.resolution.state === 'unresolved').map((c) => `${c.subject} ${c.predicate}`));
  add('rejected-document', 'policy documents rejected or not retained', observations.flatMap((o) => o.documents.filter((d) => d.state !== 'accepted').map((d) => `${o.observationId}:${d.file}`)));
  add('slot-unknown', 'policy slots with unknown status or content', slots.filter((s) => s.status === 'unknown' || s.status === 'present-content-unknown').map((s) => s.slotId));
  add('listing-incomplete', 'listings that are not complete', listings.filter((l) => l.completeness !== 'complete').map((l) => l.listingId));
  add(
    'not-currently-applicable',
    'slots and listings whose observed state does not apply at the analysis time (owner historical, unresolved or of unknown existence, or evidence not fresh)',
    [...slots.filter((x) => x.applicability.state !== 'current').map((x) => x.slotId), ...listings.filter((l) => l.applicability.state !== 'current').map((l) => l.listingId)],
  );
  add('identity-unresolved', 'identities in conflict or ambiguous', identities.filter((i) => i.lifecycle === 'conflicting').map((i) => i.identityId));
  add(
    'identity-existence-unknown',
    'identities whose current existence is not supported by fresh evidence',
    identities.filter((i) => i.lifecycle !== 'conflicting' && i.existence === 'unknown').map((i) => i.identityId),
  );
  add('scope-gap', 'declared scope cells without observation', coverage.filter((c) => c.selector === '*').map((c) => `${c.evidenceClass}:${c.accountId ?? '-'}:${c.region ?? '-'}`));
  return blockers.sort((a, b) => compare(a.code, b.code));
}

export function normalize(input: NormalizeInput): Snapshot {
  const { validated, bundleRaw, config, documents } = input;
  const ctx: Context = {
    config,
    registry: new IdentityRegistry(),
    assertions: [],
    observations: new Map(),
    sourceOf: new Map(),
  };
  for (const v of validated.observations) {
    const acquired = acquisitionStatus(v.input, v.source);
    const evidenceClass = evidenceClassOf(v.input.subject);
    const files: string[] = [];
    if (v.content?.kind === 'managed-policy' || v.content?.kind === 'org-policy' || v.content?.kind === 'policy-slot') {
      if (v.content.value.documentFile !== null) files.push(v.content.value.documentFile);
    }
    const dispositions = files.map((file) => documents.get(file) ?? { state: 'not-retained' as const, file, reason: 'unreadable' as const, observedSize: null, message: 'no disposition recorded' });
    // A document that could not be acquired (refused path, missing, unreadable) makes the
    // observation an acquisition failure, not usable evidence. A document over the
    // retention bound or rejected by the parser leaves the observation usable with
    // unknown content.
    const failed = dispositions.filter((d) => d.state === 'not-retained' && d.reason !== 'over-retention-bound');
    const { status, reason } =
      acquired.status === 'ok' && failed.length > 0
        ? { status: 'error' as const, reason: failed.map((d) => `document-acquisition-failed: ${d.file} (${d.state === 'not-retained' ? d.reason : d.state})`).join('; ') }
        : acquired;
    const obs: SourceObservation = {
      observationId: v.input.observationId,
      sourceId: v.source.sourceId,
      sourceKind: v.source.sourceKind,
      sourceVersion: `${v.source.tool}@${v.source.toolVersion}`,
      quality: quality(v.source),
      request: v.input.request,
      evidenceClass,
      subjectKey: canonicalText(v.input.subject),
      transport: v.input.transport,
      status,
      reason,
      observedAt: v.input.observedAt,
      collectedAt: v.input.collectedAt,
      freshness: freshness(config, evidenceClass, v.input.observedAt),
      origin: 'synthetic',
      bundleRaw,
      rawPointer: `/observations/${String(v.index)}`,
      documents: dispositions,
      scope: scopeOf(config, v),
    };
    ctx.observations.set(obs.observationId, obs);
    ctx.sourceOf.set(obs.observationId, obs.sourceId);
  }
  for (const v of validated.observations) {
    const obs = inScope(ctx, v);
    if (obs !== undefined) ingestObservation(ctx, v, obs, documents);
  }
  const conflicts: Conflict[] = [];
  const observedEffective = computeEffective(ctx, []);
  deriveAccountRoles(ctx, observedEffective);
  const effective = computeEffective(ctx, conflicts);
  const observedListings = buildListings(ctx, validated.observations, conflicts);
  const { slots: policySlots, listings } = buildSlots(ctx, validated.observations, observedListings, documents, conflicts);
  const coverage = buildCoverage(ctx, listings);
  const identities = ctx.registry.identities();
  const observations = [...ctx.observations.values()].sort((a, b) => compare(a.observationId, b.observationId));
  const analysed = observations.filter((o) => o.scope.state === 'in-scope');
  return {
    schema: SNAPSHOT_SCHEMA,
    analysisAsOf: config.analysisAsOf,
    semanticConfigDigest: input.semanticConfigDigest,
    bundleId: validated.bundle.bundleId,
    bundleRaw,
    scope: config.scope,
    normalizer: { name: 'stratovigil-normalizer', version: NORMALIZER_VERSION },
    observations,
    identities,
    aliases: ctx.registry.resolutions(),
    assertions: [...ctx.assertions].sort((a, b) => compare(a.assertionId, b.assertionId)),
    effective,
    policySlots,
    listings,
    coverage,
    conflicts: conflicts.sort((a, b) => compare(`${a.subject}\u0000${a.predicate}`, `${b.subject}\u0000${b.predicate}`)),
    blockers: buildBlockers(analysed, conflicts, policySlots, listings, identities, coverage),
  };
}
