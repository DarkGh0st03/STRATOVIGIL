// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Offline access review summary (group evidence extension v0.1).
 *
 * A deterministic, read-only projection of one `GroupEvidence` artefact for
 * an authorised access review: the observed groups, their documented members
 * and policy attachments with exact document references, what is missing or
 * contradictory, and the scope limitations. It reports evidence coverage
 * only. It computes no access, no effective permission and no authorisation
 * decision, and it never turns missing evidence into an empty inventory.
 */
import { ACCESS_REVIEW_SUMMARY_SCHEMA } from '../domain/index.js';
import type {
  AccessReviewSummary,
  CanonicalRef,
  GroupEvidence,
  GroupReview,
  InventoryState,
  MembershipInventory,
  PolicyInventory,
} from '../domain/index.js';

/** Fixed limitations reported with every summary (see the model documentation). */
export const ACCESS_REVIEW_LIMITATIONS: readonly string[] = [
  'synthetic offline evidence only: no live collection, no AWS credentials, no API calls',
  'evidence coverage only: no policy is evaluated and no effective permission or authorisation decision is computed',
  'policy documents are taken as decoded JSON files; IAM returns URL-encoded documents (RFC 3986) and decoding is outside this scope',
  'policy grammar is not validated (well-formed JSON within bounds only)',
  'groups are reviewed as membership and administrative entities; they are not principals and cannot be named in a policy Principal',
  'user policies, permissions boundaries, SCPs, RCPs, resource and session policies are outside this summary',
  'membership is never inferred from the structural graph, the M1 snapshot or display names',
  'a missing, partial, stale or contradicted inventory is reported as such, never as an empty one',
  'a document is complete only when every current observation of it is accepted with one canonical content; canonically equal documents with different bytes keep separate raw references',
];

const COMPLETE: ReadonlySet<InventoryState> = new Set(['complete-empty', 'complete-non-empty']);
const compare = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function counts(states: readonly InventoryState[]): { state: string; count: number }[] {
  const m = new Map<string, number>();
  for (const s of states) m.set(s, (m.get(s) ?? 0) + 1);
  return [...m.entries()].map(([state, count]) => ({ state, count })).sort((a, b) => compare(a.state, b.state));
}

function missing(): { state: InventoryState; reason: string } {
  return { state: 'unknown', reason: 'no inventory' };
}

export function accessReviewSummary(evidence: GroupEvidence, ref: CanonicalRef): AccessReviewSummary {
  const membershipOf = new Map<string, MembershipInventory>();
  for (const m of evidence.memberships) if (m.owner.identity !== null) membershipOf.set(m.owner.identity, m);
  const policyOf = new Map<string, PolicyInventory>();
  for (const p of evidence.policyInventories) if (p.owner.identity !== null) policyOf.set(`${p.policyClass}|${p.owner.identity}`, p);

  const uniqueIds = new Map(evidence.identities.map((i) => [i.identityId, i.uniqueId]));
  const blockersOf = new Map<string, GroupEvidence['blockers']>();
  for (const b of evidence.blockers) {
    const inventory = b.subject.split('|')[0] ?? '';
    const own = blockersOf.get(inventory);
    if (own === undefined) blockersOf.set(inventory, [b]);
    else own.push(b);
  }

  const groups: GroupReview[] = evidence.identities
    .filter((i) => i.entityType === 'group')
    .sort((a, b) => compare(a.identityId, b.identityId))
    .map((g) => {
      const m = membershipOf.get(g.identityId);
      const inline = policyOf.get(`group-inline|${g.identityId}`);
      const managed = policyOf.get(`group-managed-attachment|${g.identityId}`);
      const inventories = new Set([m?.inventoryId, inline?.inventoryId, managed?.inventoryId].filter((x): x is string => x !== undefined));
      const blockers = [...inventories]
        .flatMap((id) => blockersOf.get(id) ?? [])
        .map((b) => ({ code: b.code, message: `${b.subject.includes('|') ? `${b.subject.split('|').slice(1).join('|')}: ` : ''}${b.message}` }));
      const members = (m?.members ?? []).map((e) => ({ arn: e.user.arn, userId: e.listedUserId, attribution: e.attribution }));
      const membershipState = m === undefined ? missing() : { state: m.state, reason: m.stateReason };
      const membershipComplete = COMPLETE.has(membershipState.state) && members.every((e) => e.attribution === 'current');
      const inlineState = inline === undefined ? missing() : { state: inline.state, reason: inline.stateReason };
      const managedState = managed === undefined ? missing() : { state: managed.state, reason: managed.stateReason };
      const inventoryComplete = COMPLETE.has(inlineState.state) && COMPLETE.has(managedState.state);
      const documentsComplete =
        inventoryComplete &&
        (inline?.inline ?? []).every((i) => i.document.state === 'accepted') &&
        (managed?.managed ?? []).every((x) => x.policy.existence === 'current' && x.defaultVersion.state === 'known' && x.document.state === 'accepted');
      return {
        group: g.identityId,
        arn: g.arn,
        groupId: g.uniqueId,
        existence: g.existence,
        membership: { ...membershipState, members, evidenceComplete: membershipComplete },
        policies: {
          inline: {
            ...inlineState,
            items: (inline?.inline ?? []).map((i) => ({ policyName: i.policyName, document: i.document.state, canonical: i.document.canonical?.sha256 ?? null, raw: i.document.raw.map((r) => r.raw.sha256) })),
          },
          managed: {
            ...managedState,
            items: (managed?.managed ?? []).map((x) => ({
              policyArn: x.policyArn,
              policyId: x.policy.identity === null ? 'unresolved' : (uniqueIds.get(x.policy.identity) ?? 'unknown'),
              defaultVersionId: x.defaultVersion.versionId,
              document: x.document.state,
              canonical: x.document.canonical?.sha256 ?? null,
              raw: x.document.raw.map((r) => r.raw.sha256),
            })),
          },
          inventoryComplete,
          documentsComplete,
        },
        blockers: blockers.sort((a, b) => compare(`${a.code}|${a.message}`, `${b.code}|${b.message}`)),
      };
    });

  const unattributed = [...evidence.memberships, ...evidence.policyInventories]
    .filter((i) => i.owner.identity === null)
    .map((i) => ({ inventoryId: i.inventoryId, arn: i.owner.arn, reason: i.owner.reason }))
    .sort((a, b) => compare(a.inventoryId, b.inventoryId));

  return {
    schema: ACCESS_REVIEW_SUMMARY_SCHEMA,
    analysisAsOf: evidence.analysisAsOf,
    scope: evidence.scope,
    groupEvidence: ref,
    component: evidence.component,
    groups,
    unattributed,
    conflicts: evidence.conflicts.length,
    evidenceCoverage: {
      groupsObserved: groups.length,
      groupsCurrent: groups.filter((g) => g.existence === 'current').length,
      membershipStates: counts(groups.map((g) => g.membership.state)),
      inlineInventoryStates: counts(groups.map((g) => g.policies.inline.state)),
      managedInventoryStates: counts(groups.map((g) => g.policies.managed.state)),
      membershipEvidenceComplete: groups.filter((g) => g.membership.evidenceComplete).length,
      policyEvidenceComplete: groups.filter((g) => g.policies.documentsComplete).length,
      reviewEvidenceComplete: groups.filter((g) => g.existence === 'current' && g.membership.evidenceComplete && g.policies.documentsComplete).length,
      outOfScopeObservations: evidence.observations.filter((o) => o.scope.state === 'out-of-scope').length,
    },
    decisionCoverage: {
      status: 'not-assessed',
      reason: 'the access review reports evidence coverage only; authorisation decision coverage (M2b normative, M3 path validation) is a separate measure and is unchanged by this extension',
    },
    limitations: [...ACCESS_REVIEW_LIMITATIONS],
  };
}
