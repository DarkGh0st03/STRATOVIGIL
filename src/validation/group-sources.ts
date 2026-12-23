// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The policies an IAM user has from its groups, for the resolver (M4c; MC1).
 *
 * The caller supplies normalized group evidence together with the group
 * adapter output that was made from it and from the snapshot. The two are
 * checked against each other and against the snapshot before any membership
 * is read; a mismatch is an input error, never an unknown.
 *
 * For one user, `policiesOf` gives the policies that are known to apply and
 * says whether they are all of them. They are only when the evidence is about
 * this incarnation of the user (one ARN and one unique identifier on both
 * sides), `assessGroupPolicyApplicability` calls the set complete, and every
 * policy has an accepted document and, when it is managed, a known default
 * version. Everything else is a reason. A policy of an incomplete set is
 * still known to apply: an explicit denial in it holds.
 *
 * Freshness was judged by the normalizer, at the analysis time of the
 * snapshot. The assessment that the views need uses the same instant and the
 * longest age the contract admits, so it adds nothing to that judgement.
 */
import {
  STATE_FRESHNESS_CONTRACT_VERSION,
  STATE_FRESHNESS_POLICY_SCHEMA,
  GroupEvidence,
  type DocumentSource,
  type GroupOverlayAdapterOutput,
  type PolicyDocumentRef,
  type PolicySource,
  type ScopedIdentity,
  type Snapshot,
  type StateFreshnessAssessment,
} from '../domain/index.js';
import { assessAdapterFreshness, assessGroupPolicyApplicability, bindGroupMembershipEvidence, validateGroupAdapterOutput, type GroupMembershipEvidence, type IncompletenessReason } from '../evidence/index.js';
import { canonicalDigest } from '../foundation/index.js';

/** Group evidence as a caller supplies it. */
export interface GroupEvidenceSupply {
  /** Normalized group evidence (`group-evidence/v0.2`). */
  readonly evidence: unknown;
  /** The group adapter output made from that evidence and from the snapshot. */
  readonly output: unknown;
}

/** One policy of one group of the user. */
export interface GroupPolicyFound {
  readonly entryId: string;
  readonly source: Extract<PolicySource, { kind: 'group-inline' | 'group-managed' }>;
  readonly document: PolicyDocumentRef;
  readonly documentSources: DocumentSource[];
  readonly evidence: readonly string[];
}
export interface ManagedPolicySaid {
  readonly policyArn: string;
  readonly policyIdentity: string | null;
  readonly versionId: string | null;
  readonly sha256: string | null;
  /** The group evidence contradicts itself about the policy. */
  readonly contradicted: boolean;
}
export interface GroupPoliciesOfUser {
  readonly policies: readonly GroupPolicyFound[];
  /** Why the policies are not known to be all; empty when they are. */
  readonly reasons: readonly string[];
  readonly evidence: readonly string[];
}

type Inventory = GroupEvidence['policyInventories'][number];
type DocumentEvidence = Inventory['inline'][number]['document'];

const LONGEST_AGE_SECONDS = 31_536_000;

/** The marks `(conflict, …)` are read by the uncertainty report. */
function textOf(r: IncompletenessReason): string {
  switch (r.kind) {
    case 'analysis-time-differs':
      return `the group evidence is for ${r.evidenceAsOf}, the analysis for ${r.analysisAsOf}`;
    case 'user-groups-open':
      return `the groups of the user are not completely known (${r.reason})`;
    case 'membership-indeterminate':
      return r.reason === 'membership-unknown' ? `whether the user is a member of ${r.group} is not established` : `whether the user is a member of ${r.group} is not established (conflict, ${r.reason})`;
    case 'policy-inventory-open':
      return `the policies (${r.slotClass}) of ${r.group} are not completely known (${r.reason})`;
    case 'policy-indeterminate':
      return `a policy (${r.slotClass}) of ${r.group} is ${r.status}`;
  }
}

/** Group evidence bound to one snapshot. Made only by `prepareGroupSources`. */
export class GroupSources {
  /** RFC 8785 digest of the group evidence. */
  readonly evidenceDigest: string;
  /** RFC 8785 digest of the snapshot the evidence was joined to. */
  readonly snapshotDigest: string;
  readonly #evidence: GroupEvidence;
  readonly #output: GroupOverlayAdapterOutput;
  readonly #bound: GroupMembershipEvidence;
  readonly #assessment: StateFreshnessAssessment;

  private constructor(evidence: GroupEvidence, output: GroupOverlayAdapterOutput, bound: GroupMembershipEvidence, assessment: StateFreshnessAssessment) {
    this.evidenceDigest = bound.evidenceDigest;
    this.snapshotDigest = output.m1.input.snapshotDigest;
    this.#evidence = evidence;
    this.#output = output;
    this.#bound = bound;
    this.#assessment = assessment;
  }

  static prepare(supply: GroupEvidenceSupply, snapshot: Snapshot): { readonly ok: true; readonly value: GroupSources } | { readonly ok: false; readonly issues: readonly string[] } {
    const no = (what: string, issues: readonly { readonly code: string; readonly message: string }[] = []): { readonly ok: false; readonly issues: readonly string[] } => ({ ok: false, issues: [`groups: ${what}`, ...issues.slice(0, 8).map((i) => `groups: ${i.code}: ${i.message}`)] });
    const output = validateGroupAdapterOutput(supply.output);
    if (!output.ok) return no('the adapter output does not follow its contract', output.issues);
    const digest = canonicalDigest(snapshot);
    if (!digest.ok || output.value.m1.input.snapshotDigest !== digest.value) return no('the adapter output was not made from this snapshot');
    const bound = bindGroupMembershipEvidence(output.value, supply.evidence);
    if (!bound.ok) return no('the adapter output was not made from this group evidence', bound.issues);
    const assessed = assessAdapterFreshness(output.value, {
      schema: STATE_FRESHNESS_POLICY_SCHEMA,
      contractVersion: STATE_FRESHNESS_CONTRACT_VERSION,
      policyVersion: 'as-normalized',
      asOf: snapshot.analysisAsOf,
      defaultMaxAgeSeconds: LONGEST_AGE_SECONDS,
      perSource: [],
      futureToleranceSeconds: 86_400,
    });
    if (!assessed.ok) return no('the evidence is not for the analysis time of the snapshot', assessed.issues);
    return { ok: true, value: new GroupSources(GroupEvidence.parse(supply.evidence), output.value, bound.value, assessed.value.assessment) };
  }

  /** The group policies of a user the snapshot holds as current. */
  policiesOf(user: ScopedIdentity): GroupPoliciesOfUser {
    const policies: GroupPolicyFound[] = [];
    const reasons: string[] = [];
    const none = (reason: string): GroupPoliciesOfUser => ({ policies: [], reasons: [reason], evidence: [] });
    const same = this.#evidence.identities.filter((i) => i.entityType === 'user' && i.arn === user.arn && i.existence === 'current');
    const [who] = same;
    if (who === undefined || same.length > 1) return none(`the group evidence does not describe one current user ${user.arn ?? ''}`);
    if (user.uniqueId === 'unknown' || who.uniqueId === 'unknown') return none(`the unique identifier of ${user.arn ?? ''} is not known on both sides: the group evidence may be about another incarnation`);
    if (user.uniqueId !== who.uniqueId) return none(`${user.arn ?? ''} is ${user.uniqueId} in the snapshot and ${who.uniqueId} in the group evidence (conflict, user identity)`);

    const view = assessGroupPolicyApplicability(this.#output, this.#bound, this.#assessment, { user: who.identityId });
    if (!view.ok) return none(`the group policies cannot be read: ${view.issues[0]?.message ?? ''}`);
    reasons.push(...view.value.incomplete.map(textOf));
    for (const [n, { group, slotKey: key }] of view.value.applicable.entries()) {
      const owner = this.#evidence.identities.find((i) => i.identityId === group);
      if (owner?.existence !== 'current') {
        reasons.push(`group ${group} is not current`);
        continue;
      }
      const inventories = this.#evidence.policyInventories.filter((i) => i.owner.identity === group);
      if (key.by === 'name') {
        const entry = inventories.flatMap((i) => i.inline).find((p) => p.policyName === key.name);
        const where = `inline policy ${key.name} of ${group}`;
        const doc = entry === undefined ? null : documentOf(entry.document, where, reasons);
        if (entry !== undefined && doc !== null) policies.push({ entryId: `group:${String(n)}:inline:${key.name}`.slice(0, 256), source: { kind: 'group-inline', group, policyName: key.name }, ...doc, evidence: entry.evidence });
        if (entry === undefined) reasons.push(`${where}: not in the evidence`);
      } else if (key.by === 'policy-arn') {
        const entry = inventories.flatMap((i) => i.managed).find((p) => p.policyArn === key.policyArn);
        const where = `managed policy ${key.policyArn} of ${group}`;
        const identity = entry?.policy.existence === 'current' ? entry.policy.identity : null;
        const versionId = entry?.defaultVersion.state === 'known' ? entry.defaultVersion.versionId : null;
        if (entry === undefined || identity === null || versionId === null) {
          reasons.push(entry?.defaultVersion.state === 'conflicting' ? `${where}: its default version is not established (conflict, default version)` : `${where}: ${identity === null ? 'the policy is not one current identity' : 'its default version is not known'}`);
          continue;
        }
        const doc = documentOf(entry.document, where, reasons);
        if (doc !== null) policies.push({ entryId: `group:${String(n)}:managed:${key.policyArn}`.slice(0, 256), source: { kind: 'group-managed', group, policyArn: key.policyArn, policyIdentity: identity, versionId, awsManaged: entry.awsManaged }, ...doc, evidence: entry.evidence });
      }
    }
    return { policies, reasons, evidence: this.#evidence.userGroups.filter((i) => i.owner.identity === who.identityId).flatMap((i) => i.evidence) };
  }

  /** What the group evidence says of a managed policy, once for every attachment to a group, whoever is in it. Null: nothing is said. */
  managed(policyArn: string): readonly ManagedPolicySaid[] {
    return this.#evidence.policyInventories
      .flatMap((i) => i.managed)
      .filter((p) => p.policyArn === policyArn && p.policy.existence === 'current')
      .map((p) => ({
        policyArn,
        policyIdentity: p.policy.identity,
        versionId: p.defaultVersion.versionId,
        sha256: p.document.canonical?.sha256 ?? null,
        contradicted: p.defaultVersion.state === 'conflicting' || p.document.state === 'conflicting' || p.document.state === 'mixed',
      }));
  }

  /** The unique identifier the group evidence gives a managed policy. */
  uniqueIdOf(identityId: string | null): string {
    return this.#evidence.identities.find((i) => i.identityId === identityId)?.uniqueId ?? 'unknown';
  }
}

/** The accepted document of a policy with the raw bytes behind it, or null and a reason. */
function documentOf(d: DocumentEvidence, where: string, reasons: string[]): { readonly document: PolicyDocumentRef; readonly documentSources: DocumentSource[] } | null {
  const [first] = d.raw;
  if (d.state !== 'accepted' || d.canonical === null || first === undefined) {
    reasons.push(`${where}: document ${d.state} (never treated as empty)${d.state === 'conflicting' || d.state === 'mixed' ? ' (conflict, document)' : ''}`);
    return null;
  }
  const documentSources = d.raw.flatMap((v) => v.evidence.map((observationId) => ({ observationId, raw: v.raw })));
  return { document: { raw: d.raw.length === 1 ? first.raw : null, canonical: d.canonical }, documentSources: documentSources.slice(0, 64) };
}

export const prepareGroupSources = (supply: GroupEvidenceSupply, snapshot: Snapshot): ReturnType<typeof GroupSources.prepare> => GroupSources.prepare(supply, snapshot);
