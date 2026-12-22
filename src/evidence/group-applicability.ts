// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Which group policies the evidence says apply to one user (M4a).
 *
 * IAM gives a user the policies of the groups it is a member of; a group is
 * not a principal and groups do not nest. This module reads a validated group
 * adapter output, the group evidence bound to it and a freshness assessment,
 * and keeps three things apart:
 *
 * 1. **Membership evidence.** For every group the output knows, the
 *    time-bound membership views of both directions, unchanged. They combine
 *    to `member` (a direction observes the membership and no listing omits
 *    it), `not-member` (an absence the time-bound view keeps, and no direction
 *    observes the membership) or `indeterminate` (unknown, conflicting or
 *    contradicted), with the reason.
 * 2. **Policy applicability.** Each observed policy of a group applies to the
 *    user when the user is a member and the policy is present at the
 *    analysis time; it does not apply when the user is not a member;
 *    otherwise it is indeterminate. A group whose policy inventory is not
 *    complete and fresh may have policies nobody listed.
 * 3. **Authorization.** Never concluded: `authorization` is always
 *    `not-evaluated`. Applicability says which documents take part in an
 *    evaluation, not what they allow.
 *
 * The set of applicable policies is `complete` only when the user's own
 * group inventory is complete and fresh, every membership is determinate and
 * every policy inventory of a member group is complete and fresh. An
 * incomplete set is never read as a negative: what it lacks is listed.
 * Observed evidence only; hypothetical writes are not an input. Changes after
 * the observation of a listing are not covered.
 *
 * Two times are kept apart: `analysisAsOf`, at which the assessment judged
 * freshness, and `evidenceAsOf`, for which the group evidence was normalized.
 * Identities and inventories were judged current at the second. When the two
 * are different instants the set is never `complete`: the evidence has to be
 * normalized again for the other time. The binding of the group evidence is
 * checked first, also when the output knows no group.
 */
import { GROUP_SUBJECT_KIND, type GroupMembershipViewAt, type GroupOverlayAdapterOutput, type GroupSlotKey, type SlotStatus, type StateFreshnessAssessment } from '../domain/index.js';
import { encodeGroupSlotKey, entityOf, groupMembershipContradictionsOf, groupSlotsOf, isValidatedGroupAdapterOutput } from './group-adapter.js';
import { checkGroupMembershipEvidence, viewGroupMembershipAt, type GroupMembershipEvidence } from './group-membership.js';
import { encodeM1Subject } from './m1-adapter.js';
import { viewSlotAsOf, viewSlotClassAsOf, type StateFreshnessResult } from './state-freshness.js';

export const GROUP_APPLICABILITY_VERSION = '0.2.0';

export type MembershipFinding = 'member' | 'not-member' | 'indeterminate';
export type MembershipFindingReason = 'membership-unknown' | 'membership-conflicting' | 'membership-contradicted';
export type PolicyClass = 'group-inline-policy' | 'group-managed-attachment';
export type PolicyApplicabilityStatus = 'applies' | 'does-not-apply' | 'indeterminate';

export interface MembershipEvidence {
  readonly finding: MembershipFinding;
  readonly reason: MembershipFindingReason | null;
  /** The time-bound views of both directions, unchanged. */
  readonly views: { readonly groupSide: GroupMembershipViewAt; readonly userSide: GroupMembershipViewAt };
  /** A direction observed the membership and the complete listing of the other omits it. */
  readonly contradicted: boolean;
}

export interface PolicyApplicability {
  readonly slotClass: PolicyClass;
  readonly slotKey: GroupSlotKey;
  /** The status of the policy slot at the analysis time. */
  readonly status: SlotStatus;
  readonly applicability: PolicyApplicabilityStatus;
}

export interface PolicyInventory {
  readonly slotClass: PolicyClass;
  /** `closed`: every policy of the class is a known position at the analysis time. */
  readonly knowledge: 'closed' | 'open';
  readonly reason: string;
}

export interface GroupApplicability {
  readonly group: string;
  readonly membership: MembershipEvidence;
  readonly inventories: readonly PolicyInventory[];
  readonly policies: readonly PolicyApplicability[];
}

/** Why the set of applicable policies is not complete. */
export type IncompletenessReason =
  | { readonly kind: 'analysis-time-differs'; readonly analysisAsOf: string; readonly evidenceAsOf: string }
  | { readonly kind: 'user-groups-open'; readonly reason: string }
  | { readonly kind: 'membership-indeterminate'; readonly group: string; readonly reason: MembershipFindingReason }
  | { readonly kind: 'policy-inventory-open'; readonly group: string; readonly slotClass: PolicyClass; readonly reason: string }
  | { readonly kind: 'policy-indeterminate'; readonly group: string; readonly slotClass: PolicyClass; readonly slotKey: GroupSlotKey; readonly status: SlotStatus };

export interface UserGroupApplicability {
  readonly version: typeof GROUP_APPLICABILITY_VERSION;
  readonly user: string;
  readonly artifactDigest: string;
  /** Digest of the group evidence the memberships are read with. */
  readonly evidenceDigest: string;
  /** The freshness assessment every view was read under, and its policy. */
  readonly assessmentDigest: string;
  readonly policyDigest: string;
  /** The time the assessment judged freshness at. */
  readonly analysisAsOf: string;
  /** The time the group evidence was normalized for. */
  readonly evidenceAsOf: string;
  /** What the user's own group inventory says at the analysis time. */
  readonly userGroups: { readonly knowledge: 'closed' | 'open'; readonly reason: string };
  readonly groups: readonly GroupApplicability[];
  /** Policies that apply, by group (a subset of `groups`). */
  readonly applicable: readonly { readonly group: string; readonly slotClass: PolicyClass; readonly slotKey: GroupSlotKey }[];
  readonly applicableSet: 'complete' | 'incomplete';
  readonly incomplete: readonly IncompletenessReason[];
  /** Never concluded here. */
  readonly authorization: 'not-evaluated';
}

const POLICY_CLASSES: readonly PolicyClass[] = ['group-inline-policy', 'group-managed-attachment'];
const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

/** Combines the two directions of one membership. */
function combine(groupSide: GroupMembershipViewAt, userSide: GroupMembershipViewAt, contradicted: boolean): { readonly finding: MembershipFinding; readonly reason: MembershipFindingReason | null } {
  const s = [groupSide.status, userSide.status];
  if (contradicted) return { finding: 'indeterminate', reason: 'membership-contradicted' };
  if (s.includes('conflicting')) return { finding: 'indeterminate', reason: 'membership-conflicting' };
  if (s.includes('present') && s.includes('known-absent')) return { finding: 'indeterminate', reason: 'membership-contradicted' };
  if (s.includes('present')) return { finding: 'member', reason: null };
  if (s.includes('known-absent')) return { finding: 'not-member', reason: null };
  return { finding: 'indeterminate', reason: 'membership-unknown' };
}

const slotOf = (owner: string, slotClass: string, key: GroupSlotKey) => ({ subjectKind: GROUP_SUBJECT_KIND, subject: encodeM1Subject(owner), slotClass, slotKey: { by: 'name', name: encodeGroupSlotKey(key) } });

/**
 * The group policies that the evidence says apply to `query.user` (a complete
 * identity id or `unresolved:` key of a user) at the analysis time of
 * `assessment`. Nothing is concluded about authorization.
 */
export function assessGroupPolicyApplicability(output: GroupOverlayAdapterOutput, evidence: GroupMembershipEvidence, assessment: StateFreshnessAssessment, query: { readonly user: string }): StateFreshnessResult<UserGroupApplicability> {
  if (!isValidatedGroupAdapterOutput(output)) return { ok: false, issues: [{ code: 'adapter-rejected', pointer: '', message: 'the output was not validated by the group adapter module; validate it first' }] };
  const bound = checkGroupMembershipEvidence(output, evidence);
  if (!bound.ok) return bound;
  const user = query.user;
  // The identity id or `unresolved:` key of a user (the same reading as the membership views).
  const e = entityOf(user);
  if (!((e.attributed || user.startsWith('unresolved:')) && e.name.split(':')[1] === 'user')) return { ok: false, issues: [{ code: 'malformed', pointer: '/query/user', message: 'not the identity id or unresolved key of a user' }] };
  const userOwner = { subjectKind: GROUP_SUBJECT_KIND, subject: encodeM1Subject(user) };
  const userClass = viewSlotClassAsOf(output.overlay, output.state, assessment, { owner: userOwner, slotClass: 'user-group-membership' });
  if (!userClass.ok) return userClass;
  const contradictions = groupMembershipContradictionsOf(output);
  if (!contradictions.ok) throw new Error('group applicability: no contradictions of a validated output');

  // Every group the output knows: the group owners, and the groups the user's listings name.
  const userListing = groupSlotsOf(output, user, 'user-group-membership');
  if (!userListing.ok) throw new Error('group applicability: no slots of a validated output');
  // The members of a listing of a validated output are exactly the keys of its slots.
  const listed = userListing.value.slots.flatMap(({ slotKey: k }) => (k.by === 'group' ? [k.group] : []));
  const candidates = [...new Set([...output.group.subjects.filter((s) => s.entityType === 'group').map((s) => s.owner), ...listed])].sort(byText);

  const groups: GroupApplicability[] = [];
  const incomplete: IncompletenessReason[] = [];
  const applicable: { group: string; slotClass: PolicyClass; slotKey: GroupSlotKey }[] = [];
  const { asOf } = assessment.policy;
  if (Date.parse(asOf) !== Date.parse(evidence.analysisAsOf)) incomplete.push({ kind: 'analysis-time-differs', analysisAsOf: asOf, evidenceAsOf: evidence.analysisAsOf });
  if (userClass.value.knowledge !== 'closed') incomplete.push({ kind: 'user-groups-open', reason: userClass.value.reason });

  for (const group of candidates) {
    const views = (['group-membership', 'user-group-membership'] as const).map((observedBy) => viewGroupMembershipAt(output, evidence, assessment, { observedBy, group, user }));
    const [g, u] = views;
    if (g === undefined || u === undefined) throw new Error('group applicability: two directions');
    if (!g.ok) return g;
    if (!u.ok) return u;
    const contradicted = contradictions.value.some((c) => c.group === group && c.user === user);
    const { finding, reason } = combine(g.value, u.value, contradicted);
    if (reason !== null) incomplete.push({ kind: 'membership-indeterminate', group, reason });

    const inventories: PolicyInventory[] = [];
    const policies: PolicyApplicability[] = [];
    for (const slotClass of POLICY_CLASSES) {
      const cls = viewSlotClassAsOf(output.overlay, output.state, assessment, { owner: { subjectKind: GROUP_SUBJECT_KIND, subject: encodeM1Subject(group) }, slotClass });
      if (!cls.ok) return cls;
      inventories.push({ slotClass, knowledge: cls.value.knowledge, reason: cls.value.reason });
      if (finding !== 'not-member' && cls.value.knowledge !== 'closed') incomplete.push({ kind: 'policy-inventory-open', group, slotClass, reason: cls.value.reason });
      const slots = groupSlotsOf(output, group, slotClass);
      if (!slots.ok) throw new Error('group applicability: no slots of a validated output');
      for (const s of slots.value.slots) {
        const view = viewSlotAsOf(output.overlay, output.state, assessment, slotOf(group, slotClass, s.slotKey));
        if (!view.ok) return view;
        const status = view.value.current.status;
        if (status === 'known-absent') continue;
        const applicability: PolicyApplicabilityStatus = finding === 'not-member' ? 'does-not-apply' : finding === 'member' && status === 'present' ? 'applies' : 'indeterminate';
        policies.push({ slotClass, slotKey: s.slotKey, status, applicability });
        if (applicability === 'applies') applicable.push({ group, slotClass, slotKey: s.slotKey });
        if (applicability === 'indeterminate' && finding === 'member') incomplete.push({ kind: 'policy-indeterminate', group, slotClass, slotKey: s.slotKey, status });
      }
    }
    groups.push({ group, membership: { finding, reason, views: { groupSide: g.value, userSide: u.value }, contradicted }, inventories, policies });
  }

  return {
    ok: true,
    value: deepFreeze({
      version: GROUP_APPLICABILITY_VERSION,
      user,
      artifactDigest: output.artifactDigest,
      evidenceDigest: evidence.evidenceDigest,
      assessmentDigest: assessment.assessmentDigest,
      policyDigest: assessment.policyDigest,
      analysisAsOf: asOf,
      evidenceAsOf: evidence.analysisAsOf,
      userGroups: { knowledge: userClass.value.knowledge, reason: userClass.value.reason },
      groups,
      applicable,
      applicableSet: incomplete.length === 0 ? 'complete' : 'incomplete',
      incomplete,
      authorization: 'not-evaluated',
    }),
  };
}
