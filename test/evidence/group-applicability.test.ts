// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Group policy applicability (M4a): synthetic access-review cases. Membership
 * evidence, policy applicability and authorization are kept apart; an
 * incomplete, contradictory, stale or unidentified membership is never read
 * as a negative. Synthetic evidence only.
 */
import fc from 'fast-check';
import { describe, expect, it, vi } from 'vitest';
import { GROUP_SUBJECT_KIND, type GroupOverlayAdapterOutput } from '../../src/domain/index.js';
import { GROUP_APPLICABILITY_VERSION, assessAdapterFreshness, assessGroupPolicyApplicability, assessStateFreshness, bindGroupMembershipEvidence, encodeGroupSlotKey, encodeM1Subject, viewSlotAsOf, type UserGroupApplicability } from '../../src/evidence/index.js';
import { adapted, alsoAbsent, notCurrent, resealed } from './adapted-world.js';
import { policyDoc } from './freshness-world.js';
import { G, P, STALE, U, World, gid, uid } from './group-world.js';
import { AS_OF } from './helpers.js';

vi.setConfig({ testTimeout: 60_000 });

const T = { first: '2026-11-30T00:30:00Z', listing: '2026-11-30T12:00:00Z', after: '2026-11-30T18:00:00Z' } as const;
const userId = (name: string, n: number | null): string => `aws:aws:111111111111:-:user:user/${name}#${n === null ? 'unknown' : uid(n)}`;
const groupId = (name: string, n: number | null): string => `aws:aws:111111111111:-:group:group/${name}#${n === null ? 'unknown' : gid(n)}`;
const HENRY = userId('henry', 3);
const OPS = groupId('ops', 1);
const DEV = groupId('dev', 2);
const DOC = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}';

interface Case {
  /** Members of ops and dev as listed; null: no listing. */
  readonly opsMembers?: readonly { arn: string; userId: string }[] | null;
  readonly devMembers?: readonly { arn: string; userId: string }[] | null;
  /** Groups of henry as listed; null: no listing. */
  readonly henryGroups?: readonly { arn: string; groupId: string }[] | null;
  readonly henryGroupsTruncated?: boolean;
  readonly opsManagedTruncated?: boolean;
  readonly devManagedTruncated?: boolean;
  readonly opsInlineListing?: boolean;
  readonly listingAt?: string;
  readonly opsDescribedAt?: string;
  readonly henryUserId?: string;
}

const OPS_MEMBER = { arn: U('henry'), userId: uid(3) };
const IN_OPS = { arn: G('ops'), groupId: gid(1) };

/** henry, ops and dev described before the listings; ops has an inline policy `read` and the managed policy ReadOnly. */
function world(c: Case = {}): World {
  const w = new World();
  const at = c.listingAt ?? T.listing;
  w.group(G('ops'), gid(1), { at: c.opsDescribedAt ?? T.first });
  w.group(G('dev'), gid(2), { at: T.first });
  w.user(U('henry'), c.henryUserId ?? uid(3), { at: T.first });
  if (c.opsMembers !== null) w.members(G('ops'), c.opsMembers ?? [OPS_MEMBER], { groupId: gid(1), at });
  if (c.devMembers !== null) w.members(G('dev'), c.devMembers ?? [], { groupId: gid(2), at });
  if (c.henryGroups !== null) w.userGroups(U('henry'), c.henryGroups ?? [IN_OPS], { userId: c.henryUserId ?? uid(3), at, truncated: c.henryGroupsTruncated ?? false });
  if (c.opsInlineListing !== false) {
    w.inlineListing(G('ops'), ['read'], { groupId: gid(1), at });
    w.inlinePolicy(G('ops'), 'read', w.doc('read.json', DOC), { groupId: gid(1), at });
  }
  w.managedListing(G('ops'), [P('ReadOnly')], { groupId: gid(1), at, truncated: c.opsManagedTruncated ?? false });
  w.managedListing(G('dev'), [P('Admin')], { groupId: gid(2), at, truncated: c.devManagedTruncated ?? false });
  w.inlineListing(G('dev'), [], { groupId: gid(2), at });
  return w;
}

function assess(w: World, user = HENRY, maxAgeDays = 7): UserGroupApplicability {
  const { output, evidence } = adapted(w);
  const b = bindGroupMembershipEvidence(output, evidence);
  if (!b.ok) throw new Error(JSON.stringify(b.issues));
  const f = assessAdapterFreshness(output, policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: maxAgeDays * 86_400 }));
  if (!f.ok) throw new Error(JSON.stringify(f.issues));
  const r = assessGroupPolicyApplicability(output, b.value, f.value.assessment, { user });
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
}

const groupOf = (r: UserGroupApplicability, group: string) => {
  const g = r.groups.find((x) => x.group === group);
  if (g === undefined) throw new Error(`no group ${group}`);
  return g;
};
const finding = (r: UserGroupApplicability, group: string): unknown[] => {
  const g = groupOf(r, group);
  return [g.membership.finding, g.membership.reason];
};
const kinds = (r: UserGroupApplicability): string[] => r.incomplete.map((i) => i.kind);

describe('a complete access review', () => {
  it('lists the policies of the groups the user is a member of, and of no other group', () => {
    const r = assess(world());
    expect(finding(r, OPS)).toEqual(['member', null]);
    expect(finding(r, DEV)).toEqual(['not-member', null]);
    expect(r.applicable.map((a) => [a.group, a.slotClass, a.slotKey])).toEqual([
      [OPS, 'group-inline-policy', { by: 'name', name: 'read' }],
      [OPS, 'group-managed-attachment', { by: 'policy-arn', policyArn: P('ReadOnly') }],
    ]);
    expect(groupOf(r, DEV).policies.map((p) => p.applicability)).toEqual(['does-not-apply']);
    expect(r.userGroups).toEqual({ knowledge: 'closed', reason: 'listing-complete' });
    expect(r.applicableSet).toBe('complete');
    expect(r.incomplete).toEqual([]);
    expect(r.authorization).toBe('not-evaluated');
    expect(Object.isFrozen(r) && Object.isFrozen(r.groups)).toBe(true);
  });

  it('keeps the membership views of both directions unchanged', () => {
    const g = groupOf(assess(world()), OPS);
    expect([g.membership.views.groupSide.status, g.membership.views.userSide.status]).toEqual(['present', 'present']);
    expect(g.membership.views.groupSide.query).toEqual({ observedBy: 'group-membership', group: OPS, user: HENRY });
  });

  it('a membership one direction observes, with nothing from the other, is a membership', () => {
    const r = assess(world({ henryGroups: null }));
    const g = groupOf(r, OPS);
    expect([g.membership.finding, g.membership.views.groupSide.status, g.membership.views.userSide.status]).toEqual(['member', 'present', 'unknown']);
    expect(r.applicable.map((a) => a.group)).toEqual([OPS, OPS]);
    // Only the user-side inventory is open.
    expect(kinds(r)).toEqual(['user-groups-open']);
  });

  it('an unlisted policy reported not found is not a policy of the group', () => {
    const w = world();
    w.inlinePolicy(G('ops'), 'gone', null, { groupId: gid(1), at: T.listing, outcome: 'not-found' });
    const r = assess(w);
    expect(groupOf(r, OPS).policies.map((p) => [p.slotClass, p.status, p.applicability])).toEqual([
      ['group-inline-policy', 'present', 'applies'],
      ['group-managed-attachment', 'present', 'applies'],
    ]);
    expect(r.applicableSet).toBe('complete');
  });

  it('is the same on a second run', () => {
    expect(assess(world())).toEqual(assess(world()));
  });
});

describe('incomplete evidence is never a negative', () => {
  it('an open inventory of the user groups leaves the set incomplete', () => {
    const r = assess(world({ henryGroupsTruncated: true }));
    expect(r.userGroups.knowledge).toBe('open');
    expect(r.applicableSet).toBe('incomplete');
    expect(kinds(r)).toContain('user-groups-open');
    // ops is still a member by its own listing.
    expect(finding(r, OPS)).toEqual(['member', null]);
  });

  it('no inventory of the user groups and no listing of a group: indeterminate, not absent', () => {
    const r = assess(world({ henryGroups: null, devMembers: null }));
    expect(finding(r, DEV)).toEqual(['indeterminate', 'membership-unknown']);
    expect(groupOf(r, DEV).policies.map((p) => p.applicability)).toEqual(['indeterminate']);
    expect(kinds(r)).toEqual(expect.arrayContaining(['user-groups-open', 'membership-indeterminate']));
    expect(r.applicable.every((a) => a.group === OPS)).toBe(true);
  });

  it('a group only the listing of the user names is read too: what it grants is not known', () => {
    const r = assess(world({ henryGroups: [IN_OPS, { arn: G('extra'), groupId: gid(7) }] }));
    const extra = r.groups.find((g) => g.group.includes('group/extra'));
    expect(extra?.membership.views.userSide.query.observedBy).toBe('user-group-membership');
    expect(extra?.membership.finding).not.toBe('not-member');
    expect(extra?.policies).toEqual([]);
    expect(r.incomplete.some((i) => 'group' in i && i.group === extra?.group)).toBe(true);
    expect(r.applicableSet).toBe('incomplete');
  });

  it('an open policy inventory of a member group leaves the set incomplete; of another group it does not', () => {
    const r = assess(world({ opsManagedTruncated: true }));
    expect(r.incomplete).toContainEqual({ kind: 'policy-inventory-open', group: OPS, slotClass: 'group-managed-attachment', reason: 'listing-incomplete' });
    expect(r.applicableSet).toBe('incomplete');
    const noInline = assess(world({ opsInlineListing: false }));
    expect(noInline.incomplete).toContainEqual(expect.objectContaining({ kind: 'policy-inventory-open', group: OPS, slotClass: 'group-inline-policy' }));
    // dev is not a member: its inventories do not make the set incomplete.
    expect(noInline.incomplete.some((i) => 'group' in i && i.group === DEV)).toBe(false);
  });

  it('a policy of a member group that is listed and not found is indeterminate, never applied', () => {
    const w = world({ opsInlineListing: false });
    w.inlineListing(G('ops'), ['read', 'x'], { groupId: gid(1), at: T.listing });
    w.inlinePolicy(G('ops'), 'read', w.doc('read.json', DOC), { groupId: gid(1), at: T.listing });
    w.inlinePolicy(G('ops'), 'x', null, { groupId: gid(1), at: T.listing, outcome: 'not-found' });
    const r = assess(w);
    expect(finding(r, OPS)).toEqual(['member', null]);
    const x = groupOf(r, OPS).policies.find((p) => p.slotKey.by === 'name' && p.slotKey.name === 'x');
    expect([x?.status, x?.applicability]).toEqual(['conflicting', 'indeterminate']);
    expect(r.applicable.some((a) => a.slotKey.by === 'name' && a.slotKey.name === 'x')).toBe(false);
    expect(r.incomplete).toContainEqual({ kind: 'policy-indeterminate', group: OPS, slotClass: 'group-inline-policy', slotKey: { by: 'name', name: 'x' }, status: 'conflicting' });
    expect(r.applicableSet).toBe('incomplete');
  });

  it('an open policy inventory of a group the user is not a member of leaves the set complete', () => {
    const r = assess(world({ devManagedTruncated: true }));
    expect(finding(r, DEV)).toEqual(['not-member', null]);
    expect(groupOf(r, DEV).inventories.find((i) => i.slotClass === 'group-managed-attachment')?.knowledge).toBe('open');
    expect(r.incomplete).toEqual([]);
    expect(r.applicableSet).toBe('complete');
  });

  it('stale listings are not evidence of membership or of its absence', () => {
    // Older than the freshness of the group evidence itself.
    const r = assess(world({ listingAt: STALE }));
    expect(finding(r, OPS)).toEqual(['indeterminate', 'membership-unknown']);
    expect(finding(r, DEV)).toEqual(['indeterminate', 'membership-unknown']);
    expect(r.applicable).toEqual([]);
    expect(r.applicableSet).toBe('incomplete');
    // Within it, but no longer fresh at the analysis time of the assessment (one hour).
    const late = assess(world(), HENRY, 1 / 24);
    expect(finding(late, DEV)).toEqual(['indeterminate', 'membership-unknown']);
    expect(late.applicableSet).toBe('incomplete');
    expect(late.userGroups.knowledge).toBe('open');
  });

  it('a group described after the listings is not absent from them', () => {
    const r = assess(world({ opsMembers: [], henryGroups: [], opsDescribedAt: T.after }));
    expect(finding(r, OPS)).toEqual(['indeterminate', 'membership-unknown']);
    expect(groupOf(r, OPS).membership.views.groupSide.unknownReason).toBe('observed-after-listing');
  });
});

describe('identity of the parties', () => {
  it('a renamed user under the same unique id is a possible match, never an absence', () => {
    const r = assess(world({ opsMembers: [{ arn: U('henry2'), userId: uid(3) }], henryGroups: null }));
    expect(finding(r, OPS)).toEqual(['indeterminate', 'membership-unknown']);
    expect(groupOf(r, OPS).membership.views.groupSide.status).toBe('unknown');
  });

  it('a listed member that is not identified makes the absence of an identity unknown', () => {
    const r = assess(world({ opsMembers: [{ arn: U('nobody'), userId: 'unknown' }], henryGroups: null }));
    expect(finding(r, OPS)).toEqual(['indeterminate', 'membership-unknown']);
    expect(groupOf(r, OPS).policies.every((p) => p.applicability === 'indeterminate')).toBe(true);
  });

  it('another incarnation under the same name is another identity', () => {
    const r = assess(world({ opsMembers: [{ arn: U('henry'), userId: uid(9) }], henryGroups: [] }));
    expect(finding(r, OPS)).toEqual(['not-member', null]);
    expect(groupOf(r, OPS).policies.every((p) => p.applicability === 'does-not-apply')).toBe(true);
  });

  it('a user without a recorded unique id has no determinate absence', () => {
    const r = assess(world({ henryUserId: 'unknown', opsMembers: [], henryGroups: [] }), userId('henry', null));
    expect(finding(r, OPS)[0]).toBe('indeterminate');
    expect(r.applicableSet).toBe('incomplete');
  });

  it('refuses a key that is not the key of a user', () => {
    const { output, evidence } = adapted(world());
    const b = bindGroupMembershipEvidence(output, evidence);
    const f = assessAdapterFreshness(output, policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: 7 * 86_400 }));
    if (!b.ok || !f.ok) throw new Error('setup');
    for (const user of [OPS, 'henry', 'unresolved:aws:group:arn:aws:iam::111111111111:group/ops#unpinned']) {
      const r = assessGroupPolicyApplicability(output, b.value, f.value.assessment, { user });
      expect(r.ok ? [] : r.issues.map((i) => [i.code, i.pointer])).toEqual([['malformed', '/query/user']]);
    }
    expect(assessGroupPolicyApplicability({ ...output }, b.value, f.value.assessment, { user: HENRY }).ok).toBe(false);
  });

  it('refuses the key of a group even when the output knows no group', () => {
    const w = new World();
    w.user(U('henry'), uid(3), { at: T.first });
    w.userGroups(U('henry'), [], { userId: uid(3), at: T.listing });
    const { output, evidence } = adapted(w);
    const b = bindGroupMembershipEvidence(output, evidence);
    const f = assessAdapterFreshness(output, policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: 7 * 86_400 }));
    if (!b.ok || !f.ok) throw new Error('setup');
    expect(assess(w).groups).toEqual([]);
    const r = assessGroupPolicyApplicability(output, b.value, f.value.assessment, { user: OPS });
    expect(r.ok ? [] : r.issues.map((i) => [i.code, i.pointer])).toEqual([['malformed', '/query/user']]);
  });
});

describe('contradictory evidence', () => {
  it('a membership one direction observes and the complete listing of the other omits is indeterminate', () => {
    const r = assess(world({ henryGroups: [] }));
    expect(finding(r, OPS)).toEqual(['indeterminate', 'membership-contradicted']);
    expect(groupOf(r, OPS).membership.contradicted).toBe(true);
    expect(groupOf(r, OPS).policies.map((p) => p.applicability)).toEqual(['indeterminate', 'indeterminate']);
    expect(r.applicable).toEqual([]);
    expect(r.applicableSet).toBe('incomplete');
  });
});

describe('contradictions of other users', () => {
  it('a contradiction about another member of the group leaves the membership of the user as it is', () => {
    const w = world();
    w.user(U('alice'), uid(4), { at: T.first });
    w.members(G('ops'), [OPS_MEMBER, { arn: U('alice'), userId: uid(4) }], { groupId: gid(1), at: T.listing });
    w.userGroups(U('alice'), [], { userId: uid(4), at: T.listing });
    const r = assess(w);
    expect(finding(r, OPS)).toEqual(['member', null]);
    expect(groupOf(r, OPS).membership.contradicted).toBe(false);
    // alice is contradicted in ops.
    expect(finding(assess(w, userId('alice', 4)), OPS)).toEqual(['indeterminate', 'membership-contradicted']);
  });
});

describe('a policy known absent at the analysis time is not a policy of the group', () => {
  // ops lists the inline policy `read` at 12:00; a later read of `read` (18:00) finds nothing; henry is listed as a member at 19:00.
  function laterAbsence(): World {
    const w = new World();
    w.group(G('ops'), gid(1), { at: T.first });
    w.user(U('henry'), uid(3), { at: T.first });
    w.members(G('ops'), [OPS_MEMBER], { groupId: gid(1), at: '2026-11-30T19:00:00Z' });
    w.userGroups(U('henry'), [IN_OPS], { userId: uid(3), at: '2026-11-30T19:00:00Z' });
    w.inlineListing(G('ops'), ['read'], { groupId: gid(1), at: T.listing });
    w.inlinePolicy(G('ops'), 'read', null, { groupId: gid(1), at: T.after, outcome: 'not-found' });
    w.managedListing(G('ops'), [], { groupId: gid(1), at: '2026-11-30T19:00:00Z' });
    return w;
  }
  function run(maxAgeSeconds: number) {
    const { output, evidence } = adapted(laterAbsence());
    const b = bindGroupMembershipEvidence(output, evidence);
    if (!b.ok) throw new Error(JSON.stringify(b.issues));
    const f = assessAdapterFreshness(output, policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: maxAgeSeconds }));
    if (!f.ok) throw new Error(JSON.stringify(f.issues));
    const slot = { subjectKind: GROUP_SUBJECT_KIND, subject: encodeM1Subject(OPS), slotClass: 'group-inline-policy', slotKey: { by: 'name', name: encodeGroupSlotKey({ by: 'name', name: 'read' }) } };
    const view = viewSlotAsOf(output.overlay, output.state, f.value.assessment, slot);
    if (!view.ok) throw new Error(JSON.stringify(view.issues));
    const r = assessGroupPolicyApplicability(output, b.value, f.value.assessment, { user: HENRY });
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    return { slot: view.value.current.status, r: r.value };
  }

  it('when only the later absence is fresh, the policy is known absent and not listed; the inventory stays open', () => {
    // Eight hours: the listing (12 h old) is stale, the not-found read (6 h old) and the memberships (5 h old) are fresh.
    const { slot, r } = run(8 * 3600);
    expect(slot).toBe('known-absent');
    expect(finding(r, OPS)).toEqual(['member', null]);
    expect(groupOf(r, OPS).policies).toEqual([]);
    expect(r.applicable).toEqual([]);
    expect(r.incomplete).toEqual([{ kind: 'policy-inventory-open', group: OPS, slotClass: 'group-inline-policy', reason: 'listing-incomplete' }]);
    expect(r.applicableSet).toBe('incomplete');
  });

  it('when the listing is fresh too, presence and absence conflict: the policy is listed, indeterminate', () => {
    const { slot, r } = run(86_400);
    expect(slot).toBe('conflicting');
    expect(groupOf(r, OPS).policies).toEqual([{ slotClass: 'group-inline-policy', slotKey: { by: 'name', name: 'read' }, status: 'conflicting', applicability: 'indeterminate' }]);
    expect(r.applicableSet).toBe('incomplete');
  });
});

describe('properties', () => {
  it('a membership one view observes and the other knows absent is never read as a member or a non-member, whatever the freshness policy', () => {
    // Each direction lists or omits the membership, at its own time; the freshness policy of the caller may differ from the ingestion window.
    const listing = fc.constantFrom<'listed' | 'omitted' | 'none'>('listed', 'omitted', 'none');
    const time = fc.constantFrom(T.listing, T.after, STALE, '2026-11-30T23:00:00Z');
    const maxAge = fc.constantFrom(2 * 3600, 8 * 3600, 86_400, 7 * 86_400);
    fc.assert(
      fc.property(listing, listing, time, time, fc.constantFrom(T.first, T.after), maxAge, (ops, mine, opsAt, mineAt, describedAt, age) => {
        const w = new World();
        w.group(G('ops'), gid(1), { at: T.first });
        w.user(U('henry'), uid(3), { at: describedAt });
        if (ops !== 'none') w.members(G('ops'), ops === 'listed' ? [OPS_MEMBER] : [], { groupId: gid(1), at: opsAt });
        if (mine !== 'none') w.userGroups(U('henry'), mine === 'listed' ? [IN_OPS] : [], { userId: uid(3), at: mineAt });
        w.managedListing(G('ops'), [], { groupId: gid(1), at: T.listing });
        const r = assess(w, HENRY, age / 86_400);
        const g = groupOf(r, OPS).membership;
        const s = [g.views.groupSide.status, g.views.userSide.status];
        expect(s).not.toContain('conflicting');
        if (s.includes('present') && s.includes('known-absent')) expect([g.finding, g.reason]).toEqual(['indeterminate', 'membership-contradicted']);
      }),
      { numRuns: 120 },
    );
  });

  it('a policy applies only to a member, and a non-member only under complete fresh evidence of an absence', () => {
    const member = fc.constantFrom<'listed' | 'absent' | 'none'>('listed', 'absent', 'none');
    fc.assert(
      fc.property(member, member, fc.boolean(), fc.boolean(), (ops, mine, truncated, stale) => {
        const r = assess(
          world({
            opsMembers: ops === 'none' ? null : ops === 'listed' ? [OPS_MEMBER] : [],
            henryGroups: mine === 'none' ? null : mine === 'listed' ? [IN_OPS] : [],
            henryGroupsTruncated: truncated,
            listingAt: stale ? STALE : T.listing,
          }),
        );
        const f = groupOf(r, OPS).membership.finding;
        for (const a of r.applicable) expect(groupOf(r, a.group).membership.finding).toBe('member');
        if (f === 'not-member') expect(!stale && (ops === 'absent' || (mine === 'absent' && !truncated))).toBe(true);
        if (r.applicableSet === 'complete') expect(!stale && !truncated && mine !== 'none').toBe(true);
        expect(r.authorization).toBe('not-evaluated');
      }),
      { numRuns: 60 },
    );
  });
});

/** henry alone, whose complete listing names no group: the output knows no group. */
function noGroups(): World {
  const w = new World();
  w.user(U('henry'), uid(3), { at: T.first });
  w.userGroups(U('henry'), [], { userId: uid(3), at: T.listing });
  return w;
}
const boundTo = (a: ReturnType<typeof adapted>) => {
  const b = bindGroupMembershipEvidence(a.output, a.evidence);
  if (!b.ok) throw new Error(JSON.stringify(b.issues));
  return b.value;
};
const at = (output: GroupOverlayAdapterOutput, asOf: string = AS_OF, maxAgeDays = 7) => {
  const f = assessStateFreshness(output.state, policyDoc({ asOf, defaultMaxAgeSeconds: maxAgeDays * 86_400 }));
  if (!f.ok) throw new Error(JSON.stringify(f.issues));
  return f.value;
};
const refusal = (r: ReturnType<typeof assessGroupPolicyApplicability>): unknown[] => (r.ok ? [] : r.issues.map((i) => [i.code, i.pointer]));
const result = (r: ReturnType<typeof assessGroupPolicyApplicability>): UserGroupApplicability => {
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
};

describe.each([['no candidate group', noGroups], ['candidate groups', world]] as const)('the binding of the evidence, with %s', (_name, make) => {
  const a = adapted(make());
  const good = boundTo(a);
  const run = (output: GroupOverlayAdapterOutput, evidence: typeof good, assessment = at(a.output)) => assessGroupPolicyApplicability(output, evidence, assessment, { user: HENRY });

  it('is accepted when it is the one of the output', () => {
    expect(run(a.output, good).ok).toBe(true);
  });

  it('is refused when the evidence was not bound, was copied, or was bound to another output', () => {
    expect(refusal(run(a.output, { artifactDigest: a.output.artifactDigest, evidenceDigest: '0'.repeat(64), analysisAsOf: '1999-01-01T00:00:00Z' }))).toEqual([['adapter-rejected', '/evidence']]);
    expect(refusal(run(a.output, { ...good }))).toEqual([['adapter-rejected', '/evidence']]);
    expect(refusal(run(a.output, boundTo(adapted(world({ opsMembers: [] })))))).toEqual([['adapter-rejected', '/evidence']]);
  });

  it('is refused with an assessment of another state, or one the freshness module did not compute', () => {
    expect(run(a.output, good, at(adapted(world({ opsMembers: [] })).output)).ok).toBe(false);
    expect(run(a.output, good, { ...at(a.output) }).ok).toBe(false);
  });
});

describe('the analysis time and the normalization time', () => {
  const a = adapted(world());
  const evidence = boundTo(a);
  const run = (assessment: ReturnType<typeof at>) => result(assessGroupPolicyApplicability(a.output, evidence, assessment, { user: HENRY }));

  it('are both named, with the evidence, the assessment and its policy', () => {
    const assessment = at(a.output);
    expect(run(assessment)).toMatchObject({ version: GROUP_APPLICABILITY_VERSION, analysisAsOf: AS_OF, evidenceAsOf: a.evidence.analysisAsOf, evidenceDigest: evidence.evidenceDigest, assessmentDigest: assessment.assessmentDigest, policyDigest: assessment.policyDigest, applicableSet: 'complete' });
  });

  it('when they differ, the time of the assessment is the analysis time and the set is not complete', () => {
    const later = '2026-12-03T00:00:00Z';
    const r = run(at(a.output, later));
    expect([r.analysisAsOf, r.evidenceAsOf, r.applicableSet]).toEqual([later, AS_OF, 'incomplete']);
    expect(r.incomplete).toEqual([{ kind: 'analysis-time-differs', analysisAsOf: later, evidenceAsOf: AS_OF }]);
    // What was observed stays: only completeness is withdrawn.
    expect(finding(r, OPS)).toEqual(['member', null]);
    const alone = adapted(noGroups());
    expect(result(assessGroupPolicyApplicability(alone.output, boundTo(alone), at(alone.output, later), { user: HENRY })).applicableSet).toBe('incomplete');
  });

  it('a later time makes the same policy find the listings too old', () => {
    const r = run(at(a.output, '2026-12-20T00:00:00Z'));
    expect(finding(r, OPS)).toEqual(['indeterminate', 'membership-unknown']);
    expect(kinds(r)).toEqual(expect.arrayContaining(['analysis-time-differs', 'user-groups-open']));
  });

  it('one instant written in two ways is one time', () => {
    expect(run(at(a.output, '2026-12-01T00:00:00.000Z')).applicableSet).toBe('complete');
  });

  it('another policy at the same time is another assessment, not another time', () => {
    const [week, day] = [run(at(a.output)), run(at(a.output, AS_OF, 1))];
    expect(week.policyDigest).not.toBe(day.policyDigest);
    expect(day.incomplete.some((i) => i.kind === 'analysis-time-differs')).toBe(false);
  });
});

describe('stored outputs that no adapter writes and the contract accepts', () => {
  const inventory = (o: GroupOverlayAdapterOutput, slotClass: string): string => {
    const l = o.group.listings.find((x) => x.slotClass === slotClass && x.members.length > 0);
    if (l === undefined) throw new Error('no inventory');
    return l.inventoryId;
  };
  const read = (a: ReturnType<typeof adapted>, output: GroupOverlayAdapterOutput) => result(assessGroupPolicyApplicability(output, boundTo({ evidence: a.evidence, output }), at(output), { user: HENRY }));

  it('a membership recorded present and absent is conflicting, neither a membership nor an absence', () => {
    const a = adapted(world({ henryGroups: null }));
    const r = read(a, resealed(a.output, (t) => { alsoAbsent(t, inventory(a.output, 'group-membership')); }));
    expect(groupOf(r, OPS).membership.views.groupSide.status).toBe('conflicting');
    expect(finding(r, OPS)).toEqual(['indeterminate', 'membership-conflicting']);
    expect(r.applicable).toEqual([]);
    expect(r.applicableSet).toBe('incomplete');
  });

  it('a presence in an inventory that is not current, against a complete listing that omits it, is contradicted', () => {
    const a = adapted(world({ henryGroups: [] }));
    const id = inventory(a.output, 'group-membership');
    const r = read(a, resealed(a.output, (t) => {
      notCurrent(t, id);
      // Without the other direction, henry's own listing is complete again.
      for (const l of t.group.listings) if (l.slotClass === 'user-group-membership') {
        Object.assign(l, { observedCompleteness: 'complete', state: 'complete-empty', declared: 'complete', basis: l.parts.map((p) => p.recordId).sort() });
        for (const d of t.listings) if (d.owner.subject === l.subject && d.slotClass === l.slotClass) Object.assign(d, { completeness: 'complete', basis: l.basis });
      }
      for (const l of t.group.listings) if (l.inventoryId === id) l.observedCompleteness = 'complete';
    }));
    const g = groupOf(r, OPS).membership;
    expect([g.views.groupSide.status, g.views.userSide.status, g.contradicted]).toEqual(['present', 'known-absent', false]);
    expect([g.finding, g.reason]).toEqual(['indeterminate', 'membership-contradicted']);
    expect(r.applicable).toEqual([]);
  });
});
