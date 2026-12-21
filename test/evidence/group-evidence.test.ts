// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * IAM group evidence extension (model v0.2): synthetic regressions.
 * Expected outcomes follow docs/phase-08/iam-group/IAM_GROUP_EVIDENCE_MODEL.md.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { GroupEvidence as GroupEvidenceSchema } from '../../src/domain/index.js';
import { validateBundle } from '../../src/evidence/index.js';
import type { JsonValue } from '../../src/foundation/index.js';
import {
  ACCT,
  AFTER,
  CONFIG,
  FRESH,
  FRESH_LATER,
  G,
  OTHER,
  P,
  POLICY_DOC,
  STALE,
  STALE_LATER,
  U,
  World,
  gid,
  groupReview,
  issuesOf,
  pid,
  review,
  uid,
} from './group-world.js';

const blockerCodes = (g: { blockers: readonly { code: string }[] }): string[] => [...new Set(g.blockers.map((b) => b.code))].sort();

/** A fully documented group: current, complete membership, complete inline and managed inventories with documents. */
function documentedGroup(w: World, name: string, n: number): string {
  const arn = G(name);
  w.group(arn, gid(n));
  w.user(U(`${name}-alice`), uid(n * 10 + 1));
  w.user(U(`${name}-bob`), uid(n * 10 + 2));
  w.members(arn, [{ arn: U(`${name}-alice`), userId: uid(n * 10 + 1) }, { arn: U(`${name}-bob`), userId: uid(n * 10 + 2) }]);
  w.inlineListing(arn, [`${name}-inline`]);
  w.inlinePolicy(arn, `${name}-inline`, w.doc(`docs/${name}-inline.json`, POLICY_DOC('s3:GetObject')));
  w.managedListing(arn, [P(`${name}-managed`)]);
  w.policy(P(`${name}-managed`), pid(n), 'v2');
  w.version(P(`${name}-managed`), 'v2', true, w.doc(`docs/${name}-v2.json`, POLICY_DOC('ec2:Describe*')));
  return arn;
}

describe('complete inventory', () => {
  it('a documented group is review-complete, with exact document references and no blockers', () => {
    const w = new World();
    const arn = documentedGroup(w, 'ops', 1);
    const r = review(w);
    const g = groupReview(r, arn);
    expect(g.existence).toBe('current');
    expect(g.membership.state).toBe('complete-non-empty');
    expect(g.membership.members.map((m) => m.attribution)).toEqual(['current', 'current']);
    expect(g.membership.evidenceComplete).toBe(true);
    expect(g.policies.inline.state).toBe('complete-non-empty');
    expect(g.policies.managed.state).toBe('complete-non-empty');
    expect(g.policies.documentsComplete).toBe(true);
    expect(g.policies.managed.items[0]).toMatchObject({ policyId: pid(1), defaultVersionId: 'v2', document: 'accepted' });
    expect(g.policies.inline.items[0]?.canonical).toMatch(/^[0-9a-f]{64}$/);
    expect(g.blockers).toEqual([]);
    expect(r.summary.evidenceCoverage.reviewEvidenceComplete).toBe(1);
    expect(r.evidence.conflicts).toEqual([]);
  });

  it('reports evidence coverage separately from authorisation decision coverage', () => {
    const w = new World();
    documentedGroup(w, 'ops', 1);
    const r = review(w);
    expect(r.summary.decisionCoverage.status).toBe('not-assessed');
    expect(r.summary.evidenceCoverage).toMatchObject({ groupsObserved: 1, groupsCurrent: 1, membershipEvidenceComplete: 1, policyEvidenceComplete: 1 });
    expect(JSON.stringify(r.summary)).not.toMatch(/"(ALLOW|DENY|VALIDATED|REJECTED|allowed|denied)"/);
    expect(r.summary.limitations.length).toBeGreaterThan(0);
  });
});

describe('empty versus unknown membership', () => {
  it('a complete, current, empty listing is documented emptiness', () => {
    const w = new World();
    w.group(G('empty'), gid(1));
    w.members(G('empty'), []);
    const g = groupReview(review(w), G('empty'));
    expect(g.membership.state).toBe('complete-empty');
    expect(g.membership.evidenceComplete).toBe(true);
  });

  it('a group without any membership observation is unknown, never empty', () => {
    const w = new World();
    w.group(G('silent'), gid(1));
    const g = groupReview(review(w), G('silent'));
    expect(g.membership.state).toBe('unknown');
    expect(g.membership.evidenceComplete).toBe(false);
    expect(blockerCodes(g)).toContain('membership-unknown');
  });

  it.each<[string, { pages?: number; truncated: boolean | 'unknown' }, string]>([
    ['truncated', { truncated: true }, 'partial'],
    ['no page fetched', { pages: 0, truncated: 'unknown' }, 'partial'],
    ['truncation not recorded', { truncated: 'unknown' }, 'unknown'],
  ])('a %s listing is not complete (%s)', (_label, opts, state) => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.user(U('alice'), uid(1));
    w.members(G('g'), opts.pages === 0 ? [] : [{ arn: U('alice'), userId: uid(1) }], opts);
    const g = groupReview(review(w), G('g'));
    expect(g.membership.state).toBe(state);
    expect(g.membership.evidenceComplete).toBe(false);
  });

  it.each([
    ['access-denied', 'collection-access-denied'],
    ['throttled', 'collection-error'],
    ['not-attempted', null],
  ] as const)('a %s listing is an acquisition failure, not an empty group', (outcome, code) => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.members(G('g'), [], { outcome });
    const g = groupReview(review(w), G('g'));
    expect(g.membership.state).toBe('acquisition-failed');
    expect(g.membership.members).toEqual([]);
    expect(blockerCodes(g)).toContain('membership-unknown');
    if (code !== null) expect(review(w).evidence.blockers.map((b) => b.code)).toContain(code);
  });

  it('a not-found listing evidences that the group does not exist, not that it is empty', () => {
    const w = new World();
    w.group(G('gone'), gid(1), { at: STALE });
    w.members(G('gone'), [], { outcome: 'not-found' });
    const r = review(w);
    const g = groupReview(r, G('gone'));
    expect(g.existence).toBe('evidenced-absent');
    expect(g.membership.state).toBe('owner-absent');
    expect(g.membership.evidenceComplete).toBe(false);
  });
});

describe('stale and untimed evidence', () => {
  it('a stale complete listing is kept as history and establishes nothing current', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.user(U('alice'), uid(1));
    const old = w.members(G('g'), [{ arn: U('alice'), userId: uid(1) }], { at: STALE });
    const r = review(w);
    const g = groupReview(r, G('g'));
    expect(g.membership.state).toBe('not-fresh');
    expect(g.membership.members).toEqual([]);
    expect(blockerCodes(g)).toContain('evidence-not-fresh');
    const inv = r.evidence.memberships.find((m) => m.owner.arn === G('g'));
    expect(inv?.parts).toEqual([{ observationId: old, usable: false, completeness: 'not-usable', reasons: ['evidence stale'], itemCount: 1 }]);
    expect(r.evidence.observations.find((o) => o.observationId === old)?.freshness).toBe('stale');
  });

  it.each([
    ['time-unknown', 'unknown'],
    ['after the analysis time', AFTER],
  ])('a %s listing is not current evidence', (_label, at) => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.members(G('g'), [], { at });
    expect(groupReview(review(w), G('g')).membership.state).toBe('not-fresh');
  });

  it('a group seen only in stale evidence has unknown existence, so even a fresh empty listing is not documented emptiness', () => {
    const w = new World();
    w.group(G('g'), gid(1), { at: STALE });
    w.members(G('g'), []);
    const g = groupReview(review(w), G('g'));
    expect(g.existence).toBe('unknown');
    expect(g.membership.state).toBe('unknown');
    expect(blockerCodes(g)).toContain('group-existence-unknown');
  });
});

describe('contradictions', () => {
  it('complete listings that disagree are an unresolved conflict', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.user(U('alice'), uid(1));
    w.user(U('bob'), uid(2));
    w.members(G('g'), [{ arn: U('alice'), userId: uid(1) }]);
    w.members(G('g'), [{ arn: U('bob'), userId: uid(2) }], { at: FRESH_LATER });
    const r = review(w);
    expect(groupReview(r, G('g')).membership.state).toBe('conflicting');
    expect(r.evidence.conflicts.map((c) => c.predicate)).toEqual(['membership-listing']);
    expect(r.summary.conflicts).toBe(1);
  });

  it('a partial listing with an item outside the complete listing contradicts it', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.members(G('g'), [{ arn: U('alice'), userId: uid(1) }]);
    w.members(G('g'), [{ arn: U('alice'), userId: uid(1) }, { arn: U('bob'), userId: uid(2) }], { truncated: true });
    expect(groupReview(review(w), G('g')).membership.state).toBe('conflicting');
  });

  it('a user-side listing naming the group contradicts a complete group listing that omits the user', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.user(U('alice'), uid(1));
    w.members(G('g'), []);
    w.userGroups(U('alice'), [{ arn: G('g'), groupId: gid(1) }], { userId: uid(1) });
    const r = review(w);
    expect(groupReview(r, G('g')).membership.state).toBe('conflicting');
    expect(r.evidence.conflicts.map((c) => c.predicate)).toEqual(['group-membership']);
    expect(r.evidence.userGroups[0]?.state).toBe('conflicting');
  });

  it('a complete user-side listing omitting a group contradicts that group listing the user', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.user(U('alice'), uid(1));
    w.members(G('g'), [{ arn: U('alice'), userId: uid(1) }]);
    w.userGroups(U('alice'), [], { userId: uid(1) });
    expect(groupReview(review(w), G('g')).membership.state).toBe('conflicting');
  });

  it('agreeing user-side and group-side listings are not a conflict', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.user(U('alice'), uid(1));
    w.members(G('g'), [{ arn: U('alice'), userId: uid(1) }]);
    w.userGroups(U('alice'), [{ arn: G('g'), groupId: gid(1) }], { userId: uid(1) });
    const r = review(w);
    expect(r.evidence.conflicts).toEqual([]);
    expect(groupReview(r, G('g')).membership.state).toBe('complete-non-empty');
  });

  it('a directly observed inline policy omitted by a complete inline listing contradicts the listing', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.inlineListing(G('g'), []);
    w.inlinePolicy(G('g'), 'hidden', w.doc('hidden.json', POLICY_DOC('iam:PassRole')));
    const r = review(w);
    const g = groupReview(r, G('g'));
    expect(g.policies.inline.state).toBe('conflicting');
    expect(g.policies.inline.items.map((i) => i.policyName)).toEqual(['hidden']);
    expect(r.evidence.conflicts.map((c) => c.predicate)).toEqual(['policy-listing']);
  });

  it('two fresh, different documents of one inline policy are a conflict, neither is chosen', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.inlineListing(G('g'), ['p']);
    w.inlinePolicy(G('g'), 'p', w.doc('a.json', POLICY_DOC('s3:GetObject')));
    w.inlinePolicy(G('g'), 'p', w.doc('b.json', POLICY_DOC('s3:PutObject')), { at: FRESH_LATER });
    const g = groupReview(review(w), G('g'));
    expect(g.policies.inline.items[0]).toMatchObject({ document: 'conflicting', canonical: null });
    expect(g.policies.documentsComplete).toBe(false);
  });

  it('GetPolicy and GetPolicyVersion disagreeing on the default version leave it unknown', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.managedListing(G('g'), [P('m')]);
    w.policy(P('m'), pid(1), 'v2');
    w.version(P('m'), 'v3', true, w.doc('v3.json', POLICY_DOC('s3:*')));
    const r = review(w);
    const g = groupReview(r, G('g'));
    expect(g.policies.managed.items[0]).toMatchObject({ defaultVersionId: null, document: 'not-observed' });
    expect(blockerCodes(g)).toContain('default-version-unknown');
    expect(r.evidence.conflicts.map((c) => c.predicate)).toEqual(['default-version']);
  });
});

describe('identity recreation', () => {
  /** Group `g` existed as gid(1) (stale), was deleted, and exists now as gid(2). */
  function recreated(w: World): void {
    w.group(G('g'), gid(1), { at: STALE });
    w.group(G('g'), gid(1), { at: STALE_LATER, outcome: 'not-found' });
    w.group(G('g'), gid(2));
  }

  it('the old incarnation is superseded, the new one current; membership pinned to the old one is history', () => {
    const w = new World();
    recreated(w);
    w.members(G('g'), [{ arn: U('alice'), userId: uid(1) }], { at: STALE, groupId: gid(1) });
    w.members(G('g'), []);
    const r = review(w);
    expect(groupReview(r, G('g'), gid(1))).toMatchObject({ existence: 'superseded', membership: { state: 'historical' } });
    expect(groupReview(r, G('g'), gid(2))).toMatchObject({ existence: 'current', membership: { state: 'complete-empty' } });
    // The old membership is never shown as a member of the new group.
    expect(groupReview(r, G('g'), gid(2)).membership.members).toEqual([]);
  });

  it('a member listed with the unique id of a deleted user is not the recreated user', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.user(U('alice'), uid(1), { at: STALE });
    w.user(U('alice'), uid(1), { at: STALE_LATER, outcome: 'not-found' });
    w.user(U('alice'), uid(2));
    w.members(G('g'), [{ arn: U('alice'), userId: uid(1) }]);
    const g = groupReview(review(w), G('g'));
    expect(g.membership.members).toEqual([{ arn: U('alice'), userId: uid(1), attribution: 'not-current' }]);
    expect(blockerCodes(g)).toContain('member-identity-not-current');
    expect(g.membership.evidenceComplete).toBe(false);
  });

  it('two unique ids without deletion evidence leave the group unattributed', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.group(G('g'), gid(2), { at: FRESH_LATER });
    w.members(G('g'), []);
    const r = review(w);
    expect(r.evidence.aliases.find((a) => a.alias === `aws:group:${G('g')}`)?.resolution).toBe('conflict');
    expect(r.summary.unattributed.map((u) => u.arn)).toContain(G('g'));
    for (const g of r.summary.groups) expect(g.membership.state).not.toMatch(/^complete/);
  });

  it('a membership listing pinned to a group id never observed is unattributed, not merged by name', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.members(G('g'), [], { groupId: gid(9) });
    const r = review(w);
    expect(groupReview(r, G('g')).membership.state).toBe('unknown');
    expect(r.summary.unattributed).toHaveLength(1);
  });
});

describe('policy versions and document provenance', () => {
  it('the reviewed document is the exact default version, not another version', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.managedListing(G('g'), [P('m')]);
    w.policy(P('m'), pid(1), 'v3');
    w.version(P('m'), 'v2', false, w.doc('v2.json', POLICY_DOC('s3:GetObject')));
    w.version(P('m'), 'v3', true, w.doc('v3.json', POLICY_DOC('s3:*')));
    const r = review(w);
    const item = groupReview(r, G('g')).policies.managed.items[0];
    const v3 = r.evidence.policyVersions.find((v) => v.versionId === 'v3')?.document;
    expect(v3?.state).toBe('accepted');
    expect(item?.canonical).toBe(v3?.state === 'accepted' ? v3.canonical.sha256 : 'missing');
    expect(r.evidence.policyVersions.map((v) => [v.versionId, v.isDefaultVersion])).toEqual([['v2', false], ['v3', true]]);
  });

  it('a default version without a fresh document is not review-complete', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.managedListing(G('g'), [P('m')]);
    w.policy(P('m'), pid(1), 'v1');
    w.version(P('m'), 'v1', true, w.doc('v1.json', POLICY_DOC('s3:*')), { at: STALE });
    const g = groupReview(review(w), G('g'));
    expect(g.policies.managed.items[0]?.document).toBe('not-fresh');
    expect(blockerCodes(g)).toContain('policy-version-document-unavailable');
  });

  it('versions of a recreated managed policy are attributed to their own incarnation', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.managedListing(G('g'), [P('m')]);
    w.policy(P('m'), pid(1), 'v1', { at: STALE });
    w.version(P('m'), 'v1', true, w.doc('old-v1.json', POLICY_DOC('*')), { at: STALE });
    w.policy(P('m'), pid(1), 'v1', { at: STALE_LATER, outcome: 'not-found' });
    w.policy(P('m'), pid(2), 'v1');
    w.version(P('m'), 'v1', true, w.doc('new-v1.json', POLICY_DOC('s3:GetObject')));
    const r = review(w);
    const item = groupReview(r, G('g')).policies.managed.items[0];
    expect(item?.policyId).toBe(pid(2));
    const newDoc = r.evidence.policyVersions.find((v) => v.document?.file === 'new-v1.json')?.document;
    expect(item?.canonical).toBe(newDoc?.state === 'accepted' ? newDoc.canonical.sha256 : 'missing');
    expect(r.evidence.conflicts).toEqual([]);
  });

  it('raw references are the SHA-256 of the exact bytes; rejected and missing documents are never accepted', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.inlineListing(G('g'), ['dup', 'gone', 'ok']);
    const text = '{ "Version": "2012-10-17",  "Statement": [] }';
    w.inlinePolicy(G('g'), 'ok', w.doc('ok.json', text));
    w.inlinePolicy(G('g'), 'dup', w.doc('dup.json', '{"Version":"2012-10-17","Version":"2008-10-17","Statement":[]}'));
    w.inlinePolicy(G('g'), 'gone', 'not-there.json');
    const r = review(w);
    const inv = r.evidence.policyInventories.find((p) => p.policyClass === 'group-inline' && p.owner.arn === G('g'));
    const byName = new Map(inv?.inline.map((i) => [i.policyName, i.document]));
    const ok = byName.get('ok');
    expect(ok?.state).toBe('accepted');
    expect(ok?.raw).toHaveLength(1);
    expect(ok?.raw[0]?.raw.size).toBe(new TextEncoder().encode(text).byteLength);
    expect(ok?.raw[0]?.raw.sha256).not.toBe(ok?.canonical?.sha256);
    expect(byName.get('dup')).toMatchObject({ state: 'rejected', canonical: null });
    expect(byName.get('gone')).toMatchObject({ state: 'not-retained', raw: [] });
    const g = groupReview(r, G('g'));
    expect(g.blockers.filter((b) => /^(dup|gone|ok): /.test(b.message)).map((b) => b.code).sort()).toEqual(['inline-document-unavailable', 'rejected-document']);
    expect(blockerCodes(g)).toEqual(['inline-document-unavailable', 'membership-unknown', 'policy-inventory-unknown', 'rejected-document']);
    expect(g.policies.documentsComplete).toBe(false);
  });

  it('a managed listing filtered by PathPrefix is partial', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.managedListing(G('g'), [], { pathPrefix: '/team/' });
    const g = groupReview(review(w), G('g'));
    expect(g.policies.managed.state).toBe('partial');
    expect(blockerCodes(g)).toContain('policy-listing-filtered');
  });

  it('a group with no policy listing has unknown, not empty, policy inventories', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.members(G('g'), []);
    const g = groupReview(review(w), G('g'));
    expect(g.policies.inline.state).toBe('unknown');
    expect(g.policies.managed.state).toBe('unknown');
    expect(g.policies.inventoryComplete).toBe(false);
  });

  it('complete membership coverage and complete policy coverage are separate', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.members(G('g'), []);
    w.inlineListing(G('g'), []);
    w.managedListing(G('g'), [], { truncated: true });
    const r = review(w);
    const g = groupReview(r, G('g'));
    expect(g.membership.evidenceComplete).toBe(true);
    expect(g.policies.inventoryComplete).toBe(false);
    expect(r.summary.evidenceCoverage).toMatchObject({ membershipEvidenceComplete: 1, policyEvidenceComplete: 0, reviewEvidenceComplete: 0 });
  });
});

describe('scope and aliasing', () => {
  it('evidence of an out-of-scope account is retained and influences nothing', () => {
    const w = new World();
    w.group(G('g', OTHER), gid(1));
    w.members(G('g', OTHER), []);
    const r = review(w);
    expect(r.summary.groups).toEqual([]);
    expect(r.summary.evidenceCoverage.outOfScopeObservations).toBe(2);
    expect(r.evidence.observations.every((o) => o.scope.state === 'out-of-scope')).toBe(true);
  });

  it('evidence of another partition is out of scope', () => {
    const w = new World();
    const cn = 'arn:aws-cn:iam::111111111111:group/g';
    w.add({ kind: 'group', arn: cn }, 'success', { groupId: gid(1), name: 'g', path: '/' }, { partition: 'aws-cn' });
    expect(review(w).summary.groups).toEqual([]);
  });

  it('a member in another account is never attributed to a user of this account', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.user(U('alice'), uid(1));
    w.members(G('g'), [{ arn: U('alice', OTHER), userId: uid(1) }]);
    const g = groupReview(review(w), G('g'));
    expect(g.membership.members).toEqual([{ arn: U('alice', OTHER), userId: uid(1), attribution: 'outside-group-account' }]);
    expect(blockerCodes(g)).toContain('member-outside-group-account');
  });

  it('a group and a user with the same name are different identities', () => {
    const w = new World();
    w.group(G('same'), gid(1));
    w.user(U('same'), uid(1));
    const r = review(w);
    expect(r.evidence.identities.map((i) => i.entityType).sort()).toEqual(['group', 'user']);
    expect(new Set(r.evidence.aliases.map((a) => a.alias)).size).toBe(2);
  });
});

describe('input boundary', () => {
  it.each([
    ['wrong operation', (w: World) => w.add({ kind: 'group', arn: G('g') }, 'success', { groupId: gid(1), name: 'g', path: '/' }, { operation: 'GetUser' }), 'request-operation'],
    ['regional request', (w: World) => w.add({ kind: 'group', arn: G('g') }, 'success', { groupId: gid(1), name: 'g', path: '/' }, { region: 'eu-west-1' }), 'request-region'],
    ['name not matching the ARN', (w: World) => w.add({ kind: 'group', arn: G('g') }, 'success', { groupId: gid(1), name: 'other', path: '/' }), 'name-mismatch'],
    ['user ARN as a group', (w: World) => w.add({ kind: 'group', arn: U('g') }, 'success', { groupId: gid(1), name: 'g', path: '/' }), 'arn-kind'],
    ['account other than the request', (w: World) => w.add({ kind: 'group', arn: G('g', OTHER) }, 'success', { groupId: gid(1), name: 'g', path: '/' }), 'account-mismatch'],
    ['partition other than the request', (w: World) => w.add({ kind: 'group', arn: G('g') }, 'success', { groupId: gid(1), name: 'g', path: '/' }, { partition: 'aws-cn' }), 'partition-mismatch'],
    ['repeated member', (w: World) => w.members(G('g'), [{ arn: U('a'), userId: uid(1) }, { arn: U('a'), userId: uid(1) }]), 'duplicate-item'],
    ['items without a fetched page', (w: World) => w.members(G('g'), [{ arn: U('a'), userId: uid(1) }], { pages: 0, truncated: 'unknown' }), 'listing-metadata'],
    ['inline listing with a path filter', (w: World) => w.add({ kind: 'group-policy-listing', group: { arn: G('g'), groupId: 'unknown' }, policyClass: 'group-inline' }, 'success', { pagination: { pagesFetched: 1, truncated: false }, pathPrefix: '/', items: [] }), 'listing-metadata'],
    ['managed listing naming a policy by name', (w: World) => w.add({ kind: 'group-policy-listing', group: { arn: G('g'), groupId: 'unknown' }, policyClass: 'group-managed-attachment' }, 'success', { pagination: { pagesFetched: 1, truncated: false }, pathPrefix: '/', items: [{ by: 'name', name: 'x' }] }), 'item-form'],
    ['document path traversal', (w: World) => w.inlinePolicy(G('g'), 'p', '../escape.json'), 'document-path'],
    ['content on a failed request', (w: World) => w.observations.push({ ...w.observations[0], observationId: 'x1', transport: { outcome: 'access-denied', code: 'AccessDenied' } }), 'content-forbidden'],
  ])('%s is an input error of the whole bundle', (_label, build, code) => {
    const w = new World();
    if (code === 'content-forbidden') w.group(G('g'), gid(1));
    build(w);
    expect(issuesOf(w)).toContain(code);
  });

  it('the M1 fixture bundle validator and the group bundle validator do not accept each other', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    expect(validateBundle(w.bundle() as unknown as JsonValue).ok).toBe(false);
    const m1 = { schema: 'stratovigil.fixture-bundle/v0.1', bundleId: 'b', origin: 'synthetic', description: '', sources: [{ sourceId: 's', sourceKind: 'handwritten', tool: 't', toolVersion: '1', knownGaps: [] }], observations: [] };
    expect(issuesOf(w, m1)).toContain('schema');
  });
});

describe('determinism', () => {
  it('the same input gives byte-identical artefacts', () => {
    const w = new World();
    documentedGroup(w, 'ops', 1);
    expect(Buffer.from(review(w).bytes).equals(Buffer.from(review(w).bytes))).toBe(true);
  });

  it('apart from raw provenance (bundle digest, JSON pointer), the artefact does not depend on the order of observations', () => {
    const w = new World();
    documentedGroup(w, 'ops', 1);
    documentedGroup(w, 'dev', 2);
    w.userGroups(U('ops-alice'), [{ arn: G('ops'), groupId: gid(1) }], { userId: uid(11) });
    const semantic = (r: ReturnType<typeof review>): string =>
      JSON.stringify({ ...r.evidence, bundleRaw: null, observations: r.evidence.observations.map((o) => ({ ...o, bundleRaw: null, rawPointer: null })) });
    const base = review(w);
    fc.assert(
      fc.property(fc.shuffledSubarray(w.observations, { minLength: w.observations.length }), (shuffled) => {
        const r = review(w, CONFIG, { ...w.bundle(), observations: shuffled });
        expect(semantic(r)).toBe(semantic(base));
        expect({ ...r.summary, groupEvidence: null }).toEqual({ ...base.summary, groupEvidence: null });
        // Each record still points at its own observation in the reordered bundle.
        for (const o of r.evidence.observations) expect(shuffled[Number(o.rawPointer.split('/')[2])]?.['observationId']).toBe(o.observationId);
      }),
      { numRuns: 25 },
    );
  });

  it('a membership state is complete only with a fresh, successful, untruncated listing; missing evidence is never emptiness', () => {
    const part = fc.record({
      outcome: fc.constantFrom('success', 'access-denied', 'throttled', 'not-attempted'),
      at: fc.constantFrom(FRESH, STALE, 'unknown', AFTER),
      truncated: fc.constantFrom(true, false, 'unknown' as const),
      items: fc.constantFrom(0, 1),
    });
    fc.assert(
      fc.property(fc.array(part, { maxLength: 4 }), (parts) => {
        const w = new World();
        w.group(G('g'), gid(1));
        w.user(U('alice'), uid(1));
        for (const p of parts) w.members(G('g'), p.items === 0 ? [] : [{ arn: U('alice'), userId: uid(1) }], { outcome: p.outcome, at: p.at, truncated: p.truncated });
        const state = groupReview(review(w), G('g')).membership.state;
        const completeFresh = parts.filter((p) => p.outcome === 'success' && p.at === FRESH && p.truncated === false);
        if (state === 'complete-empty' || state === 'complete-non-empty') expect(completeFresh.length).toBeGreaterThan(0);
        if (state === 'complete-empty') expect(parts.every((p) => !(p.outcome === 'success' && p.at === FRESH) || p.items === 0)).toBe(true);
        if (completeFresh.length === 0) expect(state).not.toMatch(/^complete/);
      }),
      { numRuns: 200 },
    );
  });

  it('every artefact satisfies its versioned schema', () => {
    const w = new World();
    documentedGroup(w, 'ops', 1);
    const r = review(w);
    expect(GroupEvidenceSchema.safeParse(r.evidence).success).toBe(true);
    expect(r.evidence.schema).toBe('stratovigil.group-evidence/v0.2');
    expect(r.summary.schema).toBe('stratovigil.access-review-summary/v0.2');
    expect(r.evidence.component).toEqual({ name: 'stratovigil-group-evidence', version: '0.3.0' });
    expect(r.evidence.scope.accountIds).toEqual([ACCT]);
  });
});
