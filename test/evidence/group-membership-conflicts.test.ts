// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Contradictions between the two membership directions, in the normalized
 * group evidence: every contradicted pair is recorded, whatever the
 * observation ids and the bundle order, and only current, attributed evidence
 * and listings complete by their own parts establish one. Expected outcomes
 * are written from docs/phase-08/iam-group/IAM_GROUP_EVIDENCE_MODEL.md.
 */
import { describe, expect, it } from 'vitest';
import type { GroupEvidence, GroupEvidenceConfig } from '../../src/domain/index.js';
import { ACCT, CONFIG, FRESH, G, OTHER, STALE, U, World, gid, groupReview, review, uid } from './group-world.js';

type Ref = readonly [arn: string, uniqueId: string];
const user = (n: number, name = `u${String(n)}`): Ref => [U(name), uid(n)];
const group = (n: number, name = `g${String(n)}`): Ref => [G(name), gid(n)];

function world(groups: readonly Ref[], users: readonly Ref[]): World {
  const w = new World();
  for (const [arn, id] of groups) w.group(arn, id);
  for (const [arn, id] of users) w.user(arn, id);
  return w;
}
const members = (w: World, g: Ref, listed: readonly Ref[], o: Parameters<World['members']>[2] = {}): string => w.members(g[0], listed.map(([arn, userId]) => ({ arn, userId })), { groupId: g[1], ...o });
const groupsOf = (w: World, u: Ref, listed: readonly Ref[], o: Parameters<World['userGroups']>[2] = {}): string => w.userGroups(u[0], listed.map(([arn, groupId]) => ({ arn, groupId })), { userId: u[1], ...o });

const nameOf = (identity: string): string => /\/([^/#]+)#/.exec(identity)?.[1] ?? identity;
/** Contradicted pairs as `group|user: evidence of the membership; evidence of the omission`. */
const conflictsOf = (e: GroupEvidence): string[] =>
  e.conflicts
    .filter((c) => c.predicate === 'group-membership')
    .map((c) => {
      const positive = c.values.find((v) => v.value.startsWith('member ('));
      const omission = c.values.find((v) => v.value.startsWith('not listed'));
      expect(c.values).toHaveLength(2);
      expect(c.resolution).toBe('unresolved');
      return `${c.subject.split('|').map(nameOf).join('|')}: ${positive?.value === 'member (group listing)' ? 'group' : 'user'} ${positive?.evidence.join(',') ?? ''}; ${omission?.evidence.join(',') ?? ''}`;
    });
const pairsOf = (e: GroupEvidence): string[] => conflictsOf(e).map((c) => c.slice(0, c.indexOf(':')));

const inventory = (e: GroupEvidence, side: 'memberships' | 'userGroups', ref: Ref): GroupEvidence['memberships'][number] | GroupEvidence['userGroups'][number] => {
  const found = e[side].find((i) => i.owner.arn === ref[0] && i.inventoryId.endsWith(`#${ref[1]}`));
  if (found === undefined) throw new Error(`no ${side} inventory of ${ref.join('#')}`);
  return found;
};
const stateOf = (e: GroupEvidence, side: 'memberships' | 'userGroups', ref: Ref): string => {
  const i = inventory(e, side, ref);
  return `${i.completeness}/${i.state}`;
};
const CONTRADICTED = 'contradicted/conflicting';

const permutations = <T>(xs: readonly T[]): T[][] => (xs.length < 2 ? [[...xs]] : xs.flatMap((x, i) => permutations([...xs.slice(0, i), ...xs.slice(i + 1)]).map((rest) => [x, ...rest])));

const OPS = group(1, 'ops');
const [ALICE, BOB, CAROL] = [user(1, 'alice'), user(2, 'bob'), user(3, 'carol')];

describe('membership contradictions: every pair, in any order', () => {
  it('records one group omitted by its listing for every user that names it, for every assignment of ids', () => {
    for (const ids of permutations(['u1', 'u2', 'u3'])) {
      for (const reversed of [false, true]) {
        const w = world([OPS], [ALICE, BOB, CAROL]);
        members(w, OPS, [], { id: 'm' });
        [ALICE, BOB, CAROL].forEach((u, i) => groupsOf(w, u, [OPS], { id: ids[i] ?? '' }));
        const bundle = w.bundle();
        const { evidence, summary } = review(w, CONFIG, reversed ? { ...bundle, observations: [...w.observations].reverse() } : bundle);
        expect(conflictsOf(evidence)).toEqual([`ops|alice: user ${ids[0] ?? ''}; m`, `ops|bob: user ${ids[1] ?? ''}; m`, `ops|carol: user ${ids[2] ?? ''}; m`]);
        expect(stateOf(evidence, 'memberships', OPS)).toBe(CONTRADICTED);
        for (const u of [ALICE, BOB, CAROL]) expect(stateOf(evidence, 'userGroups', u)).toBe(CONTRADICTED);
        expect(summary.conflicts).toBe(3);
      }
    }
  });

  it('records one user omitted by the complete listing for every group that names them, for every assignment of ids', () => {
    const groups = [group(1), group(2), group(3)];
    for (const ids of permutations(['m1', 'm2', 'm3'])) {
      const w = world(groups, [ALICE]);
      groups.forEach((g, i) => members(w, g, [ALICE], { id: ids[i] ?? '' }));
      groupsOf(w, ALICE, [], { id: 'u' });
      const r = review(w);
      expect(conflictsOf(r.evidence)).toEqual([`g1|alice: group ${ids[0] ?? ''}; u`, `g2|alice: group ${ids[1] ?? ''}; u`, `g3|alice: group ${ids[2] ?? ''}; u`]);
      expect(stateOf(r.evidence, 'userGroups', ALICE)).toBe(CONTRADICTED);
      for (const g of groups) {
        expect(stateOf(r.evidence, 'memberships', g)).toBe(CONTRADICTED);
        // The access review shows every one of them as conflicting, with its blocker.
        const shown = groupReview(r, g[0]);
        expect(shown.membership).toMatchObject({ state: 'conflicting', evidenceComplete: false });
        expect(shown.blockers.map((b) => b.code)).toContain('membership-conflict');
      }
    }
  });

  it('records the pairs of both directions when their inventories overlap', () => {
    const [G1, G2] = [group(1), group(2)];
    const w = world([G1, G2], [ALICE, BOB]);
    members(w, G1, [], { id: 'm1' });
    members(w, G2, [ALICE], { id: 'm2' });
    groupsOf(w, ALICE, [G1], { id: 'u1' });
    groupsOf(w, BOB, [G1, G2], { id: 'u2' });
    const { evidence } = review(w);
    // m1 omits alice and bob, m2 omits bob, u1 omits g2.
    expect(conflictsOf(evidence)).toEqual(['g1|alice: user u1; m1', 'g1|bob: user u2; m1', 'g2|alice: group m2; u1', 'g2|bob: user u2; m2']);
    for (const g of [G1, G2]) expect(stateOf(evidence, 'memberships', g)).toBe(CONTRADICTED);
    for (const u of [ALICE, BOB]) expect(stateOf(evidence, 'userGroups', u)).toBe(CONTRADICTED);
  });

  it('gives the same evidence twice, and does not change its input', () => {
    const users = Array.from({ length: 200 }, (_, i) => user(i + 1));
    const w = world([OPS], users);
    members(w, OPS, []);
    for (const u of users) groupsOf(w, u, [OPS]);
    const freeze = (v: unknown): void => {
      if (typeof v !== 'object' || v === null) return;
      Object.freeze(v);
      Object.values(v).forEach(freeze);
    };
    const bundle = w.bundle();
    freeze(bundle);
    const [a, b] = [review(w, CONFIG, bundle), review(w, CONFIG, bundle)];
    expect(pairsOf(a.evidence)).toHaveLength(200);
    expect(Buffer.from(a.bytes).equals(Buffer.from(b.bytes))).toBe(true);
    const ids = a.evidence.conflicts.map((c) => c.conflictId);
    expect(ids).toEqual([...ids].sort());
  });
});

describe('membership contradictions: evidence', () => {
  it('cites every usable observation of the membership and every usable complete part that omits it', () => {
    const w = world([OPS], [ALICE]);
    // The membership is listed three times: by unique id, without one, and in a truncated listing.
    groupsOf(w, ALICE, [OPS], { id: 'u1' });
    groupsOf(w, ALICE, [[OPS[0], 'unknown']], { id: 'u2' });
    groupsOf(w, ALICE, [OPS], { id: 'u3', truncated: true });
    groupsOf(w, ALICE, [OPS], { id: 'u4', at: STALE });
    members(w, OPS, [], { id: 'm1' });
    members(w, OPS, [], { id: 'm2' });
    members(w, OPS, [], { id: 'm3', truncated: true });
    members(w, OPS, [], { id: 'm4', at: STALE });
    const { evidence } = review(w);
    expect(conflictsOf(evidence)).toEqual(['ops|alice: user u1,u2,u3; m1,m2']);
    // Every observation, stale ones included, stays a part of its inventory.
    expect(inventory(evidence, 'userGroups', ALICE).evidence).toEqual(['u1', 'u2', 'u3', 'u4']);
    expect(inventory(evidence, 'memberships', OPS).evidence).toEqual(['m1', 'm2', 'm3', 'm4']);
  });

  it('keeps the directional entries, and says nothing about permissions', () => {
    const w = world([OPS], [ALICE, BOB]);
    members(w, OPS, [BOB], { id: 'm' });
    groupsOf(w, ALICE, [OPS], { id: 'u' });
    const r = review(w);
    const ops = r.evidence.memberships.find((i) => i.owner.arn === OPS[0]);
    expect(ops?.members.map((m) => [m.user.arn, m.evidence])).toEqual([[BOB[0], ['m']]]);
    const alice = r.evidence.userGroups.find((i) => i.owner.arn === ALICE[0]);
    expect(alice?.groups.map((g) => [g.group.arn, g.evidence])).toEqual([[OPS[0], ['u']]]);
    expect(r.summary.decisionCoverage.status).toBe('not-assessed');
  });

  it('leaves every inventory outside the pairs exactly as it is without them', () => {
    const [SALES, HENRY] = [group(7, 'sales'), user(7, 'henry')];
    const build = (contradicting: boolean): GroupEvidence => {
      const w = world([OPS, SALES], [ALICE, HENRY]);
      members(w, SALES, [HENRY], { id: 'm-sales' });
      groupsOf(w, HENRY, [SALES], { id: 'u-henry' });
      members(w, OPS, contradicting ? [] : [ALICE], { id: 'm-ops' });
      groupsOf(w, ALICE, [OPS], { id: 'u-alice' });
      return review(w).evidence;
    };
    const [clean, contradicted] = [build(false), build(true)];
    expect([pairsOf(clean), pairsOf(contradicted)]).toEqual([[], ['ops|alice']]);
    expect(inventory(contradicted, 'memberships', SALES)).toEqual(inventory(clean, 'memberships', SALES));
    expect(inventory(contradicted, 'userGroups', HENRY)).toEqual(inventory(clean, 'userGroups', HENRY));
    expect(stateOf(clean, 'memberships', OPS)).toBe('complete/complete-non-empty');
  });
});

describe('membership contradictions: completeness by the parts of the inventory alone', () => {
  /** alice names ops; the group side has the given parts. */
  const omitting = (parts: readonly (readonly [listed: readonly Ref[], o: Parameters<World['members']>[2]])[], extra: (w: World) => void = () => undefined): GroupEvidence => {
    const w = world([OPS], [ALICE, BOB, CAROL]);
    groupsOf(w, ALICE, [OPS], { id: 'u' });
    parts.forEach(([listed, o], i) => members(w, OPS, listed, { id: `m${String(i + 1)}`, ...o }));
    extra(w);
    return review(w).evidence;
  };

  it('agreeing directions, no opposite listing, or one that is not complete: no contradiction', () => {
    expect(pairsOf(omitting([[[ALICE], {}]]))).toEqual([]);
    expect(pairsOf(omitting([]))).toEqual([]);
    for (const o of [{ truncated: true }, { truncated: 'unknown' as const }, { at: STALE }, { at: 'unknown' }, { outcome: 'access-denied' as const }]) {
      const e = omitting([[[], o]]);
      expect(pairsOf(e)).toEqual([]);
      expect(stateOf(e, 'userGroups', ALICE)).toBe('complete/complete-non-empty');
    }
  });

  it('a complete part beside a compatible incomplete one is complete and establishes the omission', () => {
    const e = omitting([[[BOB], {}], [[BOB], { truncated: true }], [[], { truncated: 'unknown' }]]);
    expect(conflictsOf(e)).toEqual(['ops|alice: user u; m1']);
  });

  it('complete parts that disagree are contradicted by themselves and establish no omission', () => {
    const e = omitting([[[BOB], {}], [[], {}]]);
    expect(pairsOf(e)).toEqual([]);
    expect(e.conflicts.map((c) => c.predicate)).toEqual(['membership-listing']);
    expect([stateOf(e, 'memberships', OPS), stateOf(e, 'userGroups', ALICE)]).toEqual([CONTRADICTED, 'complete/complete-non-empty']);
  });

  it('an incomplete part with an entry outside the complete one has the same effect', () => {
    const e = omitting([[[BOB], {}], [[CAROL], { truncated: true }]]);
    expect(pairsOf(e)).toEqual([]);
    expect(stateOf(e, 'memberships', OPS)).toBe(CONTRADICTED);
  });

  it('an inventory contradicted by itself, or a partial one, still observed what it lists', () => {
    // bob is named by one part of ops, and their own complete listing omits ops.
    const partial = [[[ALICE, BOB], { truncated: true }]] as const;
    const disagreeing = [[[ALICE, BOB], {}], [[], {}]] as const;
    for (const parts of [partial, disagreeing]) {
      const e = omitting(parts, (w) => groupsOf(w, BOB, [], { id: 'b' }));
      expect(conflictsOf(e)).toEqual(['ops|bob: group m1; b']);
      expect([stateOf(e, 'memberships', OPS), stateOf(e, 'userGroups', BOB)]).toEqual([CONTRADICTED, CONTRADICTED]);
    }
  });

  it('an inventory that a pair contradicts keeps counting as complete for the other pairs', () => {
    // ops takes part in a pair as the observing side first (bob omits it), and omits alice and carol.
    const e = omitting([[[BOB], {}]], (w) => {
      groupsOf(w, BOB, [], { id: 'a-first' });
      groupsOf(w, CAROL, [OPS], { id: 'z-last' });
    });
    expect(conflictsOf(e)).toEqual(['ops|alice: user u; m1', 'ops|bob: group m1; a-first', 'ops|carol: user z-last; m1']);
  });

  it('two complete parts that name two incarnations under one ARN disagree; one without a unique id does not', () => {
    const recreate = (w: World): void => {
      w.user(U('dave'), uid(40), { at: STALE });
      w.user(U('dave'), uid(40), { outcome: 'not-found', at: '2026-11-30T01:00:00Z' });
      w.user(U('dave'), uid(41), { at: FRESH });
    };
    const [OLD, NEW, ANY]: [Ref, Ref, Ref] = [[U('dave'), uid(40)], [U('dave'), uid(41)], [U('dave'), 'unknown']];
    const different = omitting([[[OLD], {}], [[NEW], {}]], recreate);
    expect(stateOf(different, 'memberships', OPS)).toBe(CONTRADICTED);
    expect(different.conflicts.map((c) => [c.predicate, c.values.map((v) => [v.value, v.evidence])])).toEqual([
      ['membership-listing', [[`complete listing ["${U('dave')}#${uid(40)}"]`, ['m1']], [`complete listing ["${U('dave')}#${uid(41)}"]`, ['m2']]]],
    ]);
    const compatible = omitting([[[NEW], {}], [[ANY], {}]], recreate);
    expect(conflictsOf(compatible)).toEqual(['ops|alice: user u; m1,m2']);
  });
});

describe('membership contradictions: identity and applicability', () => {
  const DEV_OLD = group(20, 'dev');
  const DEV_NEW = group(21, 'dev');
  const recreatedGroup = (w: World): void => {
    w.group(G('dev'), gid(20), { at: STALE });
    w.group(G('dev'), gid(20), { outcome: 'not-found', at: '2026-11-30T01:00:00Z' });
    w.group(G('dev'), gid(21), { at: FRESH });
  };

  it('a listing of a superseded group or user establishes nothing current, and is kept', () => {
    const w = world([OPS], [ALICE]);
    recreatedGroup(w);
    members(w, DEV_OLD, [ALICE], { id: 'm-old' });
    groupsOf(w, ALICE, [], { id: 'u' });
    const e = review(w).evidence;
    expect(pairsOf(e)).toEqual([]);
    expect(stateOf(e, 'userGroups', ALICE)).toBe('complete/complete-empty');
    expect(inventory(e, 'memberships', DEV_OLD)).toMatchObject({ applicability: { state: 'historical' }, completeness: 'complete', state: 'historical', evidence: ['m-old'] });

    // The converse: the old incarnation is named, or is the owner of the user-side listing.
    const v = world([OPS], []);
    v.user(U('erin'), uid(50), { at: STALE });
    v.user(U('erin'), uid(50), { outcome: 'not-found', at: '2026-11-30T01:00:00Z' });
    v.user(U('erin'), uid(51), { at: FRESH });
    members(v, OPS, [[U('erin'), uid(50)]], { id: 'm' });
    v.userGroups(U('erin'), [], { id: 'u-old', userId: uid(50) });
    v.userGroups(U('erin'), [], { id: 'u-new', userId: uid(51) });
    const f = review(v).evidence;
    expect(pairsOf(f)).toEqual([]);
    expect(stateOf(f, 'memberships', OPS)).toBe('complete/complete-non-empty');
  });

  it('two incarnations under one ARN are two members: listing the old one omits the new one', () => {
    const w = world([], [ALICE]);
    recreatedGroup(w);
    groupsOf(w, ALICE, [DEV_OLD], { id: 'u' });
    members(w, DEV_NEW, [ALICE], { id: 'm-new' });
    const e = review(w).evidence;
    expect(e.conflicts.map((c) => c.subject)).toEqual([expect.stringContaining(`#${gid(21)}|`)]);
    expect(conflictsOf(e)).toEqual(['dev|alice: group m-new; u']);
  });

  it('an owner whose existence is unknown establishes nothing current', () => {
    const w = new World();
    w.group(OPS[0], OPS[1]);
    w.user(ALICE[0], ALICE[1], { at: STALE });
    members(w, OPS, [], { id: 'm' });
    groupsOf(w, ALICE, [OPS], { id: 'u' });
    const e = review(w).evidence;
    expect(pairsOf(e)).toEqual([]);
    expect([stateOf(e, 'memberships', OPS), stateOf(e, 'userGroups', ALICE)]).toEqual(['complete/complete-empty', 'complete/unknown']);
  });

  it('a stale or failed listing of the membership is no current evidence of it', () => {
    for (const o of [{ at: STALE }, { at: 'unknown' }, { outcome: 'access-denied' as const }, { outcome: 'error' as const }]) {
      const w = world([OPS], [ALICE]);
      members(w, OPS, []);
      groupsOf(w, ALICE, [OPS], { id: 'u', ...o });
      const e = review(w).evidence;
      expect(pairsOf(e)).toEqual([]);
      expect(stateOf(e, 'memberships', OPS)).toBe('complete/complete-empty');
      expect(inventory(e, 'userGroups', ALICE).evidence).toEqual(['u']);
    }
  });

  it('an unattributed reference names no membership, and one that may be the entity establishes no omission', () => {
    // alice names a group id that nothing observed: not ops.
    const named = world([OPS], [ALICE]);
    members(named, OPS, []);
    groupsOf(named, ALICE, [[OPS[0], gid(99)]]);
    expect(pairsOf(review(named).evidence)).toEqual([]);

    // The group listing was made between the deletion and the recreation of the user, and names them without a unique id.
    const listed = (userId: string): GroupEvidence => {
      const w = world([OPS], []);
      w.user(U('erin'), uid(50), { at: STALE });
      w.user(U('erin'), uid(50), { outcome: 'not-found', at: '2026-11-30T01:00:00Z' });
      w.user(U('erin'), uid(51), { at: FRESH });
      members(w, OPS, [[U('erin'), userId]], { id: 'm', at: '2026-11-30T02:00:00Z' });
      w.userGroups(U('erin'), [{ arn: OPS[0], groupId: OPS[1] }], { id: 'u', userId: uid(51) });
      return review(w).evidence;
    };
    const undetermined = listed('unknown');
    expect(pairsOf(undetermined)).toEqual([]);
    expect(undetermined.memberships[0]?.members[0]).toMatchObject({ attribution: 'unresolved', evidence: ['m'] });
    // With another unique id the listing does not mean this user, attributed or not.
    for (const id of [uid(50), uid(99)]) expect(conflictsOf(listed(id))).toEqual(['ops|erin: user u; m']);

    // Two unattributed references to one name, in either order: the one without a unique id may still be this user.
    for (const ids of [['m1', 'm2'], ['m2', 'm1']] as const) {
      const w = world([OPS], []);
      w.user(U('erin'), uid(50), { at: STALE });
      w.user(U('erin'), uid(50), { outcome: 'not-found', at: '2026-11-30T01:00:00Z' });
      w.user(U('erin'), uid(51), { at: FRESH });
      members(w, OPS, [[U('erin'), 'unknown']], { id: ids[0], at: '2026-11-30T02:00:00Z' });
      members(w, OPS, [[U('erin'), uid(99)]], { id: ids[1] });
      w.userGroups(U('erin'), [{ arn: OPS[0], groupId: OPS[1] }], { id: 'u', userId: uid(51) });
      const e = review(w).evidence;
      expect([pairsOf(e), stateOf(e, 'memberships', OPS)]).toEqual([[], 'complete/complete-non-empty']);
    }
  });

  it('keeps accounts apart, and a user apart from a group of the same name', () => {
    const config: GroupEvidenceConfig = { ...CONFIG, scope: { partition: 'aws', accountIds: [ACCT, OTHER] } };
    const w = new World();
    for (const [account, n] of [[ACCT, 1], [OTHER, 2]] as const) {
      w.group(G('same', account), gid(n));
      w.user(U('same', account), uid(n));
    }
    w.members(G('same', ACCT), [{ arn: U('same', ACCT), userId: uid(1) }], { groupId: gid(1) });
    w.userGroups(U('same', ACCT), [{ arn: G('same', ACCT), groupId: gid(1) }], { userId: uid(1) });
    w.members(G('same', OTHER), [], { id: 'm', groupId: gid(2) });
    w.userGroups(U('same', OTHER), [{ arn: G('same', OTHER), groupId: gid(2) }], { id: 'u', userId: uid(2) });
    const e = review(w, config).evidence;
    expect(e.conflicts.map((c) => c.subject)).toEqual([`aws:aws:${OTHER}:-:group:group/same#${gid(2)}|aws:aws:${OTHER}:-:user:user/same#${uid(2)}`]);
    expect(stateOf(e, 'memberships', [G('same', ACCT), gid(1)])).toBe('complete/complete-non-empty');
    expect(stateOf(e, 'userGroups', [U('same', ACCT), uid(1)])).toBe('complete/complete-non-empty');
  });

  it('attributes the owner of several listings by unique id when one gives it, whatever its observation id', () => {
    const owner = (ids: readonly [string, string]): unknown => {
      const w = world([OPS], [ALICE]);
      members(w, OPS, [ALICE], { id: ids[0] });
      members(w, OPS, [ALICE], { id: ids[1], groupId: 'unknown' });
      return inventory(review(w).evidence, 'memberships', OPS).owner;
    };
    expect(owner(['m1', 'm2'])).toEqual(owner(['m2', 'm1']));
    expect(owner(['m2', 'm1'])).toMatchObject({ pinnedUniqueId: gid(1), reason: 'attributed by pinned unique id' });
  });
});
