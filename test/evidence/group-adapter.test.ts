// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M1 + IAM group → overlay adapter, contract v0.2: translation of the
 * informational group evidence next to the M1 evidence, the recorded document
 * selection, cross-checks, bounds and the validated boundary. Synthetic
 * worlds only.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  GROUP_ADAPTER_LIMITS,
  GROUP_SUBJECT_KIND,
  STATE_OVERLAY_SEED_SCHEMA,
  type GroupAdapterIssue,
  type GroupEvidence,
  type GroupEvidenceConfig,
  type GroupOverlayAdapterOutput,
  type GroupSlotClass,
} from '../../src/domain/index.js';
import {
  adaptGroupEvidence,
  adaptM1Snapshot,
  createStateOverlay,
  encodeGroupSlotKey,
  encodeM1Subject,
  groupMembershipContradictionsOf,
  groupSlotsOf,
  isValidatedGroupAdapterOutput,
  readGroupAdapterOutput,
  serializeGroupAdapterOutput,
  serializeM1AdapterOutput,
  validateGroupAdapterOutput,
  validateM1AdapterOutput,
  viewKey,
  viewSlot,
  type GroupAdapterResult,
} from '../../src/evidence/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { config as m1Config } from './helpers.js';
import { POLICY, docSlot, roleObs, world as m1World, type World as M1World } from './m1-adapter-world.js';
import { CONFIG, FRESH, G, OTHER, P, POLICY_DOC, STALE, U, World, gid, pid, review, uid } from './group-world.js';

// ---------------------------------------------------------------------------
// Worlds

const M1: M1World = m1World([roleObs()]);

interface Built {
  readonly w: World;
  readonly evidence: GroupEvidence;
  readonly bundleBytes: Uint8Array;
  readonly config: GroupEvidenceConfig;
}

function built(w: World, config: GroupEvidenceConfig = CONFIG): Built {
  const bundle = w.bundle();
  return { w, evidence: review(w, config, bundle).evidence, bundleBytes: new TextEncoder().encode(JSON.stringify(bundle)), config };
}

function adapt(b: Built, documents: ReadonlyMap<string, Uint8Array> = b.w.documents, m1: M1World = M1): GroupAdapterResult<GroupOverlayAdapterOutput> {
  return adaptGroupEvidence({ m1, group: { evidence: b.evidence, bundleBytes: b.bundleBytes, config: b.config, documents } });
}

function ok(b: Built, documents?: ReadonlyMap<string, Uint8Array>): GroupOverlayAdapterOutput {
  const r = adapt(b, documents ?? b.w.documents);
  if (!r.ok) throw new Error(JSON.stringify(r.issues.slice(0, 3)));
  return r.value;
}

function issues<T>(r: GroupAdapterResult<T>): readonly GroupAdapterIssue[] {
  if (r.ok) throw new Error('expected a rejection');
  return r.issues;
}
const codes = <T>(r: GroupAdapterResult<T>): string[] => [...new Set(issues(r).map((i) => i.code))];

/** A fully documented group: current, complete membership, inline and managed inventories with documents. */
function documentedGroup(w: World, name: string, n: number): string {
  const arn = G(name);
  w.group(arn, gid(n));
  w.user(U(`${name}-alice`), uid(n * 10 + 1));
  w.user(U(`${name}-bob`), uid(n * 10 + 2));
  w.members(arn, [
    { arn: U(`${name}-alice`), userId: uid(n * 10 + 1) },
    { arn: U(`${name}-bob`), userId: uid(n * 10 + 2) },
  ]);
  w.inlineListing(arn, [`${name}-inline`]);
  w.inlinePolicy(arn, `${name}-inline`, w.doc(`docs/${name}-inline.json`, POLICY_DOC('s3:GetObject')));
  w.managedListing(arn, [P(`${name}-managed`)]);
  w.policy(P(`${name}-managed`), pid(n), 'v2');
  w.version(P(`${name}-managed`), 'v2', true, w.doc(`docs/${name}-v2.json`, POLICY_DOC('ec2:Describe*')));
  return arn;
}

const groupId = (e: GroupEvidence, arn: string, unique?: string): string => {
  const i = e.identities.find((x) => x.entityType === 'group' && x.arn === arn && (unique === undefined || x.uniqueId === unique));
  if (i === undefined) throw new Error(`no group ${arn}`);
  return i.identityId;
};
const userId = (e: GroupEvidence, arn: string): string => {
  const i = e.identities.find((x) => x.entityType === 'user' && x.arn === arn);
  if (i === undefined) throw new Error(`no user ${arn}`);
  return i.identityId;
};

/** The observed view status of a group slot, by owner key, class and slot name. */
function viewOf(o: GroupOverlayAdapterOutput, owner: string, slotClass: GroupSlotClass, slotName: string): string {
  const v = viewSlot(o.overlay, o.state, { subjectKind: GROUP_SUBJECT_KIND, subject: encodeM1Subject(owner), slotClass, slotKey: { by: 'name', name: slotName } });
  if (!v.ok) throw new Error(JSON.stringify(v.issues));
  return v.value.observed.status;
}

function slotsOf(o: GroupOverlayAdapterOutput, owner: string, slotClass: GroupSlotClass) {
  const r = groupSlotsOf(o, owner, slotClass);
  if (!r.ok) throw new Error('slots');
  return r.value;
}

function contradictionsOf(o: GroupOverlayAdapterOutput) {
  const r = groupMembershipContradictionsOf(o);
  if (!r.ok) throw new Error('contradictions');
  return r.value;
}

/** Re-seals a changed copy of an output (digest recomputed). */
function resealed(o: GroupOverlayAdapterOutput, change: (b: Record<string, unknown> & { input: { m1: { documents: { files: string[]; verified: number } }; group: { documents: { files: string[]; verified: number } } }; group: { listings: { declared: string; members: unknown[] }[]; slots: { records: string[] }[] } }) => void): unknown {
  const copy = JSON.parse(JSON.stringify(o)) as Parameters<typeof change>[0];
  delete copy['artifactDigest'];
  change(copy);
  const d = canonicalDigest(copy);
  if (!d.ok) throw new Error(d.error);
  return { ...copy, artifactDigest: d.value };
}

// ---------------------------------------------------------------------------

describe('group adapter: memberships and policy slots', () => {
  it('translates a documented group: complete memberships, policy slots and their contents', () => {
    const w = new World();
    const arn = documentedGroup(w, 'ops', 1);
    const b = built(w);
    const o = ok(b);
    const g = groupId(b.evidence, arn);
    const members = slotsOf(o, g, 'group-membership');
    expect(members.listing).toMatchObject({ declared: 'complete', state: 'complete-non-empty', observedCompleteness: 'complete' });
    expect(members.slots.map((s) => s.slotKey)).toEqual(expect.arrayContaining([{ by: 'member', member: userId(b.evidence, U('ops-alice')) }, { by: 'member', member: userId(b.evidence, U('ops-bob')) }]));
    for (const s of members.slots) expect(viewOf(o, g, 'group-membership', s.slotName)).toBe('present');
    // An unlisted user of a complete, current membership listing is known absent; nothing else is concluded.
    expect(viewOf(o, g, 'group-membership', 'm-unlisted')).toBe('known-absent');
    const inline = slotsOf(o, g, 'group-inline-policy');
    expect(inline.slots).toHaveLength(1);
    const slot = inline.slots[0];
    if (slot?.contentAttribute == null) throw new Error('slot');
    expect(viewOf(o, g, 'group-inline-policy', slot.slotName)).toBe('present');
    const content = viewKey(o.state, { subjectKind: GROUP_SUBJECT_KIND, subject: slot.subject, attribute: slot.contentAttribute });
    expect(content.ok && content.value.status === 'observed' && String(content.value.value?.status === 'present' ? content.value.value.value : '')).toMatch(/^accepted:sha256:[0-9a-f]{64}$/);
    const managed = slotsOf(o, g, 'group-managed-attachment');
    expect(managed.slots.map((s) => s.slotKey)).toEqual([{ by: 'policy-arn', policyArn: P('ops-managed') }]);
    expect(managed.listing?.declared).toBe('complete');
    // Records cite the group bundle and keep the observation time.
    expect(o.state.records.filter((r) => r.key.subjectKind === GROUP_SUBJECT_KIND).every((r) => r.provenance.evidence.sha256 === b.evidence.bundleRaw.sha256 && r.provenance.observedAt === FRESH)).toBe(true);
    // The selection of both sources is recorded, by name.
    expect(o.input.group.documents).toEqual({ named: 2, verified: 2, files: ['docs/ops-inline.json', 'docs/ops-v2.json'] });
    expect(o.input.m1.documents).toEqual({ named: 0, verified: 0, files: [] });
  });

  it('records memberships and policies only: no effect on any M1 slot, no permission derived', () => {
    const w = new World();
    documentedGroup(w, 'ops', 1);
    const b = built(w);
    const o = ok(b);
    const m1 = adaptM1Snapshot(M1);
    if (!m1.ok) throw new Error('m1');
    // The embedded M1 output is the v0.1 output of the snapshot, byte for byte.
    const a = serializeM1AdapterOutput(m1.value);
    const e = serializeM1AdapterOutput(o.m1);
    if (!a.ok || !e.ok) throw new Error('serialize');
    expect(e.value).toEqual(a.value);
    // Every M1 slot has the same view in the combined overlay as in the v0.1 overlay.
    for (const s of m1.value.slots) {
      const ref = { subjectKind: 'm1-owner', subject: s.subject, slotClass: s.slotClass, slotKey: s.slotName === null ? { by: 'singleton' as const } : { by: 'name' as const, name: s.slotName } };
      expect(JSON.stringify(viewSlot(o.overlay, o.state, ref))).toBe(JSON.stringify(viewSlot(m1.value.overlay, m1.value.state, ref)));
    }
    expect(o.state.records.filter((r) => r.key.subjectKind === 'm1-owner')).toEqual([...m1.value.state.records]);
    // No class or value of the group part names an authorization result.
    expect(JSON.stringify(o.group)).not.toMatch(/"(ALLOW|DENY|allowed|denied|effective|inherited)"/);
    expect(o.overlay.scope.slotClasses.filter((c) => c.subjectKind === GROUP_SUBJECT_KIND).map((c) => c.slotClass)).toEqual(['group-inline-policy', 'group-managed-attachment', 'group-membership', 'user-group-membership']);
  });

  it('keeps a user and a group of the same name, and two incarnations of one group, apart', () => {
    const w = new World();
    w.group(G('dev'), gid(1), { at: STALE });
    w.group(G('dev'), gid(1), { outcome: 'not-found', at: '2026-11-25T00:00:00Z' });
    w.group(G('dev'), gid(2));
    w.user(U('dev'), uid(1));
    w.members(G('dev'), [{ arn: U('dev'), userId: uid(1) }], { groupId: gid(2) });
    w.userGroups(U('dev'), [{ arn: G('dev'), groupId: gid(2) }], { userId: uid(1) });
    w.members(G('dev'), [{ arn: U('dev'), userId: uid(1) }], { groupId: gid(1), at: STALE });
    const b = built(w);
    const o = ok(b);
    const oldGroup = groupId(b.evidence, G('dev'), gid(1));
    const newGroup = groupId(b.evidence, G('dev'), gid(2));
    const user = userId(b.evidence, U('dev'));
    const subjects = new Set([oldGroup, newGroup, user].map(encodeM1Subject));
    expect(subjects.size).toBe(3);
    expect(o.group.subjects.filter((s) => subjects.has(s.subject)).map((s) => s.entityType).sort()).toEqual(['group', 'group', 'user']);
    // The current incarnation's membership is current; the superseded one is history and never current.
    const current = slotsOf(o, newGroup, 'group-membership');
    expect(current.slots.map((s) => viewOf(o, newGroup, 'group-membership', s.slotName))).toEqual(['present']);
    const old = slotsOf(o, oldGroup, 'group-membership');
    expect(old.listing?.applicability.state).not.toBe('current');
    expect(old.listing?.declared).toBe('incomplete');
    for (const s of old.slots) expect(viewOf(o, oldGroup, 'group-membership', s.slotName)).toBe('unknown');
    expect(viewOf(o, oldGroup, 'group-membership', 'm-unlisted')).toBe('unknown');
    // Its stale listing is recorded as unavailable listing evidence, never as current members.
    const records = o.state.records.filter((r) => r.key.subject === encodeM1Subject(oldGroup) && r.key.attribute.startsWith('l:group-membership:'));
    expect(records.length).toBeGreaterThan(0);
    expect(records.every((r) => r.observation.status === 'unavailable')).toBe(true);
    // The user side of the same membership has its own class and owner.
    expect(slotsOf(o, user, 'user-group-membership').slots.map((s) => s.slotKey)).toEqual([{ by: 'group', group: newGroup }]);
  });

  it('separates the key encodings of members, groups and policy names by domain', () => {
    const x = 'aws:aws:111111111111:-:user:user/dev#AIDA00000000000000001';
    const m = encodeGroupSlotKey({ by: 'member', member: x });
    const g = encodeGroupSlotKey({ by: 'group', group: x });
    const n = encodeGroupSlotKey({ by: 'name', name: x });
    const p = encodeGroupSlotKey({ by: 'policy-arn', policyArn: x });
    expect([m, g, n, p].map((k) => k.slice(0, 2))).toEqual(['m-', 'g-', 'n-', 'p-']);
    expect(new Set([m, g, n, p].map((k) => k.slice(2))).size).toBe(4);
    expect(encodeGroupSlotKey({ by: 'member', member: x })).toBe(m);
  });

  it('merges one member listed by two parts, or with and without its unique id, into one slot', () => {
    const w = new World();
    w.group(G('ops'), gid(1));
    w.user(U('alice'), uid(1));
    w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }]);
    w.members(G('ops'), [{ arn: U('alice'), userId: 'unknown' }], { at: '2026-11-30T13:00:00Z' });
    const b = built(w);
    const o = ok(b);
    const g = groupId(b.evidence, G('ops'));
    const s = slotsOf(o, g, 'group-membership');
    expect(s.slots).toHaveLength(1);
    expect(s.slots[0]?.records).toHaveLength(2);
    expect(s.listing?.members).toEqual([{ by: 'member', member: userId(b.evidence, U('alice')) }]);
  });
});

describe('group adapter: listing completeness and uncertainty', () => {
  const listing = (opts: Parameters<World['members']>[2], extra?: (w: World) => void): { o: GroupOverlayAdapterOutput; g: string; state: string } => {
    const w = new World();
    w.group(G('ops'), gid(1));
    w.user(U('alice'), uid(1));
    w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }], opts);
    extra?.(w);
    const b = built(w);
    const o = ok(b);
    const g = groupId(b.evidence, G('ops'));
    return { o, g, state: slotsOf(o, g, 'group-membership').listing?.state ?? '' };
  };

  it('declares a membership listing complete only when it is complete and current', () => {
    const complete = listing({});
    expect(complete.state).toBe('complete-non-empty');
    expect(viewOf(complete.o, complete.g, 'group-membership', 'm-unlisted')).toBe('known-absent');
    for (const [opts, state] of [
      [{ truncated: true }, 'partial'],
      [{ truncated: 'unknown' as const }, 'unknown'],
      [{ outcome: 'access-denied' as const }, 'acquisition-failed'],
      [{ at: STALE }, 'not-fresh'],
    ] as const) {
      const r = listing(opts);
      expect(r.state).toBe(state);
      expect(slotsOf(r.o, r.g, 'group-membership').listing?.declared).toBe('incomplete');
      // Missing, partial, stale or failed evidence is never emptiness.
      expect(viewOf(r.o, r.g, 'group-membership', 'm-unlisted')).toBe('unknown');
    }
    // A denied listing names no member; a truncated one keeps the members it lists.
    expect(slotsOf(listing({ outcome: 'access-denied' }).o, listing({}).g, 'group-membership').slots).toEqual([]);
    const truncated = listing({ truncated: true });
    expect(slotsOf(truncated.o, truncated.g, 'group-membership').slots.map((s) => viewOf(truncated.o, truncated.g, 'group-membership', s.slotName))).toEqual(['present']);
  });

  it('keeps the facts of a complete part beside a compatible incomplete one', () => {
    const r = listing({}, (w) => w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }], { truncated: true, at: '2026-11-30T13:00:00Z' }));
    expect(r.state).toBe('complete-non-empty');
    const l = slotsOf(r.o, r.g, 'group-membership').listing;
    expect(l?.declared).toBe('complete');
    expect(l?.basis).toHaveLength(1);
    expect(l?.parts).toHaveLength(2);
  });

  it('preserves contradictions: disagreeing complete parts, and a user-side listing the group listing omits', () => {
    const within = listing({}, (w) => {
      w.user(U('bob'), uid(2));
      w.members(G('ops'), [{ arn: U('bob'), userId: uid(2) }], { at: '2026-11-30T13:00:00Z' });
    });
    expect(within.state).toBe('conflicting');
    expect(slotsOf(within.o, within.g, 'group-membership').listing?.declared).toBe('incomplete');
    expect(viewOf(within.o, within.g, 'group-membership', 'm-unlisted')).toBe('unknown');
    // A membership observed from the user side, outside the group's complete listing.
    const w = new World();
    w.group(G('ops'), gid(1));
    w.user(U('alice'), uid(1));
    w.user(U('carol'), uid(3));
    w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }]);
    w.userGroups(U('carol'), [{ arn: G('ops'), groupId: gid(1) }], { userId: uid(3) });
    const b = built(w);
    const o = ok(b);
    const g = groupId(b.evidence, G('ops'));
    const carol = userId(b.evidence, U('carol'));
    expect(b.evidence.conflicts.map((c) => c.predicate)).toContain('group-membership');
    // The group side no longer documents carol's absence; the user side documents her membership.
    expect(slotsOf(o, g, 'group-membership').listing?.declared).toBe('incomplete');
    const carolSlot = slotsOf(o, carol, 'user-group-membership').slots[0];
    if (carolSlot === undefined) throw new Error('slot');
    expect(viewOf(o, carol, 'user-group-membership', carolSlot.slotName)).toBe('present');
    const probe = slotsOf(o, g, 'group-membership').slots.find((s) => s.slotKey.by === 'member' && s.slotKey.member === carol);
    expect(probe).toBeUndefined();
    expect(viewOf(o, g, 'group-membership', 'm-carol-unbound')).toBe('unknown');
  });

  it('keeps a membership the group listing names and a complete user-side listing omits as a directional observation', () => {
    const w = new World();
    w.group(G('ops'), gid(1));
    w.user(U('alice'), uid(1));
    w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }]);
    w.userGroups(U('alice'), [], { userId: uid(1) });
    const b = built(w);
    const o = ok(b);
    const g = groupId(b.evidence, G('ops'));
    const alice = userId(b.evidence, U('alice'));
    const groupSide = slotsOf(o, g, 'group-membership');
    const userSide = slotsOf(o, alice, 'user-group-membership');
    // Both listings are current, and neither is declared complete.
    expect([groupSide, userSide].map((s) => [s.listing?.applicability.state, s.listing?.state, s.listing?.observedCompleteness, s.listing?.declared])).toEqual([
      ['current', 'conflicting', 'contradicted', 'incomplete'],
      ['current', 'conflicting', 'contradicted', 'incomplete'],
    ]);
    // The group side keeps what it observed; the user side establishes no absence; the pair is named, not resolved.
    expect(viewOf(o, g, 'group-membership', encodeGroupSlotKey({ by: 'member', member: alice }))).toBe('present');
    expect(userSide.slots).toEqual([]);
    expect(viewOf(o, alice, 'user-group-membership', encodeGroupSlotKey({ by: 'group', group: g }))).toBe('unknown');
    expect(contradictionsOf(o)).toEqual([
      { group: g, user: alice, observedBy: 'group-membership', observingInventory: groupSide.listing?.inventoryId, omittingInventory: userSide.listing?.inventoryId },
    ]);
  });

  it('declares no contradicted inventory complete, however many inventories contradict one listing', () => {
    const users = [1, 2, 3].map((n) => ({ arn: U(`u${String(n)}`), userId: uid(n) }));
    // Three users name a group whose complete listing omits them all.
    const byUsers = new World();
    byUsers.group(G('ops'), gid(1));
    byUsers.members(G('ops'), []);
    for (const u of users) {
      byUsers.user(u.arn, u.userId);
      byUsers.userGroups(u.arn, [{ arn: G('ops'), groupId: gid(1) }], { userId: u.userId });
    }
    // Three groups list a user whose complete listing omits them all.
    const byGroups = new World();
    byGroups.user(U('u1'), uid(1));
    byGroups.userGroups(U('u1'), [], { userId: uid(1) });
    for (const n of [1, 2, 3]) {
      byGroups.group(G(`g${String(n)}`), gid(n));
      byGroups.members(G(`g${String(n)}`), [{ arn: U('u1'), userId: uid(1) }]);
    }
    for (const [w, observedBy] of [[byUsers, 'user-group-membership'], [byGroups, 'group-membership']] as const) {
      const o = ok(built(w));
      const pairs = contradictionsOf(o);
      expect(pairs).toHaveLength(3);
      expect(new Set(pairs.map((p) => p.observedBy))).toEqual(new Set([observedBy]));
      const listings = o.group.listings.filter((l) => l.slotClass === 'group-membership' || l.slotClass === 'user-group-membership');
      expect(listings).toHaveLength(4);
      expect(listings.map((l) => l.declared)).toEqual(['incomplete', 'incomplete', 'incomplete', 'incomplete']);
      // The basis of a contradicted inventory still cites what was observed.
      for (const l of listings) expect(l.basis).toHaveLength(1);
      // The group evidence calls every one of them contradicted.
      expect(listings.map((l) => [l.observedCompleteness, l.state])).toEqual(listings.map(() => ['contradicted', 'conflicting']));
      // An output whose tables and overlay both call one of them complete is otherwise consistent, and refused on read.
      const index = o.group.listings.findIndex((l) => l.members.length > 0 && l.slotClass === observedBy);
      const listing = o.group.listings[index];
      if (listing === undefined) throw new Error('listing');
      const { base, scope, bindings } = o.overlay;
      const overlay = createStateOverlay(o.state, {
        schema: STATE_OVERLAY_SEED_SCHEMA,
        base,
        scope,
        bindings,
        listings: o.overlay.listings.map((l) => (l.owner.subject === listing.subject && l.slotClass === listing.slotClass ? { ...l, completeness: 'complete' as const } : l)),
      });
      if (!overlay.ok) throw new Error(JSON.stringify(overlay.issues));
      const forged = resealed(o, (b) => {
        const l = b.group.listings[index];
        if (l !== undefined) Object.assign(l, { declared: 'complete', observedCompleteness: 'complete', state: 'complete-non-empty' });
        b['overlay'] = structuredClone(overlay.value);
      });
      expect(issues(validateGroupAdapterOutput(forged)).map((i) => i.message)).toEqual(['the recorded completeness is complete; the parts and the other membership direction give contradicted']);
    }
  });

  it('names no contradiction for agreeing directions, partial listings, or evidence that is not current', () => {
    const pair = (opts: { groups: boolean; truncated?: boolean; at?: string }): GroupOverlayAdapterOutput => {
      const w = new World();
      w.group(G('ops'), gid(1));
      w.user(U('alice'), uid(1));
      w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }]);
      w.userGroups(U('alice'), opts.groups ? [{ arn: G('ops'), groupId: gid(1) }] : [], { userId: uid(1), ...(opts.truncated === undefined ? {} : { truncated: opts.truncated }), ...(opts.at === undefined ? {} : { at: opts.at }) });
      return ok(built(w));
    };
    for (const o of [pair({ groups: true }), pair({ groups: false, truncated: true }), pair({ groups: false, at: STALE })]) {
      expect(contradictionsOf(o)).toEqual([]);
      expect(o.group.listings.find((l) => l.slotClass === 'group-membership')?.declared).toBe('complete');
    }
    expect(groupMembershipContradictionsOf(structuredClone(pair({ groups: true }))).ok).toBe(false);
  });

  it('names no contradiction with the fresh listing of a superseded incarnation', () => {
    const w = new World();
    w.group(G('dev'), gid(1), { at: STALE });
    w.group(G('dev'), gid(1), { outcome: 'not-found', at: '2026-11-25T00:00:00Z' });
    w.group(G('dev'), gid(2));
    w.user(U('alice'), uid(1));
    // The old incarnation still has a usable listing that names the user; the user's own listing, complete and current, names no group.
    w.members(G('dev'), [{ arn: U('alice'), userId: uid(1) }], { groupId: gid(1) });
    w.userGroups(U('alice'), [], { userId: uid(1) });
    const b = built(w);
    const o = ok(b);
    const old = slotsOf(o, groupId(b.evidence, G('dev'), gid(1)), 'group-membership').listing;
    expect([old?.applicability.state === 'current', old?.parts.map((p) => p.usable), old?.members.length]).toEqual([false, [true], 1]);
    expect(contradictionsOf(o)).toEqual([]);
    // A listing of a superseded incarnation contradicts nothing current: the user side stays complete.
    expect(b.evidence.conflicts).toEqual([]);
    const own = slotsOf(o, userId(b.evidence, U('alice')), 'user-group-membership').listing;
    expect([own?.observedCompleteness, own?.declared]).toEqual(['complete', 'complete']);
  });

  it('keeps a member of another account unattributed, and an out-of-scope group out of the evidence state', () => {
    const w = new World();
    w.group(G('ops'), gid(1));
    w.members(G('ops'), [{ arn: U('mallory', OTHER), userId: uid(9) }]);
    w.group(G('far', OTHER), gid(2));
    w.members(G('far', OTHER), [], { account: OTHER });
    const b = built(w);
    const o = ok(b);
    const g = groupId(b.evidence, G('ops'));
    const s = slotsOf(o, g, 'group-membership').slots;
    expect(s).toHaveLength(1);
    expect(s[0]?.slotKey.by === 'member' && s[0].slotKey.member.startsWith('unresolved:')).toBe(true);
    expect(o.group.subjects.some((x) => x.owner.includes(OTHER))).toBe(false);
  });
});

describe('group adapter: policy slots', () => {
  it('keeps conflicting documents, mixed dispositions and a listing contradicted by a not-found response', () => {
    const w = new World();
    w.group(G('ops'), gid(1));
    w.inlineListing(G('ops'), ['a', 'b']);
    w.inlinePolicy(G('ops'), 'a', w.doc('docs/a1.json', POLICY_DOC('s3:GetObject')));
    w.inlinePolicy(G('ops'), 'a', w.doc('docs/a2.json', POLICY_DOC('s3:PutObject')), { at: '2026-11-30T13:00:00Z' });
    w.inlinePolicy(G('ops'), 'b', null, { outcome: 'not-found' });
    const b = built(w);
    const o = ok(b);
    const g = groupId(b.evidence, G('ops'));
    const slots = slotsOf(o, g, 'group-inline-policy');
    const byName = new Map(slots.slots.map((s) => [s.slotKey.by === 'name' ? s.slotKey.name : '', s] as const));
    const a = byName.get('a');
    const bSlot = byName.get('b');
    if (a?.contentAttribute == null || bSlot === undefined) throw new Error('slots');
    expect(viewOf(o, g, 'group-inline-policy', a.slotName)).toBe('present');
    const content = viewKey(o.state, { subjectKind: GROUP_SUBJECT_KIND, subject: a.subject, attribute: a.contentAttribute });
    expect(content.ok && content.value.status).toBe('conflicting');
    // Listed and not found: existence is conflicting, never silently present or absent.
    expect(viewOf(o, g, 'group-inline-policy', bSlot.slotName)).toBe('conflicting');
    expect(slots.listing?.declared).toBe('incomplete');
  });

  it('keeps equal canonical contents with different bytes as one content', () => {
    const w = new World();
    w.group(G('ops'), gid(1));
    w.inlineListing(G('ops'), ['a']);
    w.inlinePolicy(G('ops'), 'a', w.doc('docs/a1.json', POLICY));
    w.inlinePolicy(G('ops'), 'a', w.doc('docs/a2.json', `${POLICY}\n`), { at: '2026-11-30T13:00:00Z' });
    const b = built(w);
    const o = ok(b);
    const g = groupId(b.evidence, G('ops'));
    const a = slotsOf(o, g, 'group-inline-policy').slots[0];
    if (a?.contentAttribute == null) throw new Error('slot');
    const content = viewKey(o.state, { subjectKind: GROUP_SUBJECT_KIND, subject: a.subject, attribute: a.contentAttribute });
    expect(content.ok && content.value.status).toBe('observed');
  });
});

describe('group adapter: evidence binding', () => {
  const base = (): Built => {
    const w = new World();
    documentedGroup(w, 'ops', 1);
    return built(w);
  };

  it('rejects manipulated group evidence, substituted bundle bytes and another configuration', () => {
    const b = base();
    const manipulated = JSON.parse(JSON.stringify(b.evidence)) as GroupEvidence & { memberships: { state: string }[] };
    const first = manipulated.memberships[0];
    if (first === undefined) throw new Error('fixture');
    first.state = 'partial';
    expect(codes(adapt({ ...b, evidence: manipulated }))).toEqual(['evidence-mismatch']);
    const other = new World();
    documentedGroup(other, 'dev', 2);
    expect(codes(adapt({ ...b, bundleBytes: built(other).bundleBytes }))).toEqual(['evidence-mismatch']);
    // A configuration with another freshness policy: the normalizer derives another configuration digest.
    const config = { ...CONFIG, freshness: { ...CONFIG.freshness, policyVersion: 'other' } };
    expect(codes(adapt({ ...b, config }))).toEqual(['evidence-mismatch']);
    // A substituted document.
    expect(codes(adapt(b, new Map([['docs/ops-inline.json', new TextEncoder().encode(POLICY_DOC('iam:PassRole'))]])))).toEqual(['evidence-mismatch']);
    expect(codes(adapt(b, new Map([['docs/unknown.json', new TextEncoder().encode(POLICY)]])))).toEqual(['evidence-mismatch']);
  });

  it('binds the exact bundle bytes: an equivalent re-serialization is other evidence', () => {
    const b = base();
    const spaced = new TextEncoder().encode(JSON.stringify(JSON.parse(new TextDecoder().decode(b.bundleBytes)), null, 2));
    expect(codes(adapt({ ...b, bundleBytes: spaced }))).toEqual(['evidence-mismatch']);
  });

  it('rejects group evidence of another time, partition or account scope than the M1 snapshot', () => {
    const w = new World();
    documentedGroup(w, 'ops', 1);
    expect(codes(adapt(built(w, { ...CONFIG, analysisAsOf: '2026-12-02T00:00:00Z' })))).toEqual(['scope-mismatch']);
    const narrow = m1World([roleObs()], {}, m1Config({ scope: { partition: 'aws', accountIds: ['333333333333'], regions: [], evidenceClasses: [] } }));
    expect(codes(adapt(built(w), w.documents, narrow))).toEqual(['scope-mismatch']);
  });

  it('reports unsupported versions and malformed inputs', () => {
    const b = base();
    const old = { ...b.evidence, component: { ...b.evidence.component, version: '0.2.0' } };
    expect(codes(adapt({ ...b, evidence: old }))).toEqual(['unsupported']);
    expect(codes(adapt({ ...b, evidence: { schema: 'x' } as unknown as GroupEvidence }))).toEqual(['malformed']);
    expect(codes(adaptGroupEvidence({ m1: M1, group: { evidence: b.evidence, bundleBytes: 'x' as unknown as Uint8Array, config: b.config } }))).toEqual(['malformed']);
    // A rejected M1 snapshot rejects the whole output.
    expect(codes(adaptGroupEvidence({ m1: { ...M1, bundleBytes: b.bundleBytes }, group: { evidence: b.evidence, bundleBytes: b.bundleBytes, config: b.config } }))).toEqual(['m1-rejected']);
  });

  it('enforces the group bounds before construction', () => {
    const w = new World();
    w.group(G('big'), gid(1));
    const many = Array.from({ length: GROUP_ADAPTER_LIMITS.maxMembersPerListing + 1 }, (_, i) => ({ arn: U(`u${String(i)}`), userId: 'unknown' }));
    w.members(G('big'), many);
    expect(codes(adapt(built(w)))).toContain('bounds');
  });
});

describe('group adapter: read, validation and the recorded selection', () => {
  const output = (): GroupOverlayAdapterOutput => {
    const w = new World();
    documentedGroup(w, 'ops', 1);
    return ok(built(w));
  };

  it('round-trips through its canonical bytes and rejects any tampered table', () => {
    const o = output();
    const bytes = serializeGroupAdapterOutput(o);
    if (!bytes.ok) throw new Error('serialize');
    const read = readGroupAdapterOutput(bytes.value);
    expect(read.ok && read.value.artifactDigest).toBe(o.artifactDigest);
    expect(isValidatedGroupAdapterOutput(JSON.parse(JSON.stringify(o)))).toBe(false);
    expect(validateGroupAdapterOutput(JSON.parse(JSON.stringify(o))).ok).toBe(true);
    const declared = resealed(o, (b) => {
      const l = b.group.listings.find((x) => x.declared === 'complete');
      if (l !== undefined) l.declared = 'incomplete';
    });
    expect(validateGroupAdapterOutput(declared).ok).toBe(false);
    const members = resealed(o, (b) => b.group.listings.find((x) => x.members.length > 0)?.members.pop());
    expect(validateGroupAdapterOutput(members).ok).toBe(false);
    const records = resealed(o, (b) => b.group.slots[0]?.records.pop());
    expect(codes(validateGroupAdapterOutput(records))).toContain('integrity-mismatch');
    const unsealed = { ...JSON.parse(JSON.stringify(o)), artifactDigest: '0'.repeat(64) } as unknown;
    expect(codes(validateGroupAdapterOutput(unsealed))).toEqual(['integrity-mismatch']);
  });

  it('rejects a correspondence entry listed twice, in every table', () => {
    const o = output();
    for (const table of ['subjects', 'slots', 'listings', 'records'] as const) {
      const twice = resealed(o, (b) => {
        const list = (b.group as unknown as Record<string, unknown[] | undefined>)[table];
        const first = list?.[0];
        if (list !== undefined && first !== undefined) list.splice(1, 0, structuredClone(first));
      });
      expect(validateGroupAdapterOutput(twice).ok).toBe(false);
    }
  });

  it('rejects duplicate, unsorted, inconsistent and unsupported selection entries', () => {
    const o = output();
    const dup = resealed(o, (b) => {
      b.input.group.documents.files = ['docs/ops-inline.json', 'docs/ops-inline.json'];
    });
    expect(codes(validateGroupAdapterOutput(dup))).toEqual(['selection-invalid']);
    const unsorted = resealed(o, (b) => {
      b.input.group.documents.files = ['docs/ops-v2.json', 'docs/ops-inline.json'];
    });
    expect(codes(validateGroupAdapterOutput(unsorted))).toEqual(['selection-invalid']);
    const count = resealed(o, (b) => {
      b.input.group.documents.files = ['docs/ops-inline.json'];
    });
    expect(codes(validateGroupAdapterOutput(count))).toEqual(['selection-invalid']);
    const m1 = resealed(o, (b) => {
      b.input.m1.documents.files = ['p/a.json'];
      b.input.m1.documents.verified = 1;
    });
    expect(codes(validateGroupAdapterOutput(m1))).toEqual(['selection-invalid']);
    const unsupported = resealed(o, (b) => {
      b.input.group.documents.files = ['', 'docs/ops-v2.json'];
    });
    expect(codes(validateGroupAdapterOutput(unsupported))).toEqual(['malformed']);
    // Changing the selection changes the artefact identity.
    const w = new World();
    documentedGroup(w, 'ops', 1);
    const other = ok(built(w), new Map());
    expect(other.input.group.documents.files).toEqual([]);
    expect(other.artifactDigest).not.toBe(o.artifactDigest);
  });

  it('keeps v0.1 outputs readable and valid under their own contract', () => {
    const m1 = adaptM1Snapshot(m1World([roleObs(), docSlot('d0', 'p0', 'p/a.json')], { 'p/a.json': POLICY }));
    if (!m1.ok) throw new Error('m1');
    const copy = JSON.parse(JSON.stringify(m1.value)) as unknown;
    const v = validateM1AdapterOutput(copy);
    expect(v.ok && v.value.schema).toBe('stratovigil.m1-overlay-adapter/v0.1');
    expect(validateGroupAdapterOutput(copy).ok).toBe(false);
  });
});

describe('group adapter: determinism, immutability and properties', () => {
  it('is deterministic and does not change its inputs', () => {
    const w = new World();
    documentedGroup(w, 'ops', 1);
    const b = built(w);
    const evidence = JSON.stringify(b.evidence);
    const bytes = new Uint8Array(b.bundleBytes);
    const snapshot = JSON.stringify(M1.snapshot);
    const x = ok(b);
    const y = ok(b);
    const sx = serializeGroupAdapterOutput(x);
    const sy = serializeGroupAdapterOutput(y);
    expect(sx.ok && sy.ok && Buffer.from(sx.value).equals(Buffer.from(sy.value))).toBe(true);
    expect(JSON.stringify(b.evidence)).toBe(evidence);
    expect(b.bundleBytes).toEqual(bytes);
    expect(JSON.stringify(M1.snapshot)).toBe(snapshot);
    expect(Object.isFrozen(x) && Object.isFrozen(x.group.slots)).toBe(true);
    const f1 = adapt({ ...b, config: { ...CONFIG, consistencyWindowSeconds: 1 } });
    const f2 = adapt({ ...b, config: { ...CONFIG, consistencyWindowSeconds: 1 } });
    expect(JSON.stringify(f1)).toBe(JSON.stringify(f2));
  });

  it('names every contradiction of random two-direction worlds, and lets no contradicted inventory be complete', () => {
    const side = fc.record({ listed: fc.uniqueArray(fc.integer({ min: 1, max: 3 }), { maxLength: 3 }), truncated: fc.boolean() });
    fc.assert(
      fc.property(fc.tuple(side, side, side), fc.tuple(side, side, side), (groups, users) => {
        const w = new World();
        for (const n of [1, 2, 3]) {
          w.group(G(`g${String(n)}`), gid(n));
          w.user(U(`u${String(n)}`), uid(n));
        }
        groups.forEach((s, i) => { w.members(G(`g${String(i + 1)}`), s.listed.map((n) => ({ arn: U(`u${String(n)}`), userId: uid(n) })), { truncated: s.truncated }); });
        users.forEach((s, i) => { w.userGroups(U(`u${String(i + 1)}`), s.listed.map((n) => ({ arn: G(`g${String(n)}`), groupId: gid(n) })), { userId: uid(i + 1), truncated: s.truncated }); });
        const b = built(w);
        const o = ok(b);
        // The expected pairs, from the generated listings alone.
        const expected: string[] = [];
        for (const g of [1, 2, 3]) {
          for (const u of [1, 2, 3]) {
            const gs = groups[g - 1];
            const us = users[u - 1];
            if (gs === undefined || us === undefined) throw new Error('world');
            const byGroup = gs.listed.includes(u);
            const byUser = us.listed.includes(g);
            if ((byGroup && !byUser && !us.truncated) || (byUser && !byGroup && !gs.truncated)) expected.push(`${groupId(b.evidence, G(`g${String(g)}`))}|${userId(b.evidence, U(`u${String(u)}`))}`);
          }
        }
        const pairs = contradictionsOf(o);
        expect(pairs.map((p) => `${p.group}|${p.user}`)).toEqual([...expected].sort());
        for (const c of b.evidence.conflicts.filter((x) => x.predicate === 'group-membership')) expect(expected).toContain(c.subject);
        const inventories = new Set(pairs.flatMap((p) => [p.observingInventory, p.omittingInventory]));
        for (const l of o.group.listings) if (inventories.has(l.inventoryId)) expect(l.declared).toBe('incomplete');
      }),
      { numRuns: 60 },
    );
  });

  it('never states more than the group evidence: memberships of random worlds', () => {
    const member = fc.record({ user: fc.integer({ min: 1, max: 4 }), listed: fc.boolean() });
    const part = fc.record({
      members: fc.uniqueArray(member, { selector: (m) => m.user, maxLength: 4 }),
      truncated: fc.constantFrom(false, true, 'unknown' as const),
      stale: fc.boolean(),
      outcome: fc.constantFrom('success' as const, 'success' as const, 'access-denied' as const),
    });
    fc.assert(
      fc.property(fc.array(part, { minLength: 1, maxLength: 3 }), fc.boolean(), (parts, groupObserved) => {
        const w = new World();
        if (groupObserved) w.group(G('ops'), gid(1));
        for (let i = 1; i <= 4; i += 1) w.user(U(`u${String(i)}`), uid(i));
        parts.forEach((p, i) => {
          w.members(
            G('ops'),
            p.members.filter((m) => m.listed).map((m) => ({ arn: U(`u${String(m.user)}`), userId: uid(m.user) })),
            { truncated: p.truncated, outcome: p.outcome, at: p.stale ? STALE : `2026-11-30T1${String(i)}:00:00Z` },
          );
        });
        const b = built(w);
        const o = ok(b);
        for (const l of o.group.listings.filter((x) => x.slotClass === 'group-membership')) {
          const inv = b.evidence.memberships.find((m) => m.inventoryId === l.inventoryId);
          const complete = inv?.state === 'complete-empty' || inv?.state === 'complete-non-empty';
          expect(l.declared === 'complete').toBe(complete);
          const owner = o.group.subjects.find((s) => s.subject === l.subject)?.owner ?? '';
          expect(viewOf(o, owner, 'group-membership', 'm-unlisted')).toBe(complete ? 'known-absent' : 'unknown');
          for (const s of o.group.slots.filter((x) => x.inventoryId === l.inventoryId)) {
            expect(viewOf(o, owner, 'group-membership', s.slotName)).toBe(inv?.applicability.state === 'current' ? 'present' : 'unknown');
          }
        }
      }),
      { numRuns: 60 },
    );
  });
});

