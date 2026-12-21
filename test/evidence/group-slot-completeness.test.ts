// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * When a membership listing establishes which identified members it omits:
 * only when every entry is attributed to an identity. How completely it was
 * acquired is a separate fact and stays recorded as observed. Synthetic
 * evidence only.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { EVIDENCE_STATE_SEED_SCHEMA, GROUP_SUBJECT_KIND, GroupEvidenceConfig, GroupOverlayAdapterOutput as OutputSchema, IngestConfig, STATE_OVERLAY_SEED_SCHEMA, type GroupEvidence, type GroupListingEntry, type GroupOverlayAdapterOutput, type SlotView } from '../../src/domain/index.js';
import {
  GROUP_ADAPTER_VERSION,
  GROUP_EVIDENCE_VERSION,
  adaptGroupEvidence,
  assessAdapterFreshness,
  createEvidenceState,
  createStateOverlay,
  encodeGroupSlotKey,
  groupMembershipContradictionsOf,
  normalizeGroupEvidence,
  readGroupAdapterOutput,
  serializeGroupAdapterOutput,
  validateGroupAdapterOutput,
  validateGroupBundle,
  viewSlot,
  viewSlotClass,
} from '../../src/evidence/index.js';
import { canonicalBytes, sha256Hex } from '../../src/foundation/index.js';
import { adapted, issuesOf, listingOf, recorded } from './adapted-world.js';
import { policyDoc } from './freshness-world.js';
import { FRESH, G, OTHER, STALE, U, World, gid, uid } from './group-world.js';
import { AS_OF } from './helpers.js';
import { roleObs, world as m1World } from './m1-adapter-world.js';

type Side = 'group-membership' | 'user-group-membership';
interface Adapted { readonly evidence: GroupEvidence; readonly output: GroupOverlayAdapterOutput }

const T = { first: '2026-11-30T00:30:00Z', deleted: '2026-11-30T01:00:00Z', gap: '2026-11-30T02:00:00Z', after: FRESH } as const;
const id = (type: 'group' | 'user', name: string, n: number): string => `aws:aws:111111111111:-:${type}:${type}/${name}#${type === 'group' ? gid(n) : uid(n)}`;

/** `ops` and `henry` are observed once; user `erin` and group `dev` are deleted and recreated, with ids 50 and 51. */
function base(): World {
  const w = new World();
  w.group(G('ops'), gid(1));
  w.user(U('henry'), uid(3));
  w.user(U('erin'), uid(50), { at: T.first });
  w.user(U('erin'), uid(50), { outcome: 'not-found', at: T.deleted });
  w.user(U('erin'), uid(51), { at: FRESH });
  w.group(G('dev'), gid(50), { at: T.first });
  w.group(G('dev'), gid(50), { outcome: 'not-found', at: T.deleted });
  w.group(G('dev'), gid(51), { at: FRESH });
  return w;
}

const ofOwner = (a: Adapted, side: Side, name: string): GroupListingEntry => {
  const inventory = (side === 'group-membership' ? a.evidence.memberships : a.evidence.userGroups).find((i) => i.owner.arn.endsWith(`/${name}`) && i.applicability.state !== 'historical');
  if (inventory === undefined) throw new Error(`no inventory of ${name}`);
  return listingOf(a.output, inventory.inventoryId);
};

/** The slot of `member` (an identity id or an unresolved key) in a listing. */
function slotOf(o: GroupOverlayAdapterOutput, l: GroupListingEntry, member: string): SlotView {
  const name = encodeGroupSlotKey(l.slotClass === 'group-membership' ? { by: 'member', member } : { by: 'group', group: member });
  const v = viewSlot(o.overlay, o.state, { subjectKind: GROUP_SUBJECT_KIND, subject: l.subject, slotClass: l.slotClass, slotKey: { by: 'name', name } });
  if (!v.ok) throw new Error(JSON.stringify(v.issues));
  return v.value;
}

const knowledgeOf = (o: GroupOverlayAdapterOutput, l: GroupListingEntry): [string, string] => {
  const v = viewSlotClass(o.overlay, o.state, { owner: { subjectKind: GROUP_SUBJECT_KIND, subject: l.subject }, slotClass: l.slotClass });
  if (!v.ok) throw new Error(JSON.stringify(v.issues));
  return [v.value.knowledge, v.value.reason];
};

type Items = readonly { readonly name: string; readonly n: number | null }[];
/** A listing of one direction: members of `ops`, or groups of `henry`. */
function list(w: World, side: Side, items: Items, o: { at?: string; truncated?: boolean | 'unknown'; outcome?: 'success' | 'access-denied' } = {}): void {
  if (side === 'group-membership') w.members(G('ops'), items.map((x) => ({ arn: U(x.name), userId: x.n === null ? 'unknown' : uid(x.n) })), { groupId: gid(1), at: T.gap, ...o });
  else w.userGroups(U('henry'), items.map((x) => ({ arn: G(x.name), groupId: x.n === null ? 'unknown' : gid(x.n) })), { userId: uid(3), at: T.gap, ...o });
}

const SIDES = [
  { side: 'group-membership', owner: 'ops', type: 'user', recreated: 'erin', other: 'henry', otherId: 3 },
  { side: 'user-group-membership', owner: 'henry', type: 'group', recreated: 'dev', other: 'ops', otherId: 1 },
] as const;

describe.each(SIDES)('$side: what a complete listing establishes', ({ side, owner, type, recreated, other, otherId }) => {
  const today = id(type, recreated, 51);
  const former = id(type, recreated, 50);
  const build = (...parts: [Items, Parameters<typeof list>[3]?][]): Adapted => {
    const w = base();
    for (const [items, o] of parts) list(w, side, items, o);
    return adapted(w);
  };

  it('does not turn a name that nobody could attribute into the absence of the identity that has it today', () => {
    // Listed between the deletion and the recreation, by ARN only.
    const a = build([[{ name: recreated, n: null }]]);
    const l = ofOwner(a, side, owner);
    expect(l).toMatchObject({ observedCompleteness: 'complete', state: 'complete-non-empty', declared: 'incomplete' });
    expect(slotOf(a.output, l, today).observed).toEqual({ status: 'unknown', origin: 'none', value: null, records: [], truncated: false });
    expect(knowledgeOf(a.output, l)).toEqual(['open', 'listing-incomplete']);
    // No other identity is absent either: the entry names nobody known.
    expect(slotOf(a.output, l, former).observed.status).toBe('unknown');
    expect(groupMembershipContradictionsOf(a.output)).toEqual({ ok: true, value: [] });
  });

  it('keeps the unattributed entry, its record and its provenance, and the evidence as it was observed', () => {
    const a = build([[{ name: recreated, n: null }, { name: other, n: otherId }]]);
    const l = ofOwner(a, side, owner);
    const key = `unresolved:aws:${type}:arn:aws:iam::111111111111:${type}/${recreated}#unpinned`;
    expect(l.members.map((m) => (m.by === 'member' ? m.member : m.by === 'group' ? m.group : '')).sort()).toEqual([id(type, other, otherId), key].sort());
    const [entry, known] = [slotOf(a.output, l, key), slotOf(a.output, l, id(type, other, otherId))];
    expect(entry.observed).toMatchObject({ status: 'present', origin: 'binding', value: { status: 'present', value: true } });
    expect(known.observed.status).toBe('present');
    const record = a.output.state.records.find((r) => r.recordId === entry.observed.records[0]);
    const part = a.output.group.records.find((r) => r.recordId === entry.observed.records[0]);
    expect(record?.provenance).toMatchObject({ sourceId: 'syn', observedAt: T.gap, evidence: a.output.input.group.bundleRaw });
    expect(part).toMatchObject({ role: 'listing-existence', observationId: l.parts[0]?.observationId });
    const inventory = [...a.evidence.memberships, ...a.evidence.userGroups].find((i) => i.inventoryId === l.inventoryId);
    expect([inventory?.completeness, inventory?.state]).toEqual([l.observedCompleteness, l.state]);
    expect(l.basis).toEqual(l.parts.map((p) => p.recordId));
  });

  it('establishes nothing when the unique id of an unattributed entry excludes one identity', () => {
    // Id 77 is not the id of today's identity, and nobody observed it: the entry still names nobody known.
    const a = build([[{ name: recreated, n: 77 }]]);
    const l = ofOwner(a, side, owner);
    expect(l).toMatchObject({ observedCompleteness: 'complete', declared: 'incomplete' });
    expect(slotOf(a.output, l, today).observed.status).toBe('unknown');
    expect(slotOf(a.output, l, id(type, other, otherId)).observed.status).toBe('unknown');
  });

  it('establishes absences when the entry is attributed to another, earlier incarnation', () => {
    for (const [n, at] of [[50, T.gap], [50, T.first], [null, T.first]] as const) {
      const a = build([[{ name: recreated, n }], { at }]);
      const l = ofOwner(a, side, owner);
      expect(l).toMatchObject({ observedCompleteness: 'complete', declared: 'complete' });
      expect(slotOf(a.output, l, former).observed.status).toBe('present');
      expect(slotOf(a.output, l, today).observed).toMatchObject({ status: 'known-absent', origin: 'listing' });
      expect(knowledgeOf(a.output, l)).toEqual(['closed', 'listing-complete']);
    }
  });

  it('establishes nothing when an entry is attributed to an identity whose unique id was never recorded', () => {
    // The only observation of zoe, and the listing, name zoe by ARN: zoe with id 91 can be the same one.
    const w = base();
    if (type === 'user') w.user(U('zoe'), 'unknown');
    else w.group(G('zoe'), 'unknown');
    list(w, side, [{ name: 'zoe', n: null }]);
    const a = adapted(w);
    const l = ofOwner(a, side, owner);
    const nameOnly = `aws:aws:111111111111:-:${type}:${type}/zoe#unknown`;
    expect(l).toMatchObject({ observedCompleteness: 'complete', state: 'complete-non-empty', declared: 'incomplete', members: [type === 'user' ? { by: 'member', member: nameOnly } : { by: 'group', group: nameOnly }] });
    expect(slotOf(a.output, l, nameOnly).observed.status).toBe('present');
    for (const n of [91, 92]) expect(slotOf(a.output, l, id(type, 'zoe', n)).observed.status).toBe('unknown');
    expect(slotOf(a.output, l, today).observed.status).toBe('unknown');
    const claimed = recorded(a.output, l.inventoryId, { observedCompleteness: 'complete', state: 'complete-non-empty', declared: 'complete' });
    expect(issuesOf(validateGroupAdapterOutput(claimed))).toEqual(['integrity-mismatch declared complete exactly when the inventory state is complete and every membership entry is attributed to an identity with a recorded unique id']);
  });

  it('counts every unattributed entry of every usable part, wherever it stands', () => {
    const several = build([[{ name: recreated, n: null }, { name: 'zoe', n: 91 }, { name: 'amy', n: null }, { name: other, n: otherId }]]);
    const l = ofOwner(several, side, owner);
    expect([l.members.length, l.observedCompleteness, l.declared]).toEqual([4, 'complete', 'incomplete']);
    // The same name in a complete and in an incomplete part, by ARN in one and with the unknown id in the other.
    const parts = build([[{ name: 'zoe', n: null }]], [[{ name: 'zoe', n: null }], { truncated: true, at: FRESH }]);
    const p = ofOwner(parts, side, owner);
    expect([p.observedCompleteness, p.declared, p.basis.length, p.parts.length]).toEqual(['complete', 'incomplete', 2, 2]);
    // One unattributed entry is enough, before or after the others in the order of the slot keys.
    const positions = new Set<boolean>();
    for (let n = 61; n < 85; n += 1) {
      const w = base();
      if (type === 'user') w.user(U(`m${String(n)}`), uid(n));
      else w.group(G(`m${String(n)}`), gid(n));
      list(w, side, [{ name: `m${String(n)}`, n }, { name: recreated, n: null }]);
      const a = adapted(w);
      const x = ofOwner(a, side, owner);
      expect(x.declared).toBe('incomplete');
      const first = x.members[0];
      positions.add((first?.by === 'member' ? first.member : first?.by === 'group' ? first.group : '').startsWith('unresolved:'));
    }
    expect(positions).toEqual(new Set([true, false]));
  });

  it('declares complete a listing with attributed entries only, and an empty one', () => {
    for (const items of [[], [{ name: other, n: otherId }], [{ name: other, n: null }], [{ name: other, n: otherId }, { name: recreated, n: 51 }]] as const) {
      const a = build([[...items]]);
      const l = ofOwner(a, side, owner);
      expect([items.length, l.observedCompleteness, l.declared]).toEqual([items.length, 'complete', 'complete']);
      expect(slotOf(a.output, l, former).observed).toMatchObject({ status: 'known-absent', origin: 'listing' });
    }
  });

  it('never declares complete an incomplete, contradicted, stale or denied listing, whatever its entries', () => {
    const cases: [string, [Items, Parameters<typeof list>[3]?][], string][] = [
      ['truncated', [[[{ name: other, n: otherId }], { truncated: true }]], 'incomplete'],
      ['unknown pagination', [[[{ name: other, n: otherId }], { truncated: 'unknown' }]], 'unknown'],
      ['two complete parts that disagree', [[[{ name: other, n: otherId }]], [[], { at: FRESH }]], 'contradicted'],
      ['stale', [[[{ name: other, n: otherId }], { at: STALE }]], 'unknown'],
      ['denied', [[[], { outcome: 'access-denied' }]], 'unknown'],
    ];
    for (const [name, parts, expected] of cases) {
      const a = build(...parts);
      const l = ofOwner(a, side, owner);
      expect([name, l.observedCompleteness, l.declared, knowledgeOf(a.output, l)[0]]).toEqual([name, expected, 'incomplete', 'open']);
      expect(slotOf(a.output, l, today).observed.status).toBe('unknown');
    }
  });

  it('refuses a declaration that the entries do not support, in the tables and the overlay, with every digest computed again', () => {
    const COMPLETE = { observedCompleteness: 'complete', state: 'complete-non-empty', declared: 'complete' } as const;
    const message = 'integrity-mismatch declared complete exactly when the inventory state is complete and every membership entry is attributed to an identity with a recorded unique id';
    for (const n of [null, 77]) {
      const a = build([[{ name: recreated, n }, { name: other, n: otherId }]]);
      expect(issuesOf(validateGroupAdapterOutput(recorded(a.output, ofOwner(a, side, owner).inventoryId, COMPLETE)))).toEqual([message]);
    }
    // The other way round as well: the declaration is derived, not a choice.
    const all = build([[{ name: other, n: otherId }]]);
    expect(issuesOf(validateGroupAdapterOutput(recorded(all.output, ofOwner(all, side, owner).inventoryId, { ...COMPLETE, declared: 'incomplete' })))).toEqual([message]);
    // Recorded as they are, both are accepted.
    expect(validateGroupAdapterOutput(recorded(all.output, ofOwner(all, side, owner).inventoryId, COMPLETE)).ok).toBe(true);
  });
});

describe('membership listings: scope of the rule', () => {
  it('leaves a historical inventory as it was: never complete for today', () => {
    const w = base();
    w.members(G('dev'), [{ arn: U('erin'), userId: 'unknown' }], { groupId: gid(50), at: T.first });
    const a = adapted(w);
    const l = a.output.group.listings.find((x) => x.slotClass === 'group-membership' && x.inventoryId.endsWith(gid(50)));
    expect(l).toMatchObject({ applicability: { state: 'historical' }, declared: 'incomplete' });
    expect(knowledgeOf(a.output, l as GroupListingEntry)).toEqual(['open', 'listing-incomplete']);
  });

  it('does not touch the policy listings of the same group, nor the other listings', () => {
    const w = base();
    list(w, 'group-membership', [{ name: 'erin', n: null }]);
    list(w, 'user-group-membership', [{ name: 'ops', n: 1 }]);
    w.inlineListing(G('ops'), ['inline-a'], { groupId: gid(1) });
    w.managedListing(G('ops'), ['arn:aws:iam::111111111111:policy/never-observed'], { groupId: gid(1) });
    const { output } = adapted(w);
    const declared = Object.fromEntries(output.group.listings.filter((l) => l.observedCompleteness === 'complete' || l.observedCompleteness === 'contradicted').map((l) => [l.slotClass, [l.observedCompleteness, l.declared]]));
    // henry names ops, and the ops listing omits henry: contradicted, as before. The policy keys are names and ARNs, which the listing holds.
    expect(declared).toEqual({
      'group-inline-policy': ['complete', 'complete'],
      'group-managed-attachment': ['complete', 'complete'],
      'group-membership': ['contradicted', 'incomplete'],
      'user-group-membership': ['contradicted', 'incomplete'],
    });
  });

  it('counts a reference to an entity of another account as unattributed', () => {
    const w = base();
    w.members(G('ops'), [{ arn: U('henry', OTHER), userId: uid(3) }], { groupId: gid(1), at: T.gap });
    const a = adapted(w);
    expect(ofOwner(a, 'group-membership', 'ops')).toMatchObject({ observedCompleteness: 'complete', declared: 'incomplete' });
  });

  it('is an output rule of adapter 0.4.0, over group evidence that did not change', () => {
    expect([GROUP_ADAPTER_VERSION, OutputSchema.shape.contractVersion.value, GROUP_EVIDENCE_VERSION]).toEqual(['0.4.0', '0.4.0', '0.3.0']);
  });

  it('does not take a stored key that is no identity for an identified member', () => {
    const w = base();
    list(w, 'group-membership', [{ name: 'henry', n: 3 }]);
    const { output } = adapted(w);
    const henry = id('user', 'henry', 3);
    const text = JSON.stringify({ state: output.state, overlay: output.overlay, group: output.group });
    expect(text).toContain(henry);
    // The same output about somebody whose key is not an identity id, with the state and the overlay made again.
    const [slotName, otherName] = [henry, `henry#${uid(3)}`].map((member) => encodeGroupSlotKey({ by: 'member', member })) as [string, string];
    const renamed = JSON.parse(text.replaceAll(henry, `henry#${uid(3)}`).replaceAll(slotName, otherName)) as Record<'state' | 'overlay' | 'group', Record<string, unknown>>;
    const { scope, records } = renamed.state;
    const state = createEvidenceState({ schema: EVIDENCE_STATE_SEED_SCHEMA, scope, records, annotations: [] });
    if (!state.ok) throw new Error(JSON.stringify(state.issues));
    const { stateDigest, observedDigest } = state.value;
    const { scope: classes, bindings, listings } = renamed.overlay;
    const overlay = createStateOverlay(state.value, { schema: STATE_OVERLAY_SEED_SCHEMA, base: { stateDigest, observedDigest }, scope: classes, bindings, listings });
    if (!overlay.ok) throw new Error(JSON.stringify(overlay.issues));
    const forged: Record<string, unknown> = { ...output, state: state.value, overlay: overlay.value, group: renamed.group };
    delete forged['artifactDigest'];
    const c = canonicalBytes(forged);
    if (!c.ok) throw new Error(c.error);
    expect(issuesOf(validateGroupAdapterOutput(JSON.parse(JSON.stringify({ ...forged, artifactDigest: sha256Hex(c.value) }))))).toContain('integrity-mismatch declared complete exactly when the inventory state is complete and every membership entry is attributed to an identity with a recorded unique id');
  });

  it('gives equal outputs on every call and changes no input', () => {
    const w = base();
    list(w, 'group-membership', [{ name: 'erin', n: null }]);
    const before = JSON.stringify(w.observations);
    const [a, b] = [adapted(w), adapted(w)];
    expect(a.output).toEqual(b.output);
    expect(a.output.artifactDigest).toBe(b.output.artifactDigest);
    expect(JSON.stringify(w.observations)).toBe(before);
  });
});

describe('outputs of adapter contract 0.3.0', () => {
  const dir = path.resolve('test/fixtures/iam-group');
  const bytesOf = (file: string): Uint8Array => new Uint8Array(readFileSync(path.join(dir, file)));
  const json = (file: string): unknown => JSON.parse(readFileSync(path.join(dir, file), 'utf8')) as unknown;
  const historicalBytes = (): Uint8Array => bytesOf('slot-completeness/historical-0.3.0/adapter-output.json');
  const config = GroupEvidenceConfig.parse(json('membership-conflicts/group-config.json'));
  const BUNDLE = 'slot-completeness/unattributed/group-bundle.json';
  const normalized = (): GroupEvidence => {
    const validated = validateGroupBundle(json(BUNDLE) as Parameters<typeof validateGroupBundle>[0]);
    if (!validated.ok) throw new Error(JSON.stringify(validated.issues));
    return normalizeGroupEvidence({ config, validated: validated.value, bundleRaw: { kind: 'raw', sha256: sha256Hex(bytesOf(BUNDLE)), size: bytesOf(BUNDLE).byteLength }, documents: new Map() });
  };

  it('keep their bytes and are unsupported, not reinterpreted, also under a new label', () => {
    // The identity the historical build gave (commit 1da511c of this repository); see tools/migration/compare-group-evidence.mjs.
    expect(sha256Hex(historicalBytes())).toBe('7680c71c4fbcfc36ee475d00c30d6a14ae0ae294fba53f1cc706109316f75bcf');
    const output = JSON.parse(new TextDecoder().decode(historicalBytes())) as Record<string, unknown>;
    expect(output['contractVersion']).toBe('0.3.0');
    const unsupported = { ok: false, issues: [{ code: 'unsupported', pointer: '/contractVersion', message: 'contract version 0.3.0 is not supported; this build reads 0.4.0' }] };
    expect(readGroupAdapterOutput(historicalBytes())).toEqual(unsupported);
    expect(validateGroupAdapterOutput(output)).toEqual(unsupported);
    expect(assessAdapterFreshness(output, policyDoc({ asOf: AS_OF }))).toMatchObject({ ok: false, issues: [{ code: 'unsupported-version' }] });
    // Its content under the new label claims two listings that this contract does not allow.
    const relabelled: Record<string, unknown> = { ...output, contractVersion: '0.4.0' };
    delete relabelled['artifactDigest'];
    const c = canonicalBytes(relabelled);
    if (!c.ok) throw new Error(c.error);
    expect(issuesOf(validateGroupAdapterOutput({ ...relabelled, artifactDigest: sha256Hex(c.value) }))).toEqual(Array.from({ length: 2 }, () => 'integrity-mismatch declared complete exactly when the inventory state is complete and every membership entry is attributed to an identity with a recorded unique id'));
  });

  it('are replaced by adapting the same evidence again: only the two unsupported declarations differ', () => {
    const before = OutputSchema.omit({ contractVersion: true }).loose().parse(JSON.parse(new TextDecoder().decode(historicalBytes())));
    const evidence = normalized();
    const m1 = m1World([roleObs()], {}, IngestConfig.parse(json('membership-conflicts/m1-config.json')));
    const r = adaptGroupEvidence({ m1, group: { evidence, bundleBytes: bytesOf(BUNDLE), config, documents: new Map() } });
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    const after = r.value;
    // The same evidence artefact, by its digest: the normalizer did not change.
    expect(after.input.group).toEqual(before.input.group);
    expect(after.group.slots).toEqual(before.group.slots);
    expect(after.group.records).toEqual(before.group.records);
    const changed = after.group.listings.filter((l, i) => JSON.stringify(l) !== JSON.stringify(before.group.listings[i]));
    expect(changed.map((l) => l.inventoryId.replace('aws:aws:111111111111:-:', '')).sort()).toEqual([`membership:group:group/ops#${gid(1)}`, `user-groups:user:user/frank#${uid(2)}`]);
    for (const l of changed) expect({ ...l, declared: 'complete' }).toEqual(before.group.listings.find((x) => x.inventoryId === l.inventoryId));
    // The listing that names the first incarnation of erin by its unique id stays complete.
    expect(after.group.listings.find((l) => l.slotClass === 'group-membership' && l.inventoryId.endsWith(gid(2)))).toMatchObject({ declared: 'complete' });
    const bytes = serializeGroupAdapterOutput(after);
    expect(bytes.ok && readGroupAdapterOutput(bytes.value).ok).toBe(true);
  });
});
