// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The adapter's own comparison of the two membership directions: over its
 * tables it finds the contradictions the group evidence records, and refuses
 * an output whose recorded completeness does not follow from them. Also the
 * artifacts of group evidence 0.2.1, which keep their bytes and are reported
 * as unsupported. Synthetic evidence only.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  GROUP_OVERLAY_ADAPTER_CONTRACT_VERSION,
  GROUP_SUBJECT_KIND,
  GroupEvidence as GroupEvidenceSchema,
  GroupEvidenceConfig,
  IngestConfig,
  STATE_OVERLAY_SEED_SCHEMA,
  type GroupEvidence,
  type GroupListingEntry,
  type GroupOverlayAdapterOutput,
} from '../../src/domain/index.js';
import {
  GROUP_EVIDENCE_VERSION,
  adaptGroupEvidence,
  assessAdapterFreshness,
  createStateOverlay,
  encodeGroupSlotKey,
  groupMembershipContradictionsOf,
  normalizeGroupEvidence,
  readGroupAdapterOutput,
  validateGroupAdapterOutput,
  validateGroupBundle,
  viewSlot,
  type GroupAdapterResult,
} from '../../src/evidence/index.js';
import { canonicalBytes, canonicalDigest, sha256Hex } from '../../src/foundation/index.js';
import { policyDoc } from './freshness-world.js';
import { AS_OF } from './helpers.js';
import { roleObs, world as m1World } from './m1-adapter-world.js';
import { CONFIG, FRESH, G, STALE, U, World, gid, review, uid } from './group-world.js';

const M1 = m1World([roleObs()]);
const enc = (v: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify(v));

function adapted(w: World): { evidence: GroupEvidence; output: GroupOverlayAdapterOutput } {
  const bundle = w.bundle();
  const { evidence } = review(w, CONFIG, bundle);
  const r = adaptGroupEvidence({ m1: M1, group: { evidence, bundleBytes: enc(bundle), config: CONFIG, documents: w.documents } });
  if (!r.ok) throw new Error(JSON.stringify(r.issues.slice(0, 3)));
  return { evidence, output: r.value };
}

const issuesOf = <T>(r: GroupAdapterResult<T>): string[] => {
  if (r.ok) throw new Error('expected a rejection');
  return r.issues.map((i) => `${i.code} ${i.message}`);
};

const listingOf = (o: GroupOverlayAdapterOutput, inventoryId: string): GroupListingEntry => {
  const l = o.group.listings.find((x) => x.inventoryId === inventoryId);
  if (l === undefined) throw new Error(`no listing ${inventoryId}`);
  return l;
};

/** The output with one inventory recorded otherwise, in its tables and its overlay, and every digest computed again. */
function recorded(o: GroupOverlayAdapterOutput, inventoryId: string, change: { observedCompleteness: string; state: string; declared: 'complete' | 'incomplete' }): unknown {
  const listing = listingOf(o, inventoryId);
  const { base, scope, bindings } = o.overlay;
  const overlay = createStateOverlay(o.state, { schema: STATE_OVERLAY_SEED_SCHEMA, base, scope, bindings, listings: o.overlay.listings.map((l) => (l.owner.subject === listing.subject && l.slotClass === listing.slotClass ? { ...l, completeness: change.declared } : l)) });
  if (!overlay.ok) throw new Error(JSON.stringify(overlay.issues));
  const copy = JSON.parse(JSON.stringify(o)) as Record<string, unknown> & { group: { listings: Record<string, unknown>[] } };
  delete copy['artifactDigest'];
  copy.group.listings = copy.group.listings.map((l) => (l['inventoryId'] === inventoryId ? { ...l, ...change } : l));
  copy['overlay'] = JSON.parse(JSON.stringify(overlay.value));
  const d = canonicalDigest(copy);
  if (!d.ok) throw new Error(d.error);
  return { ...copy, artifactDigest: d.value };
}

const COMPLETE = { observedCompleteness: 'complete', state: 'complete-non-empty', declared: 'complete' } as const;
const CONTRADICTED = { observedCompleteness: 'contradicted', state: 'conflicting', declared: 'incomplete' } as const;

/** ops omits alice and bob, who name it; sales and henry agree. */
function world(): World {
  const w = new World();
  w.group(G('ops'), gid(1));
  w.group(G('sales'), gid(2));
  w.user(U('alice'), uid(1));
  w.user(U('bob'), uid(2));
  w.user(U('henry'), uid(3));
  w.members(G('ops'), [], { groupId: gid(1) });
  w.members(G('sales'), [{ arn: U('henry'), userId: uid(3) }], { groupId: gid(2) });
  w.userGroups(U('alice'), [{ arn: G('ops'), groupId: gid(1) }], { userId: uid(1) });
  w.userGroups(U('bob'), [{ arn: G('ops'), groupId: gid(1) }], { userId: uid(2) });
  w.userGroups(U('henry'), [{ arn: G('sales'), groupId: gid(2) }], { userId: uid(3) });
  return w;
}
const inventoryId = (e: GroupEvidence, arn: string): string => {
  const i = [...e.memberships, ...e.userGroups].find((x) => x.owner.arn === arn);
  if (i === undefined) throw new Error(arn);
  return i.inventoryId;
};

describe('group adapter: the recorded completeness follows from the tables', () => {
  it('names every pair the group evidence records, and declares no contradicted inventory complete', () => {
    const { evidence, output } = adapted(world());
    const pairs = groupMembershipContradictionsOf(output);
    expect(pairs.ok && pairs.value.map((p) => `${p.group}|${p.user}`)).toEqual(evidence.conflicts.filter((c) => c.predicate === 'group-membership').map((c) => c.subject).sort());
    expect(pairs.ok && pairs.value).toHaveLength(2);
    const memberships = output.group.listings.filter((l) => l.slotClass === 'group-membership' || l.slotClass === 'user-group-membership');
    expect(memberships).toHaveLength(5);
    expect(memberships.map((l) => [l.inventoryId, l.observedCompleteness, l.declared])).toEqual(
      memberships.map((l) => [l.inventoryId, ...(/sales|henry/.test(l.inventoryId) ? ['complete', 'complete'] : ['contradicted', 'incomplete'])]),
    );
    expect(output.contractVersion).toBe('0.3.0');
  });

  it('refuses a contradicted inventory recorded as complete, in either direction', () => {
    const { evidence, output } = adapted(world());
    // The result of the historical defect: bob still complete although ops omits them.
    expect(issuesOf(validateGroupAdapterOutput(recorded(output, inventoryId(evidence, U('bob')), COMPLETE)))).toEqual([
      'integrity-mismatch the recorded completeness is complete; the parts and the other membership direction give contradicted',
    ]);
    expect(issuesOf(validateGroupAdapterOutput(recorded(output, inventoryId(evidence, G('ops')), { ...COMPLETE, state: 'complete-empty' })))).toEqual([
      'integrity-mismatch the recorded completeness is complete; the parts and the other membership direction give contradicted',
    ]);
  });

  it('refuses a contradiction that no pair and no part supports', () => {
    const { evidence, output } = adapted(world());
    for (const arn of [G('sales'), U('henry')]) {
      expect(issuesOf(validateGroupAdapterOutput(recorded(output, inventoryId(evidence, arn), CONTRADICTED)))).toEqual([
        'integrity-mismatch the recorded completeness is contradicted; the parts and the other membership direction give complete',
      ]);
    }
  });

  it('derives the completeness by the parts of an inventory from what each part lists', () => {
    // Complete parts that disagree, by ARN or by unique id; an incomplete part that adds an entry; only incomplete or unknown parts.
    const cases: [string, (w: World) => void, string][] = [
      ['two complete parts', (w) => { w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }]); w.members(G('ops'), []); }, 'contradicted'],
      ['an incomplete part outside', (w) => { w.members(G('ops'), []); w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }], { truncated: true }); }, 'contradicted'],
      ['two unique ids for one name', (w) => { w.members(G('ops'), [{ arn: U('dave'), userId: uid(40) }]); w.members(G('ops'), [{ arn: U('dave'), userId: uid(41) }]); }, 'contradicted'],
      ['one unique id and none', (w) => { w.members(G('ops'), [{ arn: U('dave'), userId: uid(40) }]); w.members(G('ops'), [{ arn: U('dave'), userId: 'unknown' }]); }, 'complete'],
      ['a stale part that disagrees', (w) => { w.members(G('ops'), []); w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }], { at: STALE }); }, 'complete'],
      ['a truncated part', (w) => { w.members(G('ops'), [], { truncated: true }); }, 'incomplete'],
      ['a part of unknown completeness', (w) => { w.members(G('ops'), [], { truncated: 'unknown' }); }, 'unknown'],
    ];
    for (const [name, build, expected] of cases) {
      const w = new World();
      w.group(G('ops'), gid(1));
      w.user(U('alice'), uid(1));
      build(w);
      const { evidence, output } = adapted(w);
      const ops = listingOf(output, inventoryId(evidence, G('ops')));
      expect([name, ops.observedCompleteness, ops.declared]).toEqual([name, expected, expected === 'complete' ? 'complete' : 'incomplete']);
      const other = expected === 'complete' ? CONTRADICTED : { ...COMPLETE, state: ops.members.length === 0 ? 'complete-empty' : 'complete-non-empty' };
      if (ops.basis.length > 0 && (expected === 'complete' || ops.parts.some((p) => p.usable && p.completeness === 'complete'))) {
        expect(issuesOf(validateGroupAdapterOutput(recorded(output, ops.inventoryId, other)))[0]).toContain(`give ${expected}`);
      }
    }
  });

  it('refuses parts that do not say what their records say', () => {
    const w = new World();
    w.group(G('ops'), gid(1));
    w.user(U('alice'), uid(1));
    w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }], { id: 'm1', groupId: gid(1) });
    w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }], { id: 'm2', groupId: gid(1), truncated: true });
    w.members(G('ops'), [], { id: 'm3', groupId: gid(1), at: STALE });
    const { evidence, output } = adapted(w);
    const id = inventoryId(evidence, G('ops'));
    const forged = (observationId: string, change: Record<string, unknown>): string[] => {
      const copy = JSON.parse(JSON.stringify(output)) as Record<string, unknown> & { group: { listings: { inventoryId: string; parts: { observationId: string }[] }[] } };
      delete copy['artifactDigest'];
      for (const p of copy.group.listings.find((l) => l.inventoryId === id)?.parts ?? []) if (p.observationId === observationId) Object.assign(p, change);
      const d = canonicalDigest(copy);
      if (!d.ok) throw new Error(d.error);
      return issuesOf(validateGroupAdapterOutput({ ...copy, artifactDigest: d.value })).map((m) => m.replace('integrity-mismatch ', ''));
    };
    // A usable part that lists an entry, presented as unusable.
    expect(forged('m2', { usable: false, completeness: 'not-usable' })).toEqual(['a slot of the inventory is not listed by usable parts of it', 'part m2 is recorded otherwise in the state']);
    expect(forged('m2', { usable: false })).toContain('part m2 is usable exactly when it has a completeness');
    // A stale part presented as a complete one: the empty listing would contradict the others.
    expect(forged('m3', { usable: true, completeness: 'complete' })).toEqual(['the recorded completeness is complete; the parts and the other membership direction give contradicted', 'part m3 is recorded otherwise in the state']);
    expect(forged('m3', { completeness: 'complete' })).toEqual(['part m3 is usable exactly when it has a completeness']);
  });

  it('documents no absence while an unattributed reference may be the member the other direction names', () => {
    const undetermined = (userId: string, claims: boolean): { evidence: GroupEvidence; output: GroupOverlayAdapterOutput } => {
      const w = new World();
      w.group(G('ops'), gid(1));
      w.user(U('erin'), uid(50), { at: STALE });
      w.user(U('erin'), uid(50), { outcome: 'not-found', at: '2026-11-30T01:00:00Z' });
      w.user(U('erin'), uid(51), { at: FRESH });
      // Listed between the deletion and the recreation of the user, without a unique id.
      w.members(G('ops'), [{ arn: U('erin'), userId }], { groupId: gid(1), at: '2026-11-30T02:00:00Z' });
      w.userGroups(U('erin'), claims ? [{ arn: G('ops'), groupId: gid(1) }] : [], { userId: uid(51) });
      return adapted(w);
    };
    const erin = `aws:aws:111111111111:-:user:user/erin#${uid(51)}`;
    const absenceOf = (o: GroupOverlayAdapterOutput, l: GroupListingEntry): string => {
      const v = viewSlot(o.overlay, o.state, { subjectKind: GROUP_SUBJECT_KIND, subject: l.subject, slotClass: 'group-membership', slotKey: { by: 'name', name: encodeGroupSlotKey({ by: 'member', member: erin }) } });
      if (!v.ok) throw new Error(JSON.stringify(v.issues));
      return v.value.observed.status;
    };
    const { evidence, output } = undetermined('unknown', true);
    const ops = listingOf(output, inventoryId(evidence, G('ops')));
    // Neither a contradiction nor an absence: the listing is complete as observed, and not declared complete.
    expect(evidence.conflicts).toEqual([]);
    expect(groupMembershipContradictionsOf(output)).toEqual({ ok: true, value: [] });
    expect([ops.observedCompleteness, ops.state, ops.declared, absenceOf(output, ops)]).toEqual(['complete', 'complete-non-empty', 'incomplete', 'unknown']);
    expect(issuesOf(validateGroupAdapterOutput(recorded(output, ops.inventoryId, COMPLETE)))[0]).toContain('no unattributed reference may stand for a membership');

    // The same with a second reference to that name that has another unique id. The slots are in the
    // order of their digests, so the ids put that reference both before and after the other one.
    const before = new Set<boolean>();
    for (const other of [90, 91, 92, 93, 94, 95, 96, 97]) {
      const both = new World();
      both.group(G('ops'), gid(1));
      both.user(U('erin'), uid(50), { at: STALE });
      both.user(U('erin'), uid(50), { outcome: 'not-found', at: '2026-11-30T01:00:00Z' });
      both.user(U('erin'), uid(51), { at: FRESH });
      both.members(G('ops'), [{ arn: U('erin'), userId: 'unknown' }], { groupId: gid(1), at: '2026-11-30T02:00:00Z' });
      both.members(G('ops'), [{ arn: U('erin'), userId: uid(other) }], { groupId: gid(1) });
      both.userGroups(U('erin'), [{ arn: G('ops'), groupId: gid(1) }], { userId: uid(51) });
      const two = adapted(both);
      expect(groupMembershipContradictionsOf(two.output)).toEqual({ ok: true, value: [] });
      const listing = listingOf(two.output, inventoryId(two.evidence, G('ops')));
      expect(listing).toMatchObject({ observedCompleteness: 'complete', declared: 'incomplete' });
      const members = listing.members.map((m) => ('member' in m ? m.member : ''));
      expect(members).toHaveLength(2);
      before.add(members[0]?.endsWith('#unpinned') === false);
    }
    expect(before).toEqual(new Set([true, false]));

    // Another unique id tells the two apart: a contradiction. Without the claim of the user side, the listing is declared complete.
    const other = undetermined(uid(50), true);
    expect(groupMembershipContradictionsOf(other.output)).toMatchObject({ ok: true, value: [{ user: erin, observedBy: 'user-group-membership' }] });
    const unclaimed = undetermined('unknown', false);
    expect(listingOf(unclaimed.output, inventoryId(unclaimed.evidence, G('ops'))).declared).toBe('complete');
  });
});

describe('artifacts of group evidence 0.2.1', () => {
  const dir = path.resolve('test/fixtures/iam-group/membership-conflicts');
  const bytesOf = (file: string): Uint8Array => new Uint8Array(readFileSync(path.join(dir, file)));
  const json = (file: string): unknown => JSON.parse(readFileSync(path.join(dir, file), 'utf8')) as unknown;
  const historical = (): GroupEvidence => GroupEvidenceSchema.parse(json('historical-0.2.1/group-evidence.json'));
  const config = GroupEvidenceConfig.parse(json('group-config.json'));
  const renormalized = (): GroupEvidence => {
    const bundle = bytesOf('conflicting/group-bundle.json');
    const validated = validateGroupBundle(json('conflicting/group-bundle.json') as Parameters<typeof validateGroupBundle>[0]);
    if (!validated.ok) throw new Error(JSON.stringify(validated.issues));
    return normalizeGroupEvidence({ config, validated: validated.value, bundleRaw: { kind: 'raw', sha256: sha256Hex(bundle), size: bundle.byteLength }, documents: new Map() });
  };
  const adaptHistoricalInput = (evidence: GroupEvidence): GroupAdapterResult<GroupOverlayAdapterOutput> =>
    adaptGroupEvidence({ m1: m1World([roleObs()], {}, IngestConfig.parse(json('m1-config.json'))), group: { evidence, bundleBytes: bytesOf('conflicting/group-bundle.json'), config, documents: new Map() } });

  it('keep their bytes and identities', () => {
    // The identities the historical build gave (commit 80c94dc of this repository); see tools/migration/compare-group-evidence.mjs.
    expect(sha256Hex(bytesOf('historical-0.2.1/group-evidence.json'))).toBe('9c4c8877958502270bc4b68c2694692f7d38cff13aed3ba6ad1ee8a5e565d811');
    expect(sha256Hex(bytesOf('historical-0.2.1/adapter-output.json'))).toBe('df60cf1a19a0a62d47423f5485ed808b5f2dac17a43cdb1955a1cebff03ff7b3');
    expect(historical().component.version).toBe('0.2.1');
  });

  it('are told apart as unsupported, never read as the current version or as malformed', () => {
    const output = json('historical-0.2.1/adapter-output.json') as Record<string, unknown>;
    expect(output['contractVersion']).toBe('0.2.0');
    for (const r of [readGroupAdapterOutput(bytesOf('historical-0.2.1/adapter-output.json')), validateGroupAdapterOutput(output)]) {
      expect(r).toEqual({ ok: false, issues: [{ code: 'unsupported', pointer: '/contractVersion', message: `contract version 0.2.0 is not supported; this build reads ${GROUP_OVERLAY_ADAPTER_CONTRACT_VERSION}` }] });
    }
    expect(assessAdapterFreshness(output, policyDoc({ asOf: AS_OF }))).toMatchObject({ ok: false, issues: [{ code: 'unsupported-version' }] });
    expect(issuesOf(adaptHistoricalInput(historical()))[0]).toMatch(/^unsupported /);
    // A new label on historical content is not a migration.
    expect(issuesOf(adaptHistoricalInput({ ...historical(), component: { ...historical().component, version: GROUP_EVIDENCE_VERSION } }))[0]).toMatch(/^evidence-mismatch /);
    expect(issuesOf(validateGroupAdapterOutput({ ...output, contractVersion: GROUP_OVERLAY_ADAPTER_CONTRACT_VERSION })).length).toBeGreaterThan(0);
    expect(issuesOf(validateGroupAdapterOutput({ ...output, contractVersion: 3 }))[0]).toMatch(/^malformed /);
    expect(issuesOf(validateGroupAdapterOutput({ ...output, schema: 'stratovigil.other/v0.1' }))[0]).toMatch(/^malformed /);
  });

  it('are replaced by normalizing the same bundle again, under a new identity', () => {
    const [before, after] = [historical(), renormalized()];
    const subjects = (e: GroupEvidence): string[] => e.conflicts.map((c) => c.subject.replaceAll('aws:aws:111111111111:-:', ''));
    const [ops, dev, qa] = [`group:group/ops#${gid(1)}`, `group:group/dev#${gid(2)}`, `group:group/qa#${gid(3)}`];
    const [alice, bob, carol] = [`user:user/alice#${uid(1)}`, `user:user/bob#${uid(2)}`, `user:user/carol#${uid(3)}`];
    expect(new Set(subjects(before))).toEqual(new Set([`${ops}|${alice}`, `${dev}|${carol}`]));
    expect(new Set(subjects(after))).toEqual(new Set([`${ops}|${alice}`, `${ops}|${bob}`, `${dev}|${carol}`, `${qa}|${carol}`]));
    // The facts and the raw input are the same; only the reading of the contradictions differs.
    expect([after.bundleRaw, after.observations, after.identities, after.policyInventories]).toEqual([before.bundleRaw, before.observations, before.identities, before.policyInventories]);
    const [a, b] = [canonicalBytes(before), canonicalBytes(after)];
    if (!a.ok || !b.ok) throw new Error('canonical form');
    expect(sha256Hex(a.value)).not.toBe(sha256Hex(b.value));
    expect(adaptHistoricalInput(after).ok).toBe(true);
  });
});
