// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Membership listings with an unattributed entry through the whole chain:
 * lineage, overlay ancestry over the group seed and state freshness; and
 * outputs of adapter contract 0.3.0, which declared such listings complete,
 * at each of these boundaries. Synthetic runs only, published by `ingest`
 * into temporary stores.
 */
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { assessVerifiedAdapterFreshness } from '../../src/application/adapter-freshness.js';
import { verifyM1AdapterLineage } from '../../src/application/adapter-lineage.js';
import { verifyGroupAdapterLineage } from '../../src/application/group-lineage.js';
import { publishOverlayAncestry, verifyOverlayAncestry } from '../../src/application/overlay-ancestry.js';
import { GROUP_OVERLAY_ADAPTER_SCHEMA, GROUP_SUBJECT_KIND, GroupEvidenceManifest, M1_OVERLAY_ADAPTER_SCHEMA, OverlayAncestryManifest, type SlotClassView, type SlotRef, type StateOverlay } from '../../src/domain/index.js';
import { encodeGroupSlotKey, validateGroupAdapterOutput, viewSlot, viewSlotClass, viewSlotClassAsOf } from '../../src/evidence/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import { listingOf, recorded } from '../evidence/adapted-world.js';
import { policyDoc } from '../evidence/freshness-world.js';
import { AS_OF } from '../evidence/helpers.js';
import { POLICY } from '../evidence/m1-adapter-world.js';
import { G, U, gid, uid } from '../evidence/group-world.js';
import { answering, publishSeeds, withStore, writeSet, type Seeds } from './ancestry-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 180_000 });

const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-slot-completeness-'));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

/** An output of adapter contract 0.3.0, as its build wrote it. */
const historical = JSON.parse(readFileSync(path.resolve('test/fixtures/iam-group/slot-completeness/historical-0.3.0/adapter-output.json'), 'utf8')) as Record<string, unknown>;
const ERIN = `aws:aws:111111111111:-:user:user/erin#${uid(51)}`;
const DEV = `membership:aws:aws:111111111111:-:group:group/dev#${gid(9)}`;

let s: Seeds;
beforeAll(async () => {
  // `dev` lists erin by ARN only, between the deletion of the first erin and the creation of the second.
  s = await publishSeeds(path.join(scratch, 'ws'), path.join(scratch, 'fixture'), 'app', { 'docs/p.json': POLICY }, [], (w) => {
    w.group(G('dev'), gid(9));
    w.user(U('erin'), uid(50), { at: '2026-11-30T00:30:00Z' });
    w.user(U('erin'), uid(50), { outcome: 'not-found', at: '2026-11-30T01:00:00Z' });
    w.user(U('erin'), uid(51));
    w.members(G('dev'), [{ arn: U('erin'), userId: 'unknown' }], { groupId: gid(9), at: '2026-11-30T02:00:00Z' });
  });
});

const policy = policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: 7 * 86_400 });
const seedOf = (output: unknown): Parameters<typeof publishOverlayAncestry>[0]['seed'] => ({ contract: GROUP_OVERLAY_ADAPTER_SCHEMA, output, groupManifest: s.groupManifest });
const anchor = () => ({ contract: GROUP_OVERLAY_ADAPTER_SCHEMA, groupManifest: s.groupManifest }) as const;
const subject = (): string => listingOf(s.group, DEV).subject;
const member = (name: string): SlotRef => ({ subjectKind: GROUP_SUBJECT_KIND, subject: subject(), slotClass: 'group-membership', slotKey: { by: 'name', name } });
const erin = (): SlotRef => member(encodeGroupSlotKey({ by: 'member', member: ERIN }));
const query = () => ({ owner: { subjectKind: GROUP_SUBJECT_KIND, subject: subject() }, slotClass: 'group-membership' });
const statusIn = (o: StateOverlay, slot: SlotRef): string => {
  const v = viewSlot(o, s.group.state, slot);
  if (!v.ok) throw new Error(JSON.stringify(v.issues));
  return v.value.resolved.status;
};
const knownIn = (o: StateOverlay): SlotClassView => {
  const v = viewSlotClass(o, s.group.state, query());
  if (!v.ok) throw new Error(JSON.stringify(v.issues));
  return v.value;
};
const codeOf = (r: { ok: boolean; status?: string; issues?: readonly { code: string }[] }): string => (r.ok ? 'accepted' : `${r.status ?? '?'}/${r.issues?.[0]?.code ?? '?'}`);

describe('an unattributed member through the lineage', () => {
  it('reproduces the declaration from the stored bytes, and refuses one that was recorded otherwise', async () => {
    const listing = listingOf(s.group, DEV);
    expect([listing.observedCompleteness, listing.declared, statusIn(s.group.overlay, erin())]).toEqual(['complete', 'incomplete', 'unknown']);
    const verify = (output: unknown) => withStore(s.ws, (store) => verifyGroupAdapterLineage({ store: answering(store), groupManifest: s.groupManifest, output }));
    const r = await verify(s.group);
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    expect(r.value).toMatchObject({ status: 'verified', verifierVersion: '0.3.0', coverage: 'complete', group: { normalizationVersion: '0.3.0' }, output: { artifactDigest: s.group.artifactDigest } });
    // The absence claimed again, in the tables and the overlay, with every digest computed again.
    const forged = recorded(s.group, DEV, { observedCompleteness: 'complete', state: 'complete-non-empty', declared: 'complete' });
    expect(validateGroupAdapterOutput(forged).ok).toBe(false);
    expect(codeOf(await verify(forged))).toBe('inconsistent/output-invalid');
  });

  it('keeps the class open over a verified history that removes every known member', async () => {
    const seed = s.group.overlay;
    const known = seed.bindings.filter((b) => b.slot.slotClass === 'group-membership' && b.slot.subject === subject()).map((b) => b.slot);
    expect(known).toHaveLength(1);
    const ws = writeSet(seed, seed.overlayDigest, 'w', known.map((slot) => ({ op: 'remove' as const, slot })));
    const published = await withStore(s.ws, (store) => publishOverlayAncestry({ store, seed: seedOf(s.group), writeSets: [ws] }));
    if (!published.ok) throw new Error(JSON.stringify(published.issues));
    const { ref, finalOverlay } = published.value;
    const verified = await withStore(s.ws, (store) => verifyOverlayAncestry({ store: answering(store), ancestry: ref, finalOverlay }));
    expect(verified.ok && verified.value).toMatchObject({ status: 'verified', verifierVersion: '0.3.0' });
    expect(knownIn(finalOverlay)).toEqual(knownIn(seed));
    expect(knownIn(finalOverlay)).toMatchObject({ knowledge: 'open', reason: 'listing-incomplete' });
    expect([statusIn(finalOverlay, known[0] as SlotRef), statusIn(finalOverlay, erin())]).toEqual(['known-absent', 'unknown']);

    const fresh = await withStore(s.ws, (store) => assessVerifiedAdapterFreshness({ store: answering(store), anchor: anchor(), output: s.group, policy }));
    if (!fresh.ok) throw new Error(JSON.stringify(fresh.issues));
    const at = viewSlotClassAsOf(finalOverlay, fresh.value.state, fresh.value.assessment, query());
    expect(at.ok && at.value).toMatchObject({ knowledge: 'open', reason: 'listing-incomplete', assessment: { overlayDigest: finalOverlay.overlayDigest } });
    // The policy listing of the other group is complete, and closed at the same time.
    const ops = s.group.group.listings.find((l) => l.slotClass === 'group-inline-policy' && l.observedCompleteness === 'complete');
    const policies = viewSlotClassAsOf(finalOverlay, fresh.value.state, fresh.value.assessment, { owner: { subjectKind: GROUP_SUBJECT_KIND, subject: ops?.subject }, slotClass: 'group-inline-policy' });
    expect(policies.ok && policies.value).toMatchObject({ knowledge: 'closed', reason: 'listing-complete' });
  });

  it('reports outputs of contract 0.3.0 as unsupported at every boundary, and changes no stored byte', async () => {
    const stored = await withStore(s.ws, async (store) => {
      const output = await store.putCanonical(historical);
      const valid = await publishOverlayAncestry({ store, seed: seedOf(s.group), writeSets: [] });
      if (!output.ok || !valid.ok) throw new Error('setup');
      const manifest = OverlayAncestryManifest.parse(valid.value.manifest);
      const old = await store.putCanonical({ ...manifest, seed: { ...manifest.seed, output: output.value } });
      if (!old.ok) throw new Error('setup');
      return { old: old.value, finalOverlay: valid.value.finalOverlay };
    });
    const files = (): string[] => readdirSync(s.ws, { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => `${f.name} ${sha256Hex(new Uint8Array(readFileSync(path.join(f.parentPath, f.name))))}`).sort();
    const before = files();
    await withStore(s.ws, async (store) => {
      const readOnly = answering(store);
      expect(codeOf(await verifyGroupAdapterLineage({ store: readOnly, groupManifest: s.groupManifest, output: historical }))).toBe('unsupported/output-version');
      expect(codeOf(await verifyOverlayAncestry({ store: readOnly, ancestry: stored.old, finalOverlay: stored.finalOverlay }))).toBe('unsupported/seed-version');
      expect(codeOf(await publishOverlayAncestry({ store: readOnly, seed: seedOf(historical), writeSets: [] }))).toBe('unsupported/seed-version');
      expect(await assessVerifiedAdapterFreshness({ store: readOnly, anchor: anchor(), output: historical, policy })).toMatchObject({ ok: false, stage: 'assessment', issues: [{ code: 'unsupported-version' }] });
      // The group evidence and its manifest keep their version: the normalizer did not change.
      const manifest = await store.read(s.groupManifest);
      expect(manifest.ok && GroupEvidenceManifest.parse(JSON.parse(new TextDecoder().decode(manifest.value))).normalization.version).toBe('0.3.0');
      // Nor did the M1 adapter and its lineage.
      expect(s.m1).toMatchObject({ schema: M1_OVERLAY_ADAPTER_SCHEMA, contractVersion: '0.1.0' });
      expect((await verifyM1AdapterLineage({ store: readOnly, runId: s.runId, output: s.m1 })).ok).toBe(true);
    });
    expect(files()).toEqual(before);
  });
});
