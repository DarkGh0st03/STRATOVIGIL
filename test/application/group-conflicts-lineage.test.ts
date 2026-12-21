// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Group evidence with several contradicted memberships through the whole
 * chain: manifest, lineage, overlay ancestry over the group seed and state
 * freshness; and the artifacts of the earlier versions at each of these
 * boundaries. Synthetic runs only, published by `ingest` into temporary stores.
 */
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { assessVerifiedAdapterFreshness } from '../../src/application/adapter-freshness.js';
import { verifyM1AdapterLineage } from '../../src/application/adapter-lineage.js';
import { verifyGroupAdapterLineage } from '../../src/application/group-lineage.js';
import { publishOverlayAncestry, verifyOverlayAncestry } from '../../src/application/overlay-ancestry.js';
import { GROUP_OVERLAY_ADAPTER_SCHEMA, GroupEvidenceManifest, M1_OVERLAY_ADAPTER_SCHEMA, OverlayAncestryManifest, type CanonicalRef } from '../../src/domain/index.js';
import { groupMembershipContradictionsOf } from '../../src/evidence/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import { policyDoc } from '../evidence/freshness-world.js';
import { AS_OF } from '../evidence/helpers.js';
import { POLICY } from '../evidence/m1-adapter-world.js';
import { G, U, gid, uid } from '../evidence/group-world.js';
import { answering, publishSeeds, put, slot, withStore, writeSet, type Seeds } from './ancestry-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 180_000 });

const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-group-conflicts-'));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

let s: Seeds;
/** An output of the historical adapter contract 0.2.0 over group evidence 0.2.1, as its build wrote it. */
const historical = JSON.parse(readFileSync(path.resolve('test/fixtures/iam-group/membership-conflicts/historical-0.2.1/adapter-output.json'), 'utf8')) as Record<string, unknown>;
beforeAll(async () => {
  // Two users name `ops`, whose complete listing omits both.
  s = await publishSeeds(path.join(scratch, 'ws'), path.join(scratch, 'fixture'), 'app', { 'docs/p.json': POLICY }, [], (w) => {
    for (const [name, n] of [['bob', 2], ['carol', 3]] as const) {
      w.user(U(name), uid(n));
      w.userGroups(U(name), [{ arn: G('ops'), groupId: gid(1) }], { userId: uid(n) });
    }
  });
});

const policy = policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: 7 * 86_400 });
const read = async (ref: CanonicalRef): Promise<unknown> =>
  withStore(s.ws, async (store) => {
    const r = await store.read(ref);
    if (!r.ok) throw new Error('read');
    return JSON.parse(new TextDecoder().decode(r.value)) as unknown;
  });
const storeForged = (value: unknown): Promise<CanonicalRef> =>
  withStore(s.ws, async (store) => {
    const r = await store.putCanonical(value);
    if (!r.ok) throw new Error(r.error.message);
    return r.value;
  });
const codeOf = (r: { ok: boolean; status?: string; issues?: readonly { code: string }[] }): string => (r.ok ? 'accepted' : `${r.status ?? '?'}/${r.issues?.[0]?.code ?? '?'}`);

describe('contradicted memberships through the lineage', () => {
  it('reproduces the evidence and the output, with every pair, from the stored bytes', async () => {
    const pairs = groupMembershipContradictionsOf(s.group);
    expect(pairs.ok && pairs.value.map((p) => /user\/(\w+)#/.exec(p.user)?.[1])).toEqual(['bob', 'carol']);
    const r = await withStore(s.ws, (store) => verifyGroupAdapterLineage({ store: answering(store), groupManifest: s.groupManifest, output: s.group }));
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    expect(r.value).toMatchObject({ status: 'verified', verifierVersion: '0.3.0', coverage: 'complete', group: { normalizationVersion: '0.3.0' }, output: { artifactDigest: s.group.artifactDigest } });
  });

  it('verifies a history over the group seed, and assesses its freshness', async () => {
    const seed = s.group.overlay;
    const ws = writeSet(seed, seed.overlayDigest, 'w', [put(slot(seed, 'x'), 'modelled')]);
    const published = await withStore(s.ws, (store) => publishOverlayAncestry({ store, seed: { contract: GROUP_OVERLAY_ADAPTER_SCHEMA, output: s.group, groupManifest: s.groupManifest }, writeSets: [ws] }));
    if (!published.ok) throw new Error(JSON.stringify(published.issues));
    const { ref, finalOverlay, manifest } = published.value;
    const verified = await withStore(s.ws, (store) => verifyOverlayAncestry({ store: answering(store), ancestry: ref, finalOverlay }));
    expect(verified.ok && verified.value).toMatchObject({ status: 'verified', verifierVersion: '0.3.0', seed: { contract: GROUP_OVERLAY_ADAPTER_SCHEMA } });
    // The final overlay declares none of the contradicted inventories complete.
    const memberships = finalOverlay.listings.filter((l) => l.slotClass === 'group-membership' || l.slotClass === 'user-group-membership');
    expect(memberships.map((l) => l.completeness)).toEqual(['incomplete', 'incomplete', 'incomplete']);

    const fresh = await withStore(s.ws, (store) => assessVerifiedAdapterFreshness({ store: answering(store), anchor: { contract: GROUP_OVERLAY_ADAPTER_SCHEMA, groupManifest: s.groupManifest }, output: s.group, policy }));
    expect(fresh.ok && fresh.value).toMatchObject({ basis: 'verified-lineage', adapter: { artifactDigest: s.group.artifactDigest } });

    // A history over an output of the earlier adapter contract is unsupported: not inconsistent, and not read as current.
    const stored = await withStore(s.ws, async (store) => {
      const r = await store.putCanonical(historical);
      if (!r.ok) throw new Error(r.error.message);
      return r.value;
    });
    const old = await storeForged({ ...OverlayAncestryManifest.parse(manifest), seed: { ...manifest.seed, output: stored } });
    expect(codeOf(await withStore(s.ws, (store) => verifyOverlayAncestry({ store: answering(store), ancestry: old, finalOverlay })))).toBe('unsupported/seed-version');
    expect(codeOf(await withStore(s.ws, (store) => publishOverlayAncestry({ store, seed: { contract: GROUP_OVERLAY_ADAPTER_SCHEMA, output: historical, groupManifest: s.groupManifest }, writeSets: [] })))).toBe('unsupported/seed-version');
  });

  it('reports the outputs and manifests of the earlier versions as unsupported, and changes no stored byte', async () => {
    const manifest = GroupEvidenceManifest.parse(await read(s.groupManifest));
    const old = await storeForged({ ...manifest, normalization: { ...manifest.normalization, version: '0.2.1' } });
    const files = (): string[] => readdirSync(s.ws, { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => `${f.name} ${sha256Hex(new Uint8Array(readFileSync(path.join(f.parentPath, f.name))))}`).sort();
    const before = files();
    await withStore(s.ws, async (store) => {
      expect(codeOf(await verifyGroupAdapterLineage({ store: answering(store), groupManifest: s.groupManifest, output: historical }))).toBe('unsupported/output-version');
      expect(codeOf(await verifyGroupAdapterLineage({ store: answering(store), groupManifest: old, output: s.group }))).toBe('unsupported/normalization-version');
      expect(await assessVerifiedAdapterFreshness({ store: answering(store), anchor: { contract: GROUP_OVERLAY_ADAPTER_SCHEMA, groupManifest: s.groupManifest }, output: historical, policy })).toMatchObject({ ok: false, stage: 'assessment', issues: [{ code: 'unsupported-version' }] });
      // The M1 adapter and its lineage do not read group evidence: unchanged.
      expect(s.m1).toMatchObject({ schema: M1_OVERLAY_ADAPTER_SCHEMA, contractVersion: '0.1.0' });
      expect((await verifyM1AdapterLineage({ store: answering(store), runId: s.runId, output: s.m1 })).ok).toBe(true);
    });
    expect(files()).toEqual(before);
  });
});
