// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * State freshness (M4a) with a verified adapter lineage: the existing
 * verifiers decide, their failures and their coverage are passed on, and an
 * incompatible request reads nothing. Synthetic runs only, published by
 * `ingest` into temporary stores.
 */
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { assessVerifiedAdapterFreshness, type AdapterFreshnessAnchor, type VerifiedAdapterFreshnessResult } from '../../src/application/adapter-freshness.js';
import { verifyM1AdapterLineage } from '../../src/application/adapter-lineage.js';
import { verifyGroupAdapterLineage } from '../../src/application/group-lineage.js';
import { GROUP_OVERLAY_ADAPTER_SCHEMA, M1_OVERLAY_ADAPTER_SCHEMA } from '../../src/domain/index.js';
import { assessAdapterFreshness } from '../../src/evidence/index.js';
import type { ArtifactStore } from '../../src/ports/index.js';
import { got, policyDoc } from '../evidence/freshness-world.js';
import { AS_OF } from '../evidence/helpers.js';
import { POLICY, copy } from '../evidence/m1-adapter-world.js';
import { answering, publishSeeds, withStore, type Seeds } from './ancestry-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 180_000 });

const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-freshness-'));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

let a: Seeds;
let b: Seeds;
/** A run that names a document that was not retained. */
let partial: Seeds;
beforeAll(async () => {
  const at = (name: string): string => path.join(scratch, name);
  a = await publishSeeds(at('a'), at('a-fixture'), 'app', { 'docs/p.json': POLICY });
  b = await publishSeeds(at('b'), at('b-fixture'), 'other', { 'docs/p.json': POLICY });
  partial = await publishSeeds(at('c'), at('c-fixture'), 'app', { 'docs/p.json': POLICY }, ['docs/missing.json']);
});

const policy = (parts: Parameters<typeof policyDoc>[0] = {}): Record<string, unknown> => policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: 7 * 86_400, ...parts });
const m1Anchor = (s: Seeds): AdapterFreshnessAnchor => ({ contract: M1_OVERLAY_ADAPTER_SCHEMA, runId: s.runId });
const groupAnchor = (s: Seeds): AdapterFreshnessAnchor => ({ contract: GROUP_OVERLAY_ADAPTER_SCHEMA, groupManifest: s.groupManifest });
const files = (ws: string): string[] => readdirSync(ws, { recursive: true, encoding: 'utf8' }).sort();

/** A store that must not be used. */
const untouchable = new Proxy({} as ArtifactStore, {
  get: () => {
    throw new Error('the store was used');
  },
});

const run = (s: Seeds, anchor: AdapterFreshnessAnchor, output: unknown, extra: { policy?: unknown; allowUnavailableDocuments?: boolean } = {}): Promise<VerifiedAdapterFreshnessResult> =>
  withStore(s.ws, (store) => assessVerifiedAdapterFreshness({ store: answering(store), anchor, output, policy: extra.policy ?? policy(), ...(extra.allowUnavailableDocuments === undefined ? {} : { allowUnavailableDocuments: extra.allowUnavailableDocuments }) }));

describe('verified adapter freshness', () => {
  it('states a verified lineage only with the result of the lineage verifier, and assesses the output that was verified', async () => {
    const before = files(a.ws);
    const m1 = await run(a, m1Anchor(a), copy(a.m1));
    if (!m1.ok) throw new Error(JSON.stringify(m1));
    expect(m1.value).toMatchObject({ basis: 'verified-lineage', adapter: { contract: M1_OVERLAY_ADAPTER_SCHEMA, artifactDigest: a.m1.artifactDigest }, lineage: { contract: M1_OVERLAY_ADAPTER_SCHEMA } });
    const lineage = await withStore(a.ws, (store) => verifyM1AdapterLineage({ store, runId: a.runId, output: a.m1 }));
    expect(lineage.ok && lineage.value).toEqual(m1.value.lineage.value);
    expect(m1.value.lineage.value.output.artifactDigest).toBe(m1.value.adapter.artifactDigest);

    const group = await run(a, groupAnchor(a), a.group);
    if (!group.ok) throw new Error(JSON.stringify(group));
    expect(group.value).toMatchObject({ basis: 'verified-lineage', adapter: { contract: GROUP_OVERLAY_ADAPTER_SCHEMA, artifactDigest: a.group.artifactDigest }, lineage: { contract: GROUP_OVERLAY_ADAPTER_SCHEMA, value: { coverage: 'complete' } } });
    const groupLineage = await withStore(a.ws, (store) => verifyGroupAdapterLineage({ store, groupManifest: a.groupManifest, output: a.group }));
    expect(groupLineage.ok && groupLineage.value).toEqual(group.value.lineage.value);

    for (const [r, output] of [[m1, a.m1], [group, a.group]] as const) {
      const structural = got(assessAdapterFreshness(output, policy()));
      expect(structural.basis).toBe('structurally-validated');
      expect(r.value.assessment).toEqual(structural.assessment);
      expect(Object.isFrozen(r.value)).toBe(true);
    }
    expect(files(a.ws)).toEqual(before);
  });

  it('refuses an incompatible time, policy, output or anchor before it uses the store', async () => {
    const refused = async (anchor: AdapterFreshnessAnchor, output: unknown, p: unknown): Promise<string | undefined> => {
      const r = await assessVerifiedAdapterFreshness({ store: untouchable, anchor, output, policy: p });
      if (r.ok || r.stage !== 'assessment') throw new Error('expected a refusal before the lineage');
      return r.issues[0]?.code;
    };
    expect(await refused(m1Anchor(a), a.m1, policy({ asOf: '2026-12-02T00:00:00Z' }))).toBe('analysis-time-mismatch');
    expect(await refused(groupAnchor(a), a.group, policy({ asOf: '2026-12-02T00:00:00Z' }))).toBe('analysis-time-mismatch');
    expect(await refused(m1Anchor(a), a.m1, policy({ defaultMaxAgeSeconds: 'x' }))).toBe('malformed');
    expect(await refused(m1Anchor(a), { ...copy(a.m1), artifactDigest: '0'.repeat(64) }, policy())).toBe('adapter-rejected');
    expect(await refused(m1Anchor(a), a.group, policy())).toBe('unsupported-version');
    expect(await refused(groupAnchor(a), a.m1, policy())).toBe('unsupported-version');
  });

  it('gives no assessment for a valid output that the anchor does not derive, with the status of the verifier', async () => {
    // Both outputs are structurally valid; only the lineage tells them apart.
    expect(got(assessAdapterFreshness(b.m1, policy())).basis).toBe('structurally-validated');
    expect(await run(a, m1Anchor(a), b.m1)).toMatchObject({ ok: false, stage: 'lineage', status: 'inconsistent' });
    expect(await run(a, groupAnchor(a), b.group)).toMatchObject({ ok: false, stage: 'lineage', status: 'inconsistent' });
    const missing = await run(a, m1Anchor(b), b.m1);
    expect(missing).toMatchObject({ ok: false, stage: 'lineage', status: 'insufficient-evidence' });
    expect(missing).not.toHaveProperty('value');
  });

  it('accepts partial document coverage only on request, and passes it on as partial', async () => {
    expect(await run(partial, m1Anchor(partial), partial.m1)).toMatchObject({ ok: false, stage: 'lineage', status: 'insufficient-evidence' });
    expect(await run(partial, groupAnchor(partial), partial.group)).toMatchObject({ ok: false, stage: 'lineage', status: 'insufficient-evidence' });
    for (const [anchor, output] of [[m1Anchor(partial), partial.m1], [groupAnchor(partial), partial.group]] as const) {
      const r = await run(partial, anchor, output, { allowUnavailableDocuments: true });
      expect(r).toMatchObject({ ok: true, value: { basis: 'verified-lineage', lineage: { value: { coverage: 'partial' } } } });
    }
  });

  it('verifies the output it assessed: the request is read once', async () => {
    const outputs: unknown[] = [copy(a.m1), b.m1];
    const r = await withStore(a.ws, (store) =>
      assessVerifiedAdapterFreshness({
        store: answering(store),
        anchor: m1Anchor(a),
        policy: policy(),
        get output() {
          return outputs.shift();
        },
      }),
    );
    expect(r).toMatchObject({ ok: true, value: { adapter: { artifactDigest: a.m1.artifactDigest }, lineage: { value: { output: { artifactDigest: a.m1.artifactDigest } } } } });
    expect(outputs).toEqual([b.m1]);
  });

  it('passes a declared document selection to the v0.1 verifier', async () => {
    const selected = await run(a, { contract: M1_OVERLAY_ADAPTER_SCHEMA, runId: a.runId, documentSelection: ['docs/p.json'] }, a.m1);
    expect(selected).toMatchObject({ ok: true, value: { lineage: { value: { documents: { selection: { source: 'declared', files: ['docs/p.json'] } } } } } });
    expect(await run(a, { contract: M1_OVERLAY_ADAPTER_SCHEMA, runId: a.runId, documentSelection: ['docs/none.json'] }, a.m1)).toMatchObject({ ok: false, stage: 'lineage' });
  });
});
