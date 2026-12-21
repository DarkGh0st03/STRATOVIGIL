// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Overlay ancestry at the generation bound of the overlay contract: a history
 * of 1024 steps verifies, a longer one is refused. In a file of its own
 * because applying 1024 write sets takes many seconds.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, expect, it } from 'vitest';
import { publishOverlayAncestry, verifyOverlayAncestry } from '../../src/application/overlay-ancestry.js';
import { M1_OVERLAY_ADAPTER_SCHEMA, STATE_OVERLAY_LIMITS, type AncestryStep, type StateOverlay } from '../../src/domain/index.js';
import { applyWriteSet, applyWriteSetBytes } from '../../src/evidence/index.js';
import { canonicalBytes } from '../../src/foundation/index.js';
import { POLICY } from '../evidence/m1-adapter-world.js';
import { answering, publishSeeds, put, slot, withStore, writeSet } from './ancestry-world.js';

const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-ancestry-limits-'));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

it('verifies a history of the maximum generation, and refuses a longer one', async () => {
  const max = STATE_OVERLAY_LIMITS.maxGeneration;
  const s = await publishSeeds(path.join(scratch, 'ws'), path.join(scratch, 'fixture'), 'app', { 'p/a.json': POLICY });
  const seed = s.m1.overlay;
  const doc = (base: string, name: string) => writeSet(seed, base, name, [put(slot(seed, name), 'v')]);
  await withStore(s.ws, async (store) => {
    const request = { contract: M1_OVERLAY_ADAPTER_SCHEMA, output: s.m1, runId: s.runId } as const;
    const zero = await publishOverlayAncestry({ store, seed: request, writeSets: [] });
    if (!zero.ok) throw new Error(JSON.stringify(zero.issues));
    const stored = async (value: unknown) => {
      const r = await store.putCanonical(value);
      if (!r.ok) throw new Error(r.error.message);
      return r.value;
    };
    const steps: AncestryStep[] = [];
    let overlay = seed;
    // The estimate behind the replay cost stays above every overlay, by the margin of the layer envelope, up to the last digit of the generation.
    const size = (o: StateOverlay): number => {
      const b = canonicalBytes(o);
      if (!b.ok) throw new Error(b.error);
      return b.value.byteLength;
    };
    let estimate = size(seed);
    let cost = 0;
    for (let i = 0; i < max; i += 1) {
      const w = doc(overlay.overlayDigest, `g${String(i)}`);
      const r = applyWriteSet(overlay, w);
      if (!r.ok) throw new Error(JSON.stringify(r.issues[0]));
      steps.push({ writeSet: await stored(w), parent: overlay.overlayDigest, child: r.value.overlayDigest });
      overlay = r.value;
      estimate += steps[i]?.writeSet.size ?? 0;
      cost += estimate;
      if ([1, 9, 10, 99, 100, 999, 1000, max].includes(i + 1)) expect([i + 1, estimate - size(overlay)]).toEqual([i + 1, 117 * (i + 1) - 60 - String(i + 1).length]);
    }
    const manifest = { ...zero.value.manifest, steps, final: { overlayDigest: overlay.overlayDigest, generation: max } };
    const verified = await verifyOverlayAncestry({ store: answering(store), ancestry: await stored(manifest), finalOverlay: overlay });
    expect(verified).toMatchObject({ ok: true, value: { replay: { steps: max, writes: max, cost }, final: { generation: max } } });

    const more = doc(overlay.overlayDigest, 'one-more');
    const beyond = applyWriteSet(overlay, more);
    expect(!beyond.ok && beyond.issues[0]?.code).toBe('generation-limit');
    // The generic replay reports the same limit as a bound, not as a defect of the write set.
    const bytes = canonicalBytes(more);
    if (!bytes.ok) throw new Error(bytes.error);
    expect(applyWriteSetBytes(overlay, bytes.value)).toMatchObject({ ok: false, status: 'bounds', code: 'limit' });
    const longer = { ...manifest, steps: [...steps, { writeSet: await stored(more), parent: overlay.overlayDigest, child: '0'.repeat(64) }], final: { ...manifest.final, generation: max + 1 } };
    expect(await verifyOverlayAncestry({ store: answering(store), ancestry: await stored(longer), finalOverlay: overlay })).toMatchObject({ ok: false, status: 'bounds', issues: [{ code: 'limit', step: null }] });
    expect(await publishOverlayAncestry({ store: answering(store), seed: request, writeSets: Array.from({ length: max + 1 }, () => more) })).toMatchObject({ ok: false, status: 'bounds', issues: [{ code: 'limit', step: null }] });
  });
}, 600_000);
