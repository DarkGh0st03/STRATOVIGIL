// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Overlay ancestry: the manifest as trust anchor, the seed through the
 * accepted lineage verifier of each adapter contract, replay of the stored
 * write sets, the final overlay against the reconstruction, coverage, bounds,
 * typed failures, isolation and publication. Synthetic runs only, published
 * by `ingest` into temporary stores.
 */
import { mkdtempSync, readFileSync, readdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { OVERLAY_ANCESTRY_VERIFIER_LIMITS, publishOverlayAncestry, verifyOverlayAncestry, type OverlayAncestryPublication, type OverlayAncestryResult } from '../../src/application/overlay-ancestry.js';
import { GROUP_OVERLAY_ADAPTER_SCHEMA, M1_OVERLAY_ADAPTER_SCHEMA, OVERLAY_ANCESTRY_SCHEMA, STATE_OVERLAY_LIMITS, type CanonicalRef, type OverlayAncestryManifest, type StateOverlay } from '../../src/domain/index.js';
import { applyWriteSet, serializeStateOverlay, viewSlot } from '../../src/evidence/index.js';
import { canonicalBytes, canonicalDigest, sha256Hex } from '../../src/foundation/index.js';
import type { ArtifactStore } from '../../src/ports/index.js';
import { POLICY, POLICY_B } from '../evidence/m1-adapter-world.js';
import { answering, enc, objectPath, publishSeeds, put, resealedOverlay, slot, withStore, writeSet, type Seeds } from './ancestry-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 180_000 });

const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-ancestry-'));
let counter = 0;
const fresh = (name: string): string => path.join(scratch, `${String((counter += 1))}-${name}`);
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

type SeedKind = 'v0.1' | 'v0.2';
const seedOverlay = (s: Seeds, kind: SeedKind): StateOverlay => (kind === 'v0.1' ? s.m1.overlay : s.group.overlay);
const seedRequest = (s: Seeds, kind: SeedKind): OverlayAncestryPublication['seed'] =>
  kind === 'v0.1' ? { contract: M1_OVERLAY_ADAPTER_SCHEMA, output: s.m1, runId: s.runId } : { contract: GROUP_OVERLAY_ADAPTER_SCHEMA, output: s.group, groupManifest: s.groupManifest };

interface History {
  readonly ws: string;
  readonly ref: CanonicalRef;
  readonly manifest: OverlayAncestryManifest;
  readonly final: StateOverlay;
  readonly writeSets: readonly Record<string, unknown>[];
  /** Every overlay from the seed to the final one. */
  readonly overlays: readonly StateOverlay[];
}

/** Write sets applied one after the other; each step puts one value in a slot of its own name. */
function chain(seed: StateOverlay, names: readonly string[]): { writeSets: Record<string, unknown>[]; overlays: StateOverlay[] } {
  const overlays = [seed];
  const writeSets: Record<string, unknown>[] = [];
  for (const name of names) {
    const parent = overlays.at(-1) ?? seed;
    const doc = writeSet(seed, parent.overlayDigest, `ws-${name}`, [put(slot(seed, name), name)]);
    const r = applyWriteSet(parent, doc);
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    writeSets.push(doc);
    overlays.push(r.value);
  }
  return { writeSets, overlays };
}

async function history(s: Seeds, kind: SeedKind, names: readonly string[], allow?: boolean): Promise<History> {
  const { writeSets, overlays } = chain(seedOverlay(s, kind), names);
  const r = await withStore(s.ws, (store) => publishOverlayAncestry({ store, seed: seedRequest(s, kind), writeSets, ...(allow === undefined ? {} : { allowUnavailableDocuments: allow }) }));
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return { ws: s.ws, ref: r.value.ref, manifest: r.value.manifest, final: r.value.finalOverlay, writeSets, overlays };
}

const verify = (ws: string, ancestry: CanonicalRef, finalOverlay: unknown, allowUnavailableDocuments?: boolean): Promise<OverlayAncestryResult> =>
  withStore(ws, (store) => verifyOverlayAncestry({ store: answering(store), ancestry, finalOverlay, ...(allowUnavailableDocuments === undefined ? {} : { allowUnavailableDocuments }) }));

function failure(r: OverlayAncestryResult): { status: string; code: string; step: number | null } {
  if (r.ok) throw new Error('expected a failure');
  expect(r.issues).toHaveLength(1);
  return { status: r.status, code: r.issues[0]?.code ?? '', step: r.issues[0]?.step ?? null };
}

const store = (ws: string, value: unknown): Promise<CanonicalRef> =>
  withStore(ws, async (s) => {
    const r = await s.putCanonical(value);
    if (!r.ok) throw new Error(r.error.message);
    return r.value;
  });

/** Stores a changed copy of a manifest: a history as somebody else could state it, under its own identity. */
const forged = (h: History, change: (m: OverlayAncestryManifest) => void): Promise<CanonicalRef> => {
  const copy = structuredClone(h.manifest);
  change(copy);
  return store(h.ws, copy);
};

function at<T>(list: readonly T[], i: number): T {
  const x = list.at(i);
  if (x === undefined) throw new Error(`no element ${String(i)}`);
  return x;
}

let a: Seeds;
let b: Seeds;
let three: History;
let group: History;

beforeAll(async () => {
  a = await publishSeeds(fresh('ws'), fresh('fixture'), 'app', { 'p/a.json': POLICY });
  // Another run and another group manifest in the same store.
  b = await publishSeeds(a.ws, fresh('fixture'), 'app', { 'p/a.json': POLICY_B });
  three = await history(a, 'v0.1', ['x', 'y', 'z']);
  group = await history(a, 'v0.2', ['x', 'y']);
});

describe('overlay ancestry: verified histories', () => {
  it.each(['v0.1', 'v0.2'] as const)('verifies zero, one and several steps over a %s seed', async (kind) => {
    for (const names of [[], ['x'], ['x', 'y', 'z']]) {
      const h = await history(a, kind, names);
      const r = await verify(h.ws, h.ref, h.final);
      if (!r.ok) throw new Error(JSON.stringify(r.issues));
      expect(r.value).toMatchObject({
        status: 'verified',
        ancestry: h.ref,
        replay: { steps: names.length, writes: names.length },
        final: { overlayDigest: at(h.overlays, -1).overlayDigest, generation: names.length },
        seedCoverage: 'complete',
        authority: 'hypothetical',
      });
      expect(r.value.seed).toMatchObject({ overlayDigest: seedOverlay(a, kind).overlayDigest, contract: kind === 'v0.1' ? M1_OVERLAY_ADAPTER_SCHEMA : GROUP_OVERLAY_ADAPTER_SCHEMA });
      expect(r.value.seed.lineage.output.artifactDigest).toBe(kind === 'v0.1' ? a.m1.artifactDigest : a.group.artifactDigest);
      // The final overlay as stored bytes gives the same result, and zero steps give the seed itself.
      const bytes = serializeStateOverlay(h.final);
      if (!bytes.ok) throw new Error('serialize');
      expect(await verify(h.ws, h.ref, bytes.value)).toEqual(r);
      if (names.length === 0) expect(h.final).toEqual(seedOverlay(a, kind));
    }
  });

  it('keeps the observed evidence and the scope of the seed, whatever is written', () => {
    const { m1 } = a;
    const bound = at(m1.overlay.bindings, 0).slot;
    const r = applyWriteSet(m1.overlay, writeSet(m1.overlay, m1.overlay.overlayDigest, 'w', [put(bound, 'modelled')]));
    if (!r.ok) throw new Error('apply');
    const [before, after] = [viewSlot(m1.overlay, m1.state, bound), viewSlot(r.value, m1.state, bound)];
    if (!before.ok || !after.ok) throw new Error('view');
    expect(after.value.observed).toEqual(before.value.observed);
    expect([r.value.base, r.value.scope, r.value.bindings, r.value.listings]).toEqual([m1.overlay.base, m1.overlay.scope, m1.overlay.bindings, m1.overlay.listings]);
  });

  it('accepts independent histories from one seed, each under its own identity only', async () => {
    const left = await history(a, 'v0.1', ['x', 'l']);
    const right = await history(a, 'v0.1', ['x', 'r']);
    expect(left.ref.sha256).not.toBe(right.ref.sha256);
    expect((await verify(left.ws, left.ref, left.final)).ok).toBe(true);
    expect((await verify(right.ws, right.ref, right.final)).ok).toBe(true);
    for (const [h, other] of [[left, right], [right, left]] as const) expect(failure(await verify(h.ws, h.ref, other.final))).toEqual({ status: 'inconsistent', code: 'final-mismatch', step: null });
    // They share the first step and nothing after it.
    expect(at(left.manifest.steps, 0)).toEqual(at(right.manifest.steps, 0));
    expect(at(left.manifest.steps, 1).writeSet).not.toEqual(at(right.manifest.steps, 1).writeSet);
  });

  it('verifies a shorter history as its own, and never as evidence for a longer one', async () => {
    const two = await history(a, 'v0.1', ['x', 'y']);
    expect((await verify(two.ws, two.ref, two.final)).ok).toBe(true);
    expect(failure(await verify(two.ws, two.ref, three.final))).toEqual({ status: 'inconsistent', code: 'final-mismatch', step: null });
    expect(failure(await verify(three.ws, three.ref, two.final))).toEqual({ status: 'inconsistent', code: 'final-mismatch', step: null });
  });
});

describe('overlay ancestry: the manifest and its anchor', () => {
  it('rejects a manifest that is not the one the anchor names', async () => {
    const other = await history(a, 'v0.1', ['x', 'y', 'w']);
    const bytes = readFileSync(objectPath(a.ws, other.ref));
    const r = await withStore(a.ws, (s) => verifyOverlayAncestry({ store: answering(s, new Map([[three.ref.sha256, bytes]])), ancestry: three.ref, finalOverlay: other.final }));
    expect(failure(r)).toEqual({ status: 'inconsistent', code: 'manifest-mismatch', step: null });
    expect(failure(await verify(a.ws, { ...three.ref, sha256: '0'.repeat(64) }, three.final))).toEqual({ status: 'insufficient-evidence', code: 'manifest-unavailable', step: null });
  });

  it('tells unsupported versions from defects, and infers none', async () => {
    const change = (f: (m: Record<string, unknown>) => void): Promise<CanonicalRef> => forged(three, (m) => { f(m); });
    const seedOf = (m: Record<string, unknown>): Record<string, unknown> => m['seed'] as Record<string, unknown>;
    const cases: [(m: Record<string, unknown>) => void, string, string][] = [
      [(m) => { m['schema'] = 'stratovigil.overlay-ancestry/v0.2'; }, 'unsupported', 'manifest-version'],
      [(m) => { m['schema'] = 'stratovigil.something-else/v0.1'; }, 'inconsistent', 'manifest-mismatch'],
      [(m) => { seedOf(m)['contract'] = 'stratovigil.m1-overlay-adapter/v0.3'; }, 'unsupported', 'seed-version'],
      [(m) => { delete seedOf(m)['contract']; }, 'inconsistent', 'manifest-mismatch'],
      // A v0.1 seed anchored to a group manifest, and a v0.2 contract stated for a v0.1 output.
      [(m) => { seedOf(m)['lineage'] = { anchor: 'group-evidence-manifest', manifest: a.groupManifest }; }, 'inconsistent', 'manifest-mismatch'],
      [(m) => { m['seed'] = { ...seedOf(m), contract: GROUP_OVERLAY_ADAPTER_SCHEMA, lineage: { anchor: 'group-evidence-manifest', manifest: a.groupManifest } }; }, 'inconsistent', 'seed-mismatch'],
      [(m) => { m['identity'] = three.ref.sha256; }, 'inconsistent', 'manifest-mismatch'],
      [(m) => { m['final'] = { ...(m['final'] as object), generation: 2 }; }, 'inconsistent', 'manifest-mismatch'],
    ];
    for (const [f, status, code] of cases) expect(failure(await verify(a.ws, await change(f), three.final))).toEqual({ status, code, step: null });
  });

  it('rejects a manifest in another encoding, and malformed requests', async () => {
    const spaced = enc(JSON.stringify(three.manifest, null, 1));
    const ref: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(spaced), size: spaced.byteLength };
    const r = await withStore(a.ws, (s) => verifyOverlayAncestry({ store: answering(s, new Map([[ref.sha256, spaced]])), ancestry: ref, finalOverlay: three.final }));
    expect(failure(r)).toEqual({ status: 'inconsistent', code: 'manifest-mismatch', step: null });
    const bad = [null, { ...three.ref, kind: 'raw' }, { ...three.ref, sha256: 'x' }, { ...three.ref, size: -1 }, three.ref.sha256];
    for (const x of bad) expect(failure(await verify(a.ws, x as unknown as CanonicalRef, three.final)).code).toBe('invalid-request');
    expect(failure(await verify(a.ws, three.ref, three.final, 'yes' as unknown as boolean)).code).toBe('invalid-request');
  });
});

describe('overlay ancestry: the seed', () => {
  it('rejects a wrong artefact identity, seed overlay or evidence state', async () => {
    const zero = '0'.repeat(64);
    const cases: [(m: OverlayAncestryManifest) => void, string][] = [
      [(m) => { m.seed.artifactDigest = zero; }, 'seed-mismatch'],
      [(m) => { m.seed.overlayDigest = zero; }, 'seed-mismatch'],
      [(m) => { m.base.stateDigest = b.m1.state.stateDigest; }, 'state-mismatch'],
      [(m) => { m.base.observedDigest = zero; }, 'state-mismatch'],
    ];
    for (const [change, code] of cases) expect(failure(await verify(a.ws, await forged(three, change), three.final))).toEqual({ status: 'inconsistent', code, step: null });
  });

  it('rejects a seed of another run or of another group manifest, with the status of the seed verifier', async () => {
    const r1 = await verify(a.ws, await forged(three, (m) => { if (m.seed.lineage.anchor === 'ingest-run') m.seed.lineage.runId = b.runId; }), three.final);
    expect(r1).toMatchObject({ ok: false, status: 'inconsistent', issues: [{ code: 'seed-lineage', seedCode: 'snapshot-binding', step: null }] });
    const r2 = await verify(a.ws, await forged(group, (m) => { if (m.seed.lineage.anchor === 'group-evidence-manifest') m.seed.lineage.manifest = b.groupManifest; }), group.final);
    expect(r2).toMatchObject({ ok: false, status: 'inconsistent', issues: [{ code: 'seed-lineage', seedCode: 'ingest-lineage', step: null }] });
    const r3 = await verify(a.ws, await forged(three, (m) => { if (m.seed.lineage.anchor === 'ingest-run') m.seed.lineage.runId = '1'.repeat(64); }), three.final);
    expect(r3).toMatchObject({ ok: false, status: 'insufficient-evidence', issues: [{ code: 'seed-lineage', seedCode: 'run-unavailable' }] });
  });

  it('rejects another valid output under the identity of the manifest, and a missing one as missing evidence', async () => {
    const other = await store(a.ws, b.m1);
    expect(failure(await verify(a.ws, await forged(three, (m) => { m.seed.output = other; }), three.final))).toEqual({ status: 'inconsistent', code: 'seed-mismatch', step: null });
    expect(failure(await verify(a.ws, await forged(three, (m) => { m.seed.output = { kind: 'canonical', sha256: '2'.repeat(64), size: 10 }; }), three.final))).toEqual({ status: 'insufficient-evidence', code: 'seed-unavailable', step: null });
    // Substituted bytes under the right reference.
    const bytes = canonicalBytes(b.m1);
    if (!bytes.ok) throw new Error('canonical');
    const r = await withStore(a.ws, (s) => verifyOverlayAncestry({ store: answering(s, new Map([[three.manifest.seed.output.sha256, bytes.value]])), ancestry: three.ref, finalOverlay: three.final }));
    expect(failure(r)).toEqual({ status: 'inconsistent', code: 'seed-mismatch', step: null });
    // The right output, stored in another encoding under its own reference.
    const spaced = enc(JSON.stringify(a.m1, null, 1));
    const ref: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(spaced), size: spaced.byteLength };
    const manifest = await forged(three, (m) => { m.seed.output = ref; });
    const r2 = await withStore(a.ws, (s) => verifyOverlayAncestry({ store: answering(s, new Map([[ref.sha256, spaced]])), ancestry: manifest, finalOverlay: three.final }));
    expect(failure(r2)).toEqual({ status: 'inconsistent', code: 'seed-mismatch', step: null });
  });

  it('rejects an adapter output that holds an overlay with write sets already applied', async () => {
    // The output of the seed with its overlay replaced by the overlay of generation 1, sealed again.
    const copy: Record<string, unknown> = { ...(JSON.parse(JSON.stringify(a.m1)) as Record<string, unknown>), overlay: at(three.overlays, 1) };
    delete copy['artifactDigest'];
    const digest = canonicalDigest(copy);
    if (!digest.ok) throw new Error(digest.error);
    const output = await store(a.ws, { ...copy, artifactDigest: digest.value });
    const ref = await forged(three, (m) => {
      m.seed.output = output;
      m.seed.artifactDigest = digest.value;
      m.seed.overlayDigest = at(three.overlays, 1).overlayDigest;
      m.steps = m.steps.slice(1);
      m.final.generation = 2;
    });
    const r = await verify(a.ws, ref, three.final);
    expect(failure(r)).toEqual({ status: 'inconsistent', code: 'seed-mismatch', step: null });
    expect(!r.ok && r.issues[0]?.message).toContain('/overlay/generation');
  });

  it('reports partial seed evidence only on request, and keeps it partial after replay', async () => {
    const partial = await publishSeeds(fresh('ws'), fresh('fixture'), 'app', { 'p/a.json': POLICY }, ['p/missing.json']);
    const names = ['x', 'y'];
    const { writeSets } = chain(partial.m1.overlay, names);
    const refused = await withStore(partial.ws, (s) => publishOverlayAncestry({ store: s, seed: seedRequest(partial, 'v0.1'), writeSets }));
    expect(refused).toMatchObject({ ok: false, status: 'insufficient-evidence', issues: [{ code: 'seed-lineage', seedCode: 'documents-unavailable' }] });
    for (const kind of ['v0.1', 'v0.2'] as const) {
      const h = await history(partial, kind, names, true);
      expect(await verify(h.ws, h.ref, h.final)).toMatchObject({ ok: false, status: 'insufficient-evidence', issues: [{ code: 'seed-lineage' }] });
      const r = await verify(h.ws, h.ref, h.final, true);
      expect(r).toMatchObject({ ok: true, value: { seedCoverage: 'partial', replay: { steps: 2 }, seed: { lineage: { coverage: 'partial' } } } });
    }
  });

  it('binds a declared document selection of a v0.1 seed, sorted and unique', async () => {
    const publish = (documentSelection: readonly string[]) => withStore(a.ws, (st) => publishOverlayAncestry({ store: st, seed: { contract: M1_OVERLAY_ADAPTER_SCHEMA, output: a.m1, runId: a.runId, documentSelection }, writeSets: [] }));
    const declared = await publish(['p/a.json']);
    if (!declared.ok) throw new Error(JSON.stringify(declared.issues));
    expect(await verify(a.ws, declared.value.ref, a.m1.overlay)).toMatchObject({ ok: true, value: { seed: { lineage: { documents: { selection: { source: 'declared', files: ['p/a.json'] } } } } } });
    expect(await publish(['p/other.json'])).toMatchObject({ ok: false, status: 'inconsistent', issues: [{ code: 'seed-lineage', seedCode: 'selection-not-named' }] });
    const twice = await forged(three, (m) => { if (m.seed.lineage.anchor === 'ingest-run') m.seed.lineage.documentSelection = ['p/a.json', 'p/a.json']; });
    expect(failure(await verify(a.ws, twice, three.final))).toEqual({ status: 'inconsistent', code: 'manifest-mismatch', step: null });
  });
});

describe('overlay ancestry: replay', () => {
  const bytesOf = (v: unknown): Uint8Array => {
    const c = canonicalBytes(v);
    if (!c.ok) throw new Error(c.error);
    return c.value;
  };

  it('rejects substituted write-set bytes and reports a missing write set as missing evidence, with the step', async () => {
    const target = at(three.manifest.steps, 1).writeSet;
    const other = bytesOf({ ...at(three.writeSets, 1), rationale: 'another rationale' });
    const r = await withStore(a.ws, (s) => verifyOverlayAncestry({ store: answering(s, new Map([[target.sha256, other]])), ancestry: three.ref, finalOverlay: three.final }));
    expect(failure(r)).toEqual({ status: 'inconsistent', code: 'write-set-mismatch', step: 1 });
    const lost = await history(b, 'v0.1', ['lost-1', 'lost-2']);
    const file = objectPath(b.ws, at(lost.manifest.steps, 1).writeSet);
    const saved = readFileSync(file);
    unlinkSync(file);
    try {
      // The layer is still in the final overlay; it is not used to recreate the write set.
      expect(at(lost.final.layers, 1).writeSetId).toBe('ws-lost-2');
      expect(failure(await verify(b.ws, lost.ref, lost.final))).toEqual({ status: 'insufficient-evidence', code: 'write-set-unavailable', step: 1 });
    } finally {
      writeFileSync(file, saved);
    }
  });

  it('rejects write sets that are not canonical, not supported or not write sets', async () => {
    const doc = at(three.writeSets, 1);
    const cases: [Uint8Array, string, string][] = [
      [enc(JSON.stringify(doc, null, 1)), 'inconsistent', 'write-set-mismatch'],
      [enc('{"a":'), 'inconsistent', 'write-set-mismatch'],
      [bytesOf({ ...doc, schema: 'stratovigil.state-write-set/v0.2' }), 'unsupported', 'write-set-version'],
      [bytesOf({ ...doc, schema: 'stratovigil.state-overlay/v0.1' }), 'inconsistent', 'write-set-rejected'],
      [bytesOf({ ...doc, extra: 1 }), 'inconsistent', 'write-set-rejected'],
      [bytesOf({ ...doc, authority: 'observed' }), 'inconsistent', 'write-set-rejected'],
      [bytesOf({ ...doc, writer: 'somebody-else' }), 'inconsistent', 'write-set-rejected'],
    ];
    for (const [bytes, status, code] of cases) {
      const ref: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(bytes), size: bytes.byteLength };
      const manifest = await forged(three, (m) => { at(m.steps, 1).writeSet = ref; });
      const r = await withStore(a.ws, (s) => verifyOverlayAncestry({ store: answering(s, new Map([[ref.sha256, bytes]])), ancestry: manifest, finalOverlay: three.final }));
      expect(failure(r)).toEqual({ status, code, step: 1 });
    }
  });

  it('rejects reordered, dropped and sibling steps, wrong parents and wrong children', async () => {
    const sibling = await history(a, 'v0.1', ['x', 's']);
    const zero = '0'.repeat(64);
    const swap = (m: OverlayAncestryManifest): void => {
      const [first, second] = [at(m.steps, 0), at(m.steps, 1)];
      [first.writeSet, second.writeSet] = [second.writeSet, first.writeSet];
    };
    const cases: [string, (m: OverlayAncestryManifest) => void, string, number][] = [
      ['reordered steps', (m) => { m.steps = [at(m.steps, 1), at(m.steps, 0), at(m.steps, 2)]; }, 'parent-mismatch', 0],
      ['reordered write sets under the original digests', swap, 'parent-mismatch', 0],
      ['wrong parent', (m) => { at(m.steps, 1).parent = zero; }, 'parent-mismatch', 1],
      ['wrong child', (m) => { at(m.steps, 1).child = zero; }, 'child-mismatch', 1],
      ['a write set of a sibling branch', (m) => { at(m.steps, 2).writeSet = at(sibling.manifest.steps, 1).writeSet; }, 'parent-mismatch', 2],
      ['a step dropped from the middle', (m) => { m.steps = [at(m.steps, 0), at(m.steps, 2)]; m.final.generation = 2; }, 'parent-mismatch', 1],
    ];
    for (const [name, change, code, step] of cases) expect([name, failure(await verify(a.ws, await forged(three, change), three.final))]).toEqual([name, { status: 'inconsistent', code, step }]);
    // A truncated history that keeps claiming the final overlay: every step replays, the result is another overlay.
    const truncated = await forged(three, (m) => { m.steps = m.steps.slice(0, 2); m.final.generation = 2; });
    expect(failure(await verify(a.ws, truncated, three.final))).toEqual({ status: 'inconsistent', code: 'final-mismatch', step: null });
  });

  it('rejects a repeated write-set id, as the overlay contract does', async () => {
    const seed = a.m1.overlay;
    const first = at(three.overlays, 1);
    const again = writeSet(seed, first.overlayDigest, 'ws-x', [put(slot(seed, 'again'), 'again')]);
    const step = { writeSet: await store(a.ws, again), parent: first.overlayDigest, child: '0'.repeat(64) };
    const ref = await forged(three, (m) => { m.steps = [at(m.steps, 0), step]; m.final.generation = 2; });
    const r = await verify(a.ws, ref, three.final);
    expect(failure(r)).toEqual({ status: 'inconsistent', code: 'write-set-rejected', step: 1 });
    expect(!r.ok && r.issues[0]?.message).toContain('write-set-exists');
    expect(await withStore(a.ws, (s) => publishOverlayAncestry({ store: answering(s), seed: seedRequest(a, 'v0.1'), writeSets: [at(three.writeSets, 0), again] }))).toMatchObject({ ok: false, issues: [{ code: 'write-set-rejected', step: 1 }] });
  });
});

describe('overlay ancestry: the final overlay', () => {
  it('rejects an altered final overlay, also with its self-digest computed again', async () => {
    const altered = resealedOverlay(three.final, (o) => { at(o['layers'] as { rationale: string }[], 1).rationale = 'altered'; });
    // An overlay the manifest does not name is refused before the replay: no write set is read.
    const read: string[] = [];
    const early = await withStore(a.ws, (s) => {
      const checked = answering(s);
      const counting: ArtifactStore = { ...checked, read: (ref) => { read.push(ref.sha256); return checked.read(ref); } };
      return verifyOverlayAncestry({ store: counting, ancestry: three.ref, finalOverlay: altered });
    });
    expect(failure(early)).toEqual({ status: 'inconsistent', code: 'final-mismatch', step: null });
    expect(read).toContain(three.manifest.seed.output.sha256);
    for (const step of three.manifest.steps) expect(read).not.toContain(step.writeSet.sha256);
    // The same altered overlay, claimed by a manifest too: it is valid on its own, and no replay gives it.
    const claimed = await forged(three, (m) => { m.final.overlayDigest = altered['overlayDigest'] as string; });
    const r = await verify(a.ws, claimed, altered);
    expect(failure(r)).toEqual({ status: 'inconsistent', code: 'final-mismatch', step: null });
    expect(!r.ok && r.issues[0]?.message).toContain('the history gives overlay');
    // Another parent under the same layers.
    const reparented = resealedOverlay(three.final, (o) => { o['parent'] = '3'.repeat(64); });
    expect(failure(await verify(a.ws, await forged(three, (m) => { m.final.overlayDigest = reparented['overlayDigest'] as string; }), reparented)).code).toBe('final-mismatch');
  });

  it('rejects values that are not a valid overlay of the verified evidence state', async () => {
    const tampered = { ...structuredClone(three.final), generation: 2 };
    const cases: [unknown, string, string][] = [
      [null, 'inconsistent', 'final-invalid'],
      [enc('{"a":'), 'inconsistent', 'final-invalid'],
      [tampered, 'inconsistent', 'final-invalid'],
      [group.final, 'inconsistent', 'final-invalid'],
      [{ ...three.final, schema: 'stratovigil.state-overlay/v0.9' }, 'unsupported', 'final-version'],
      [new Uint8Array(STATE_OVERLAY_LIMITS.maxSerializedBytes + 1).fill(0x20), 'bounds', 'limit'],
    ];
    for (const [value, status, code] of cases) expect(failure(await verify(a.ws, three.ref, value))).toEqual({ status, code, step: null });
  });
});

describe('overlay ancestry: bounds', () => {
  it('refuses too many writes in one write set and over all of them, at the step that exceeds the bound', async () => {
    const seed = a.m1.overlay;
    const { maxWrites, maxWritesPerSet } = STATE_OVERLAY_LIMITS;
    const writes = (step: number, n: number) => Array.from({ length: n }, (_, i) => put(slot(seed, `w${String(step)}-${String(i)}`), 'v'));
    expect(await withStore(a.ws, (s) => publishOverlayAncestry({ store: answering(s), seed: seedRequest(a, 'v0.1'), writeSets: [writeSet(seed, seed.overlayDigest, 'big', writes(0, maxWritesPerSet + 1))] }))).toMatchObject({ ok: false, status: 'bounds', issues: [{ code: 'limit', step: 0 }] });
    const sets: Record<string, unknown>[] = [];
    let overlay = seed;
    for (let i = 0; i < maxWrites / maxWritesPerSet; i += 1) {
      const doc = writeSet(seed, overlay.overlayDigest, `w${String(i)}`, writes(i, maxWritesPerSet));
      const r = applyWriteSet(overlay, doc);
      if (!r.ok) throw new Error(JSON.stringify(r.issues[0]));
      overlay = r.value;
      sets.push(doc);
    }
    const full = await withStore(a.ws, (s) => publishOverlayAncestry({ store: s, seed: seedRequest(a, 'v0.1'), writeSets: sets }));
    if (!full.ok) throw new Error(JSON.stringify(full.issues));
    expect(await verify(a.ws, full.value.ref, overlay)).toMatchObject({ ok: true, value: { replay: { writes: maxWrites } } });
    // One write more than the cumulative bound, stated by a stored history: the step that exceeds it is named.
    const step = { writeSet: await store(a.ws, writeSet(seed, overlay.overlayDigest, 'extra', writes(99, 1))), parent: overlay.overlayDigest, child: '0'.repeat(64) };
    const ref = await store(a.ws, { ...full.value.manifest, steps: [...full.value.manifest.steps, step], final: { ...full.value.manifest.final, generation: sets.length + 1 } });
    expect(failure(await verify(a.ws, ref, overlay))).toEqual({ status: 'bounds', code: 'limit', step: sets.length });
  }, 300_000);

  it('refuses declared sizes over the per-artefact, read and replay bounds, before reading what they name', async () => {
    const L = OVERLAY_ANCESTRY_VERIFIER_LIMITS;
    const reads: string[] = [];
    const run = (ref: CanonicalRef) => withStore(a.ws, (s) => {
      const inner = answering(s);
      return verifyOverlayAncestry({ store: { ...inner, read: (r) => { reads.push(r.sha256); return inner.read(r); } }, ancestry: ref, finalOverlay: three.final });
    });
    const big = (size: number): CanonicalRef => ({ kind: 'canonical', sha256: '4'.repeat(64), size });
    const steps = (n: number, size: number) => (m: OverlayAncestryManifest): void => {
      m.steps = Array.from({ length: n }, () => ({ ...at(three.manifest.steps, 0), writeSet: big(size) }));
      m.final.generation = n;
    };
    const cases: [(m: OverlayAncestryManifest) => void, number | null, string][] = [
      [steps(2, L.maxWriteSetBytes + 1), 0, 'the write set exceeds'],
      [(m) => { m.seed.output = big(16 * 1024 * 1024 + 1); }, null, 'the adapter output'],
      [steps(Math.ceil(L.maxReadBytes / L.maxWriteSetBytes) + 1, L.maxWriteSetBytes), null, 'would read'],
      [steps(L.maxSteps, 32 * 1024), null, 'no step was applied'],
    ];
    for (const [change, step, text] of cases) {
      const r = await run(await forged(three, change));
      expect(failure(r)).toEqual({ status: 'bounds', code: 'limit', step });
      expect(!r.ok && r.issues[0]?.message).toContain(text);
    }
    expect(reads).not.toContain('4'.repeat(64));
    // A history whose cost is exactly the replay bound goes on to its first write set; one byte more is refused.
    const seedBytes = serializeStateOverlay(a.m1.overlay);
    if (!seedBytes.ok) throw new Error('seed');
    const n = L.maxSteps;
    const free = L.maxReplayBytes - n * seedBytes.value.byteLength;
    const each = Math.floor(free / ((n * (n + 1)) / 2));
    const last = each + (free - (each * n * (n + 1)) / 2);
    const exact = (extra: number) => (m: OverlayAncestryManifest): void => {
      steps(n, each)(m);
      at(m.steps, -1).writeSet = big(last + extra);
    };
    expect(failure(await run(await forged(three, exact(0))))).toEqual({ status: 'insufficient-evidence', code: 'write-set-unavailable', step: 0 });
    expect(failure(await run(await forged(three, exact(1))))).toEqual({ status: 'bounds', code: 'limit', step: null });
    expect(failure(await run({ ...three.ref, size: L.maxManifestBytes + 1 }))).toEqual({ status: 'bounds', code: 'limit', step: null });
  });
});

describe('overlay ancestry: read-only, deterministic, isolated', () => {
  const files = (dir: string): string[] => readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => path.join(e.parentPath, e.name)).sort().map((f) => `${f}:${sha256Hex(readFileSync(f))}`);

  it('gives the same results and diagnostics on every call, and changes neither the store nor its inputs', async () => {
    const before = files(a.ws);
    const mutable = JSON.parse(JSON.stringify(three.final)) as unknown;
    const text = JSON.stringify(mutable);
    const wrong = { ...three.ref, sha256: '5'.repeat(64) };
    for (const [ref, overlay] of [[three.ref, mutable], [group.ref, group.final], [three.ref, group.final], [wrong, mutable]] as const) {
      expect(await verify(a.ws, ref, overlay)).toEqual(await verify(a.ws, ref, overlay));
    }
    expect(JSON.stringify(mutable)).toBe(text);
    expect(Object.isFrozen(mutable)).toBe(false);
    expect(files(a.ws)).toEqual(before);
    const r = await verify(a.ws, three.ref, three.final);
    expect(r.ok && Object.isFrozen(r.value) && Object.isFrozen(r.value.seed) && Object.isFrozen(r.value.seed.lineage)).toBe(true);
  });

  it('leaves the seed and one branch unchanged while the other is built', () => {
    const seed = a.m1.overlay;
    const text = JSON.stringify(seed);
    const left = chain(seed, ['l1', 'l2']);
    const leftText = JSON.stringify(left.overlays);
    const right = chain(seed, ['r1', 'r2', 'r3']);
    expect([JSON.stringify(seed), JSON.stringify(left.overlays)]).toEqual([text, leftText]);
    expect(at(right.overlays, -1).layers.map((l) => l.writeSetId)).toEqual(['ws-r1', 'ws-r2', 'ws-r3']);
  });
});

describe('overlay ancestry: publication', () => {
  it('writes nothing for a history that does not verify, and refuses a store that misreports a reference', async () => {
    const good = three.writeSets;
    const publish = (s: ArtifactStore, over: Partial<OverlayAncestryPublication>) => publishOverlayAncestry({ store: s, seed: seedRequest(a, 'v0.1'), writeSets: good, ...over });
    await withStore(a.ws, async (s) => {
      // `answering` rejects every write.
      const ro = answering(s);
      expect(await publish(ro, { writeSets: [good[1], good[0]] })).toMatchObject({ ok: false, status: 'inconsistent', issues: [{ code: 'parent-mismatch', step: 0 }] });
      expect(await publish(ro, { writeSets: [undefined] })).toMatchObject({ ok: false, status: 'inconsistent', issues: [{ code: 'write-set-mismatch', step: 0 }] });
      expect(await publish(ro, { seed: { contract: M1_OVERLAY_ADAPTER_SCHEMA, output: a.m1, runId: b.runId } })).toMatchObject({ ok: false, status: 'inconsistent', issues: [{ code: 'seed-lineage', seedCode: 'snapshot-binding' }] });
      expect(await publish(ro, { seed: { contract: M1_OVERLAY_ADAPTER_SCHEMA, output: a.group, runId: a.runId } })).toMatchObject({ ok: false, status: 'inconsistent', issues: [{ code: 'seed-mismatch' }] });
      expect(await publish(ro, { seed: { contract: GROUP_OVERLAY_ADAPTER_SCHEMA, output: a.group, groupManifest: b.groupManifest } })).toMatchObject({ ok: false, issues: [{ code: 'seed-lineage' }] });
      const lying: ArtifactStore = { ...ro, putCanonical: (v) => ((v as { schema?: string }).schema === OVERLAY_ANCESTRY_SCHEMA ? Promise.resolve({ ok: true, value: group.ref }) : s.putCanonical(v)) };
      expect(await publish(lying, {})).toMatchObject({ ok: false, status: 'inconsistent', issues: [{ code: 'store' }] });
      const failing: ArtifactStore = { ...ro, putCanonical: () => Promise.resolve({ ok: false, error: { code: 'io', message: 'disk' } }) };
      expect(await publish(failing, {})).toMatchObject({ ok: false, status: 'insufficient-evidence', issues: [{ code: 'store' }] });
    });
  });

  it('gives the same identity again, from a serialized output too, and works on its own copy of the write sets', async () => {
    const bytes = canonicalBytes(a.m1);
    if (!bytes.ok) throw new Error('canonical');
    const docs = structuredClone(three.writeSets) as Record<string, unknown>[];
    const r = await withStore(a.ws, (s) => {
      const pending = publishOverlayAncestry({ store: s, seed: { contract: M1_OVERLAY_ADAPTER_SCHEMA, output: bytes.value, runId: a.runId }, writeSets: docs });
      for (const d of docs) d['rationale'] = 'changed after the call';
      return pending;
    });
    expect(r.ok && r.value.ref).toEqual(three.ref);
    expect(r.ok && r.value.finalOverlay.overlayDigest).toBe(three.final.overlayDigest);
  });
});
