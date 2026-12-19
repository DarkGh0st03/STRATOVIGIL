// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Lineage of an M1 overlay adapter output: binding to the published ingest
 * run its snapshot comes from, independent derivation of the semantic
 * configuration digest, document coverage and reproduction. Synthetic runs
 * only, published by `ingest` into temporary stores; forged runs are written
 * with the store's own publication, which checks references but not the
 * transitive integrity the lineage verifier must check.
 */
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { M1_ADAPTER_LINEAGE_ISSUE_CODES, M1_ADAPTER_LINEAGE_LIMITS, verifyM1AdapterLineage, type M1AdapterLineageRequest, type M1AdapterLineageResult } from '../../src/application/adapter-lineage.js';
import { ingest } from '../../src/application/ingest.js';
import { semanticConfigOf } from '../../src/application/semantic-config.js';
import { BUNDLE_LIMITS, IngestConfig, MAX_RETAINED_DOCUMENT_BYTES, Snapshot, type ArtifactRef, type CanonicalRef, type M1OverlayAdapterOutput, type RawRef, type RunManifest } from '../../src/domain/index.js';
import { adaptM1Snapshot, normalize, serializeM1AdapterOutput, validateBundle } from '../../src/evidence/index.js';
import { canonicalDigest, decodeJson } from '../../src/foundation/index.js';
import type { ArtifactStore } from '../../src/ports/index.js';
import { SOURCES, bundle, config, obs } from '../evidence/helpers.js';
import { DUPLICATE_KEY, POLICY, POLICY_B, docSlot, inlineListing, listingContent, roleObs } from '../evidence/m1-adapter-world.js';

// End-to-end ingests on the real file system: explicit bounds instead of the 5 s default.
vi.setConfig({ testTimeout: 60_000, hookTimeout: 120_000 });

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const BASIC = path.join(root, 'test', 'fixtures', 'm1', 'basic');
const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-lineage-'));
let counter = 0;
const fresh = (name: string): string => path.join(scratch, `${String((counter += 1))}-${name}`);

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// Runs

interface Run {
  readonly ws: string;
  readonly runId: string;
  readonly manifest: RunManifest;
}

async function withStore<T>(ws: string, use: (store: FsArtifactStore) => Promise<T>): Promise<T> {
  const store = await FsArtifactStore.open(ws);
  try {
    return await use(store);
  } finally {
    await store.dispose();
  }
}

async function readRef(ws: string, ref: ArtifactRef): Promise<Uint8Array> {
  return withStore(ws, async (store) => {
    const r = await store.read(ref);
    if (!r.ok) throw new Error(r.error.message);
    return r.value;
  });
}

const json = (bytes: Uint8Array): unknown => JSON.parse(new TextDecoder().decode(bytes)) as unknown;
const output = (m: RunManifest, role: string): CanonicalRef => {
  const r = m.semantic.outputs.find((o) => o.role === role)?.ref;
  if (r === undefined) throw new Error(role);
  return r;
};
const input = (m: RunManifest, role: string, file?: string): RawRef => {
  const r = m.semantic.inputs.find((i) => i.role === role && (file === undefined || i.file === file))?.ref;
  if (r === undefined) throw new Error(role);
  return r;
};

/** Publishes a synthetic run with `ingest`: bundle observations, document files (null: not written) and a configuration. */
async function publish(observations: Record<string, unknown>[], files: Record<string, string | Uint8Array | null> = {}, cfg: IngestConfig = config()): Promise<Run> {
  const fixture = fresh('fixture');
  mkdirSync(fixture, { recursive: true });
  writeFileSync(path.join(fixture, 'bundle.json'), JSON.stringify({ ...bundle(observations), sources: SOURCES }));
  for (const [file, content] of Object.entries(files)) {
    if (content === null) continue;
    mkdirSync(path.dirname(path.join(fixture, file)), { recursive: true });
    writeFileSync(path.join(fixture, file), content);
  }
  writeFileSync(path.join(fixture, 'ingest-config.json'), JSON.stringify(cfg));
  return publishFixture(fixture, path.join(fixture, 'ingest-config.json'), null);
}

async function publishFixture(fixture: string, configFile: string, candidates: string | null): Promise<Run> {
  const ws = fresh('ws');
  const outcome = await ingest({ fixture, config: configFile, workspace: ws, candidates });
  if (outcome.kind !== 'published') throw new Error(JSON.stringify(outcome).slice(0, 400));
  const runId = (outcome.summary as { runId: string }).runId;
  const manifest = await withStore(ws, async (store) => {
    const r = await store.readRun(runId);
    if (!r.ok || r.value.manifest.schema !== 'stratovigil.run-manifest/v0.1') throw new Error('not an ingest run');
    return r.value.manifest;
  });
  return { ws, runId, manifest };
}

/** A copy of a run's workspace, to tamper with. */
function copyOf(run: Run): Run {
  const ws = fresh('copy');
  cpSync(run.ws, ws, { recursive: true });
  return { ...run, ws };
}

/** The adapter output of a run's snapshot, with the given documents supplied (default: every retained document). */
async function adapterOutputOf(run: Run, selection?: readonly string[]): Promise<M1OverlayAdapterOutput> {
  const snapshot = Snapshot.parse(json(await readRef(run.ws, output(run.manifest, 'snapshot'))));
  const bundleBytes = await readRef(run.ws, input(run.manifest, 'fixture-bundle'));
  const cfg = IngestConfig.parse(json(await readRef(run.ws, input(run.manifest, 'ingest-config'))));
  const documents = new Map<string, Uint8Array>();
  for (const i of run.manifest.semantic.inputs) {
    if (i.role !== 'policy-document' || (selection !== undefined && !selection.includes(i.file))) continue;
    documents.set(i.file, await readRef(run.ws, i.ref));
  }
  const r = adaptM1Snapshot({ snapshot, bundleBytes, config: cfg, documents });
  if (!r.ok) throw new Error(JSON.stringify(r.issues.slice(0, 3)));
  return r.value;
}

async function lineageOf(ws: string, request: Omit<M1AdapterLineageRequest, 'store'>): Promise<M1AdapterLineageResult> {
  return withStore(ws, (store) => verifyM1AdapterLineage({ ...request, store }));
}

function failure(r: M1AdapterLineageResult): { status: string; code: string } {
  if (r.ok) throw new Error('expected a failure');
  expect(r.issues).toHaveLength(1);
  return { status: r.status, code: r.issues[0]?.code ?? '' };
}

/** The message of a failure: diagnostics are stable, so tests may name the check that failed. */
function messageOf(r: M1AdapterLineageResult): string {
  if (r.ok) throw new Error('expected a failure');
  return r.issues[0]?.message ?? '';
}

/** Publishes a forged manifest (semantic section changed, digest resealed) into a copy of the run's workspace. */
async function forged(run: Run, change: (s: RunManifest['semantic']) => RunManifest['semantic'], ws = copyOf(run).ws): Promise<Run> {
  const semantic = change(structuredClone(run.manifest.semantic));
  const d = canonicalDigest(semantic);
  if (!d.ok) throw new Error(d.error);
  const manifest: RunManifest = { ...run.manifest, semantic, semanticDigest: d.value };
  return withStore(ws, async (store) => {
    const p = await store.publishRun(manifest);
    if (!p.ok) throw new Error(p.error.message);
    return { ws, runId: p.value.runId, manifest };
  });
}

async function put(ws: string, value: unknown): Promise<CanonicalRef> {
  return withStore(ws, async (store) => {
    const p = await store.putCanonical(value);
    if (!p.ok) throw new Error(p.error.message);
    return p.value;
  });
}

async function putRaw(ws: string, bytes: Uint8Array): Promise<RawRef> {
  return withStore(ws, async (store) => {
    const p = await store.putRaw(bytes);
    if (!p.ok) throw new Error(p.error.message);
    return p.value;
  });
}

/** A store that forwards reads to another and refuses writes. */
const passThrough = (inner: ArtifactStore): ArtifactStore => ({
  read: (ref) => inner.read(ref),
  verify: (ref) => inner.verify(ref),
  readRun: (id) => inner.readRun(id),
  putRaw: () => Promise.reject(new Error('no write expected')),
  putCanonical: () => Promise.reject(new Error('no write expected')),
  publishRun: () => Promise.reject(new Error('no write expected')),
  listRuns: () => inner.listRuns(),
  dispose: () => Promise.resolve(),
});

const objectPath = (ws: string, ref: ArtifactRef): string => path.join(ws, 'objects', ref.kind, 'sha256', ref.sha256.slice(0, 2), ref.sha256);

/** SHA-256 of every file under a directory, by relative path. */
function tree(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string): void => {
    for (const name of readdirSync(d).sort()) {
      const p = path.join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else out[path.relative(dir, p)] = createHash('sha256').update(readFileSync(p)).digest('hex');
    }
  };
  walk(dir);
  return out;
}

/** The fields of an output the tests change. */
interface Editable {
  schema: string;
  contractVersion: string;
  input: { bundleRaw: unknown; bundleId: string; analysisAsOf: string; semanticConfigDigest: string; documents: unknown };
  subjects: { existence: string }[];
  slots: { listed: string }[];
  listings: { members: unknown[] }[];
  records: { rawPointer: string }[];
  artifactDigest?: string;
}

/** Re-seals an output whose body was changed (artifact digest recomputed). */
function resealed(o: M1OverlayAdapterOutput, change: (body: Editable) => void): unknown {
  const body = structuredClone(o) as unknown as Editable;
  delete body.artifactDigest;
  change(body);
  const d = canonicalDigest(body);
  if (!d.ok) throw new Error(d.error);
  return { ...body, artifactDigest: d.value };
}

// ---------------------------------------------------------------------------
// The reference world: a role with an inline listing and three inline slots,
// documents accepted (two), rejected (one, duplicate key) and never retained
// (one missing file); a second world without unavailable documents.

const listing = (): Record<string, unknown> => obs({ id: 'l', subject: inlineListing(), content: listingContent(['a', 'b', 'c']) });
const COMPLETE_FILES = { 'p/a.json': POLICY, 'p/b.json': POLICY_B, 'p/c.json': DUPLICATE_KEY };
const completeWorld = (): Record<string, unknown>[] => [roleObs(), listing(), docSlot('sa', 'a', 'p/a.json'), docSlot('sb', 'b', 'p/b.json'), docSlot('sc', 'c', 'p/c.json')];

let complete: Run; // accepted a, b; rejected c
let completeOutput: M1OverlayAdapterOutput; // every retained document supplied
let other: Run; // another run: other analysis world

beforeAll(async () => {
  complete = await publish(completeWorld(), COMPLETE_FILES);
  completeOutput = await adapterOutputOf(complete);
  other = await publish([roleObs(), listing(), docSlot('sa', 'a', 'p/a.json')], { 'p/a.json': POLICY_B });
});

describe('adapter lineage: a valid run', () => {
  it('verifies an output produced with every retained document, and states what it established', async () => {
    const r = await lineageOf(complete.ws, { runId: complete.runId, output: completeOutput });
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    const v = r.value;
    expect(v.status).toBe('verified');
    expect(v.run.runId).toBe(complete.runId);
    expect(v.run.semanticDigest).toBe(complete.manifest.semanticDigest);
    expect(v.snapshot).toEqual(output(complete.manifest, 'snapshot'));
    expect(v.bundle).toEqual(input(complete.manifest, 'fixture-bundle'));
    expect(v.configuration).toEqual({ raw: input(complete.manifest, 'ingest-config'), semanticConfigDigest: complete.manifest.semantic.semanticConfigDigest });
    expect(v.output.artifactDigest).toBe(completeOutput.artifactDigest);
    expect(v.coverage).toBe('complete');
    expect(v.documents).toEqual({
      named: 3,
      reproduced: 3,
      unavailable: 0,
      recordedCheckedCount: 3,
      selection: { source: 'determined', binding: 'count-only', files: ['p/a.json', 'p/b.json', 'p/c.json'] },
      entries: [
        { file: 'p/a.json', state: 'accepted', verification: 'reproduced', inSelection: true },
        { file: 'p/b.json', state: 'accepted', verification: 'reproduced', inSelection: true },
        { file: 'p/c.json', state: 'rejected', verification: 'reproduced', inSelection: true },
      ],
    });
    expect(Object.isFrozen(v) && Object.isFrozen(v.documents.entries[0])).toBe(true);
  });

  it('verifies an output produced with no document, and the serialized form of an output', async () => {
    const none = await adapterOutputOf(complete, []);
    const r = await lineageOf(complete.ws, { runId: complete.runId, output: none });
    expect(r.ok && r.value.documents.recordedCheckedCount === 0 && r.value.documents.selection.source === 'determined').toBe(true);
    expect(r.ok && r.value.documents.entries.every((e) => !e.inSelection && e.verification === 'reproduced')).toBe(true);
    const bytes = serializeM1AdapterOutput(completeOutput);
    if (!bytes.ok) throw new Error('serialize');
    const fromBytes = await lineageOf(complete.ws, { runId: complete.runId, output: bytes.value });
    expect(fromBytes.ok).toBe(true);
    // A plain (unvalidated) copy of a v0.1 output is read and checked like any other.
    const plain = await lineageOf(complete.ws, { runId: complete.runId, output: JSON.parse(JSON.stringify(completeOutput)) as unknown });
    expect(plain).toEqual(fromBytes);
  });

  it('verifies the outputs of an existing fixture run (rejected and unreferenced documents, candidates)', async () => {
    const run = await publishFixture(BASIC, path.join(BASIC, 'ingest-config.json'), path.join(BASIC, 'candidates.json'));
    const out = await adapterOutputOf(run);
    const r = await lineageOf(run.ws, { runId: run.runId, output: out, allowUnavailableDocuments: true });
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    expect(r.value.documents.named).toBe(out.input.documents.named);
    expect(r.value.documents.reproduced + r.value.documents.unavailable).toBe(r.value.documents.named);
  });
});

describe('adapter lineage: binding to the run', () => {
  it('rejects an output of another run (cross-run substitution), both ways', async () => {
    const otherOutput = await adapterOutputOf(other);
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: otherOutput }))).toEqual({ status: 'inconsistent', code: 'snapshot-binding' });
    expect(failure(await lineageOf(other.ws, { runId: other.runId, output: completeOutput }))).toEqual({ status: 'inconsistent', code: 'snapshot-binding' });
  });

  it('rejects an output naming another bundle or analysis time, even with a recomputed digest', async () => {
    // The bundle reference is also carried by every record, so the read checks of the output already reject it.
    const bundleRef = resealed(completeOutput, (b) => {
      b.input.bundleRaw = input(other.manifest, 'fixture-bundle');
    });
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: bundleRef }))).toEqual({ status: 'inconsistent', code: 'output-invalid' });
    const time = resealed(completeOutput, (b) => {
      b.input.analysisAsOf = '2026-12-02T00:00:00Z';
    });
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: time }))).toEqual({ status: 'inconsistent', code: 'output-binding' });
    const bundleId = resealed(completeOutput, (b) => {
      b.input.bundleId = 'another-bundle';
    });
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: bundleId }))).toEqual({ status: 'inconsistent', code: 'output-binding' });
    const named = resealed(completeOutput, (b) => {
      b.input.documents = { named: 4, verified: 3 };
    });
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: named }))).toEqual({ status: 'inconsistent', code: 'documents-named' });
  });

  it('rejects a run whose snapshot output is substituted by the snapshot of another run', async () => {
    const ws = copyOf(complete).ws;
    const otherSnapshot = await put(ws, json(await readRef(other.ws, output(other.manifest, 'snapshot'))));
    const run = await forged(complete, (s) => ({ ...s, outputs: s.outputs.map((o) => (o.role === 'snapshot' ? { role: 'snapshot', ref: otherSnapshot } : o)) }), ws);
    expect(failure(await lineageOf(run.ws, { runId: run.runId, output: completeOutput }))).toEqual({ status: 'inconsistent', code: 'snapshot-binding' });
    const otherOutput = await adapterOutputOf(other);
    const r = failure(await lineageOf(run.ws, { runId: run.runId, output: otherOutput }));
    expect(r.status).toBe('inconsistent');
    expect(['bundle-binding', 'run-integrity']).toContain(r.code);
  });

  it('rejects a run whose bundle input is substituted', async () => {
    const ws = copyOf(complete).ws;
    const otherBundle = await putRaw(ws, await readRef(other.ws, input(other.manifest, 'fixture-bundle')));
    const run = await forged(complete, (s) => ({ ...s, inputs: s.inputs.map((i) => (i.role === 'fixture-bundle' ? { ...i, ref: otherBundle } : i)) }), ws);
    expect(failure(await lineageOf(run.ws, { runId: run.runId, output: completeOutput }))).toEqual({ status: 'inconsistent', code: 'bundle-binding' });
  });

  it('rejects duplicate or missing roles', async () => {
    const twice = await forged(complete, (s) => ({ ...s, outputs: [...s.outputs, { role: 'snapshot', ref: output(complete.manifest, 'snapshot') }] }));
    expect(failure(await lineageOf(twice.ws, { runId: twice.runId, output: completeOutput }))).toEqual({ status: 'inconsistent', code: 'run-roles' });
    const twoConfigs = await forged(complete, (s) => ({ ...s, inputs: [...s.inputs, { role: 'ingest-config', file: 'x.json', ref: input(complete.manifest, 'ingest-config') }] }));
    expect(failure(await lineageOf(twoConfigs.ws, { runId: twoConfigs.runId, output: completeOutput }))).toEqual({ status: 'inconsistent', code: 'run-roles' });
    const noBundle = await forged(complete, (s) => ({ ...s, inputs: s.inputs.filter((i) => i.role !== 'fixture-bundle') }));
    expect(failure(await lineageOf(noBundle.ws, { runId: noBundle.runId, output: completeOutput }))).toEqual({ status: 'inconsistent', code: 'run-roles' });
  });

  it('reports a run the store does not hold, or holds without its objects, as insufficient evidence', async () => {
    expect(failure(await lineageOf(complete.ws, { runId: 'f'.repeat(64), output: completeOutput }))).toEqual({ status: 'insufficient-evidence', code: 'run-unavailable' });
    const run = copyOf(complete);
    unlinkSync(objectPath(run.ws, input(run.manifest, 'ingest-config')));
    expect(failure(await lineageOf(run.ws, { runId: run.runId, output: completeOutput }))).toEqual({ status: 'insufficient-evidence', code: 'run-unavailable' });
  });
});

describe('adapter lineage: the semantic configuration digest is derived from the raw configuration', () => {
  it('rejects a run whose raw configuration was changed while the recorded digests were kept', async () => {
    const ws = copyOf(complete).ws;
    const changed = await putRaw(ws, new TextEncoder().encode(JSON.stringify(config({ consistencyWindowSeconds: 301 }))));
    const run = await forged(complete, (s) => ({ ...s, inputs: s.inputs.map((i) => (i.role === 'ingest-config' ? { ...i, ref: changed } : i)) }), ws);
    const r = await lineageOf(run.ws, { runId: run.runId, output: completeOutput });
    expect(failure(r)).toEqual({ status: 'inconsistent', code: 'config-digest' });
    expect(messageOf(r)).toBe('the run manifest records another semantic configuration digest than the one derived from its raw configuration');
  });

  it('rejects a configuration object that is not the semantic configuration of the raw configuration', async () => {
    const ws = copyOf(complete).ws;
    const substitute = await put(ws, semanticConfigOf(config({ consistencyWindowSeconds: 301 })));
    const run = await forged(complete, (s) => ({ ...s, configuration: substitute }), ws);
    const r = await lineageOf(run.ws, { runId: run.runId, output: completeOutput });
    expect(failure(r)).toEqual({ status: 'inconsistent', code: 'config-digest' });
    expect(messageOf(r)).toBe('the configuration object of the run is not the semantic configuration of its raw configuration');
  });

  it('rejects digests substituted consistently in the manifest, configuration object, snapshot and output', async () => {
    const ws = copyOf(complete).ws;
    // Another semantic configuration (a changed assumption), never derived from the raw configuration of the run.
    const substitute = semanticConfigOf(config({ assumptions: [{ assumptionId: 'forged', statement: 'forged', scope: 'all' }] }));
    const configuration = await put(ws, substitute);
    const x = configuration.sha256;
    const bundleBytes = await readRef(ws, input(complete.manifest, 'fixture-bundle'));
    const decoded = decodeJson(bundleBytes, BUNDLE_LIMITS);
    if (!decoded.ok) throw new Error('bundle');
    const validated = validateBundle(decoded.value);
    if (!validated.ok) throw new Error('bundle');
    const original = Snapshot.parse(json(await readRef(ws, output(complete.manifest, 'snapshot'))));
    const dispositions = new Map(original.observations.flatMap((o) => o.documents).map((d) => [d.file, d] as const));
    const forgedSnapshot = normalize({ validated: validated.value, bundleRaw: input(complete.manifest, 'fixture-bundle'), config: config(), semanticConfigDigest: x, documents: dispositions });
    const snapshotRef = await put(ws, forgedSnapshot);
    const adapted = adaptM1Snapshot({ snapshot: forgedSnapshot, bundleBytes, config: config() });
    if (!adapted.ok) throw new Error('the adapter accepts the forged snapshot: it carries its own digest');
    expect(adapted.value.input.semanticConfigDigest).toBe(x);
    // Everything carries x consistently; only the raw configuration derives another digest.
    const all = await forged(complete, (s) => ({ ...s, semanticConfigDigest: x, configuration, outputs: s.outputs.map((o) => (o.role === 'snapshot' ? { role: 'snapshot', ref: snapshotRef } : o)) }), ws);
    expect(failure(await lineageOf(all.ws, { runId: all.runId, output: adapted.value }))).toEqual({ status: 'inconsistent', code: 'config-digest' });
    // The manifest keeps the true digest; the snapshot and the output carry x.
    const some = await forged(complete, (s) => ({ ...s, outputs: s.outputs.map((o) => (o.role === 'snapshot' ? { role: 'snapshot', ref: snapshotRef } : o)) }), ws);
    expect(failure(await lineageOf(some.ws, { runId: some.runId, output: adapted.value }))).toEqual({ status: 'inconsistent', code: 'config-digest' });
  });

  it('reports a raw configuration that does not decode or parse as inconsistent', async () => {
    const ws = copyOf(complete).ws;
    const broken = await putRaw(ws, new TextEncoder().encode('{"schema":"stratovigil.ingest-config/v0.1"}'));
    const run = await forged(complete, (s) => ({ ...s, inputs: s.inputs.map((i) => (i.role === 'ingest-config' ? { ...i, ref: broken } : i)) }), ws);
    expect(failure(await lineageOf(run.ws, { runId: run.runId, output: completeOutput }))).toEqual({ status: 'inconsistent', code: 'config-invalid' });
  });
});

describe('adapter lineage: documents', () => {
  it('rejects a document whose stored bytes were substituted or removed', async () => {
    const a = complete.manifest.semantic.inputs.find((i) => i.file === 'p/a.json');
    if (a === undefined) throw new Error('fixture');
    const removed = copyOf(complete);
    unlinkSync(objectPath(removed.ws, a.ref));
    // A missing retained object is missing evidence, never a legitimately unavailable document, even when partial coverage is accepted.
    for (const allowUnavailableDocuments of [false, true]) {
      expect(failure(await lineageOf(removed.ws, { runId: removed.runId, output: completeOutput, allowUnavailableDocuments }))).toEqual({ status: 'insufficient-evidence', code: 'run-unavailable' });
    }
    // The same through a store that returns the manifest without checking its references: the integrity check finds the object missing.
    const unchecked = await withStore(removed.ws, (store) =>
      verifyM1AdapterLineage({
        store: { ...passThrough(store), readRun: () => Promise.resolve({ ok: true, value: { runId: removed.runId, manifest: removed.manifest } }) },
        runId: removed.runId,
        output: completeOutput,
        allowUnavailableDocuments: true,
      }),
    );
    expect(failure(unchecked)).toEqual({ status: 'insufficient-evidence', code: 'run-integrity' });
    // Substituted bytes are an inconsistency, not missing evidence.
    const substituted = copyOf(complete);
    writeFileSync(objectPath(substituted.ws, a.ref), POLICY_B);
    expect(failure(await lineageOf(substituted.ws, { runId: substituted.runId, output: completeOutput, allowUnavailableDocuments: true })).status).toBe('inconsistent');
  });

  it('rejects an altered disposition, even with a snapshot and an output derived consistently from it', async () => {
    const ws = copyOf(complete).ws;
    const bundleRaw = input(complete.manifest, 'fixture-bundle');
    const bundleBytes = await readRef(ws, bundleRaw);
    const decoded = decodeJson(bundleBytes, BUNDLE_LIMITS);
    if (!decoded.ok) throw new Error('bundle');
    const validated = validateBundle(decoded.value);
    if (!validated.ok) throw new Error('bundle');
    const original = Snapshot.parse(json(await readRef(ws, output(complete.manifest, 'snapshot'))));
    // The rejected document is recorded with another error code; the snapshot is normalized from that record.
    const dispositions = new Map(original.observations.flatMap((o) => o.documents).map((d) => [d.file, d.state === 'rejected' ? { ...d, code: 'invalid-json' } : d] as const));
    const altered = normalize({ validated: validated.value, bundleRaw, config: config(), semanticConfigDigest: original.semanticConfigDigest, documents: dispositions });
    const ref = await put(ws, altered);
    const run = await forged(complete, (s) => ({ ...s, outputs: s.outputs.map((o) => (o.role === 'snapshot' ? { role: 'snapshot', ref } : o)) }), ws);
    // Without document bytes, the adapter inherits the disposition and accepts; the run integrity check reproduces it from the bytes.
    const adapted = adaptM1Snapshot({ snapshot: altered, bundleBytes, config: config() });
    if (!adapted.ok) throw new Error(JSON.stringify(adapted.issues.slice(0, 2)));
    expect(failure(await lineageOf(run.ws, { runId: run.runId, output: adapted.value }))).toEqual({ status: 'inconsistent', code: 'run-integrity' });
  });

  it('needs the document selection when the recorded number does not determine it', async () => {
    const one = await adapterOutputOf(complete, ['p/b.json']);
    expect(one.input.documents.verified).toBe(1);
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: one }))).toEqual({ status: 'insufficient-evidence', code: 'selection-ambiguous' });
    const declared = await lineageOf(complete.ws, { runId: complete.runId, output: one, documentSelection: ['p/b.json'] });
    if (!declared.ok) throw new Error(JSON.stringify(declared.issues));
    expect(declared.value.documents.selection).toEqual({ source: 'declared', binding: 'count-only', files: ['p/b.json'] });
    expect(declared.value.documents.recordedCheckedCount).toBe(1);
    expect(declared.value.documents.entries.map((e) => e.inSelection)).toEqual([false, true, false]);
    // The recorded number is never changed: a selection of another size is inconsistent.
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: one, documentSelection: ['p/a.json', 'p/b.json'] }))).toEqual({ status: 'inconsistent', code: 'selection-count' });
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: one, documentSelection: ['p/z.json'] }))).toEqual({ status: 'inconsistent', code: 'selection-not-named' });
  });

  it('cannot tell two selections of the same size apart: a declared selection reproduces the output, it is not attested by it', async () => {
    const withA = await adapterOutputOf(complete, ['p/a.json']);
    const withB = await adapterOutputOf(complete, ['p/b.json']);
    // Two different selections, one document each: the outputs are the same bytes.
    const a = serializeM1AdapterOutput(withA);
    const b = serializeM1AdapterOutput(withB);
    if (!a.ok || !b.ok) throw new Error('serialize');
    expect(a.value).toEqual(b.value);
    expect(withA.input.documents).toEqual({ named: 3, verified: 1 });
    // Either declaration verifies either output; the result says the output binds only the count.
    for (const out of [withA, withB]) {
      for (const file of ['p/a.json', 'p/b.json']) {
        const r = await lineageOf(complete.ws, { runId: complete.runId, output: out, documentSelection: [file] });
        if (!r.ok) throw new Error(JSON.stringify(r.issues));
        expect(r.value.documents.selection).toEqual({ source: 'declared', binding: 'count-only', files: [file] });
        expect(r.value.documents.entries.filter((e) => e.inSelection).map((e) => e.file)).toEqual([file]);
        expect(r.value.output.artifactDigest).toBe(withA.artifactDigest);
      }
    }
    // Without a declaration the verifier does not choose one.
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: withB }))).toEqual({ status: 'insufficient-evidence', code: 'selection-ambiguous' });
  });

  it('distinguishes documents never retained: partial coverage only on request, never promoted', async () => {
    const big = new Uint8Array(MAX_RETAINED_DOCUMENT_BYTES + 1).fill(0x20);
    const files = { 'p/a.json': POLICY, 'p/b.json': null, 'p/c.json': big };
    const run = await publish([roleObs(), listing(), docSlot('sa', 'a', 'p/a.json'), docSlot('sb', 'b', 'p/b.json'), docSlot('sc', 'c', 'p/c.json')], files);
    const out = await adapterOutputOf(run);
    expect(out.input.documents).toEqual({ named: 3, verified: 1 });
    // One retained document of three named; an over-bound document could have been supplied from elsewhere.
    expect(failure(await lineageOf(run.ws, { runId: run.runId, output: out }))).toEqual({ status: 'insufficient-evidence', code: 'selection-ambiguous' });
    expect(failure(await lineageOf(run.ws, { runId: run.runId, output: out, documentSelection: ['p/a.json'] }))).toEqual({ status: 'insufficient-evidence', code: 'documents-unavailable' });
    const partial = await lineageOf(run.ws, { runId: run.runId, output: out, documentSelection: ['p/a.json'], allowUnavailableDocuments: true });
    if (!partial.ok) throw new Error(JSON.stringify(partial.issues));
    // A partial result says so at its top level, next to its status, and counts what it did not verify.
    expect(partial.value.coverage).toBe('partial');
    expect(partial.value.documents).toMatchObject({ named: 3, reproduced: 1, unavailable: 2 });
    expect(partial.value.documents.entries).toEqual([
      { file: 'p/a.json', state: 'accepted', verification: 'reproduced', inSelection: true },
      { file: 'p/b.json', state: 'not-retained', verification: 'unavailable', inSelection: false },
      { file: 'p/c.json', state: 'not-retained', verification: 'unavailable', inSelection: false },
    ]);
    // Complete coverage stays the default: the same request without the opt-in is refused.
    expect(failure(await lineageOf(run.ws, { runId: run.runId, output: out, documentSelection: ['p/a.json'], allowUnavailableDocuments: false }))).toEqual({ status: 'insufficient-evidence', code: 'documents-unavailable' });
    // The over-bound document checked by the adapter from outside the run: its bytes are not in the run.
    const outside = adaptM1Snapshot({
      snapshot: Snapshot.parse(json(await readRef(run.ws, output(run.manifest, 'snapshot')))),
      bundleBytes: await readRef(run.ws, input(run.manifest, 'fixture-bundle')),
      config: config(),
      documents: new Map([['p/c.json', big]]),
    });
    if (!outside.ok) throw new Error(JSON.stringify(outside.issues));
    const r = await lineageOf(run.ws, { runId: run.runId, output: outside.value, documentSelection: ['p/c.json'], allowUnavailableDocuments: true });
    expect(failure(r)).toEqual({ status: 'insufficient-evidence', code: 'selection-unavailable' });
    expect(messageOf(r)).toBe('the adapter checked documents whose bytes the run never retained: p/c.json');
  });
});

describe('adapter lineage: reproduction', () => {
  it('rejects a changed output with a recomputed digest that its read checks accept', async () => {
    // A slot table entry changed consistently: the read checks of the output cannot see it; only reproduction can.
    const changed = resealed(completeOutput, (b) => {
      const first = b.subjects[0];
      if (first !== undefined) first.existence = first.existence === 'current' ? 'unresolved' : 'current';
    });
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: changed }))).toEqual({ status: 'inconsistent', code: 'not-reproduced' });
    // A listing member removed, and a slot said not to be listed: the same.
    const changes: ((b: Editable) => void)[] = [
      (b) => b.listings[0]?.members.pop(),
      (b) => {
        const s = b.slots[0];
        if (s !== undefined) s.listed = 'no';
      },
    ];
    for (const change of changes) {
      const forgedOutput = resealed(completeOutput, change);
      expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: forgedOutput }))).toEqual({ status: 'inconsistent', code: 'not-reproduced' });
    }
    // A change of the same length (a record's raw pointer to another observation): the bytes differ, the length does not.
    const pointer = resealed(completeOutput, (b) => {
      const r = b.records[0];
      if (r !== undefined) r.rawPointer = r.rawPointer === '/observations/1' ? '/observations/2' : '/observations/1';
    });
    const original = serializeM1AdapterOutput(completeOutput);
    const pointerOutput = await lineageOf(complete.ws, { runId: complete.runId, output: pointer });
    if (!original.ok) throw new Error('serialize');
    expect(new TextEncoder().encode(JSON.stringify(pointer)).byteLength).toBe(new TextEncoder().encode(JSON.stringify(JSON.parse(new TextDecoder().decode(original.value)))).byteLength);
    expect(failure(pointerOutput)).toEqual({ status: 'inconsistent', code: 'not-reproduced' });
    // The configuration digest of the output alone, which its read checks do not bind.
    const digest = resealed(completeOutput, (b) => {
      b.input.semanticConfigDigest = 'a'.repeat(64);
    });
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: digest }))).toEqual({ status: 'inconsistent', code: 'config-digest' });
  });

  it('never verifies an output whose serialized bytes were changed', async () => {
    const bytes = serializeM1AdapterOutput(completeOutput);
    if (!bytes.ok) throw new Error('serialize');
    await fc.assert(
      fc.asyncProperty(fc.nat({ max: bytes.value.byteLength - 1 }), fc.integer({ min: 1, max: 255 }), async (at, delta) => {
        const changed = new Uint8Array(bytes.value);
        changed[at] = ((changed[at] ?? 0) + delta) % 256;
        const r = await lineageOf(complete.ws, { runId: complete.runId, output: changed });
        expect(r.ok).toBe(false);
      }),
      { numRuns: 40 },
    );
  });

  it('verifies the output of every document selection when it is declared', async () => {
    const files = Object.keys(COMPLETE_FILES);
    await fc.assert(
      fc.asyncProperty(fc.subarray(files), async (chosen) => {
        const out = await adapterOutputOf(complete, chosen);
        const r = await lineageOf(complete.ws, { runId: complete.runId, output: out, documentSelection: [...chosen].reverse() });
        if (!r.ok) throw new Error(JSON.stringify(r.issues));
        expect(r.value.documents.entries.filter((e) => e.inSelection).map((e) => e.file)).toEqual([...chosen].sort());
      }),
      { numRuns: 16 },
    );
  });
});

describe('adapter lineage: versions, requests and bounds', () => {
  it('reports an unsupported output contract, run kind or run versions as unsupported', async () => {
    const v2 = resealed(completeOutput, (b) => {
      b.schema = 'stratovigil.m1-overlay-adapter/v0.2';
      b.contractVersion = '0.2.0';
    });
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: v2 }))).toEqual({ status: 'unsupported', code: 'output-version' });
    const versions = await forged(complete, (s) => ({ ...s, versions: s.versions.map((v) => (v.name === 'normalizer' ? { ...v, value: '9.9.9' } : v)) }));
    expect(failure(await lineageOf(versions.ws, { runId: versions.runId, output: completeOutput }))).toEqual({ status: 'unsupported', code: 'run-versions' });
  });

  it('rejects malformed requests and values that are not adapter outputs', async () => {
    expect(failure(await lineageOf(complete.ws, { runId: 'not-a-run', output: completeOutput }))).toEqual({ status: 'inconsistent', code: 'invalid-request' });
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: completeOutput, documentSelection: ['p/a.json', 'p/a.json'] }))).toEqual({ status: 'inconsistent', code: 'invalid-request' });
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: { schema: 'something-else' } }))).toEqual({ status: 'inconsistent', code: 'output-invalid' });
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: new TextEncoder().encode('{') }))).toEqual({ status: 'inconsistent', code: 'output-invalid' });
    expect(failure(await lineageOf(complete.ws, { runId: complete.runId, output: null }))).toEqual({ status: 'inconsistent', code: 'output-invalid' });
  });

  it('checks the bounds before reading the material they bound', async () => {
    const reads: string[] = [];
    const counting = (inner: ArtifactStore): ArtifactStore => ({
      ...inner,
      read: (ref) => {
        reads.push(ref.sha256);
        return inner.read(ref);
      },
      readRun: (id) => inner.readRun(id),
      verify: (ref) => inner.verify(ref),
      putRaw: (b) => inner.putRaw(b),
      putCanonical: (v) => inner.putCanonical(v),
      publishRun: (m) => inner.publishRun(m),
      listRuns: () => inner.listRuns(),
      dispose: () => inner.dispose(),
    });
    const tooLong = Array.from({ length: M1_ADAPTER_LINEAGE_LIMITS.maxSelectedDocuments + 1 }, (_, i) => `f${String(i)}`);
    const r1 = await withStore(complete.ws, (store) => verifyM1AdapterLineage({ store: counting(store), runId: complete.runId, output: completeOutput, documentSelection: tooLong }));
    expect(failure(r1)).toEqual({ status: 'bounds', code: 'limit' });
    const r2 = await withStore(complete.ws, (store) => verifyM1AdapterLineage({ store: counting(store), runId: complete.runId, output: new Uint8Array(M1_ADAPTER_LINEAGE_LIMITS.maxOutputBytes + 1) }));
    expect(failure(r2)).toEqual({ status: 'bounds', code: 'limit' });
    expect(messageOf(r2)).toBe(`the adapter output exceeds ${String(M1_ADAPTER_LINEAGE_LIMITS.maxOutputBytes)} bytes`);
    expect(reads).toEqual([]);
    // A run naming more material than the bound: rejected from the references alone.
    const bigRefs: ArtifactStore = {
      read: () => Promise.reject(new Error('no read expected')),
      verify: () => Promise.reject(new Error('no read expected')),
      readRun: () => {
        const semantic = { ...complete.manifest.semantic, inputs: complete.manifest.semantic.inputs.map((i) => (i.role === 'fixture-bundle' ? { ...i, ref: { ...i.ref, size: M1_ADAPTER_LINEAGE_LIMITS.maxMaterialBytes } } : i)) };
        const d = canonicalDigest(semantic);
        if (!d.ok) throw new Error(d.error);
        return Promise.resolve({ ok: true, value: { runId: '', manifest: { ...complete.manifest, semantic, semanticDigest: d.value } } });
      },
      putRaw: () => Promise.reject(new Error('no write expected')),
      putCanonical: () => Promise.reject(new Error('no write expected')),
      publishRun: () => Promise.reject(new Error('no write expected')),
      listRuns: () => Promise.reject(new Error('not used')),
      dispose: () => Promise.resolve(),
    };
    // The run id is checked against the manifest the store returns: it is the digest of that manifest.
    const fake = await bigRefs.readRun('');
    if (!fake.ok) throw new Error('fake');
    const id = canonicalDigest(fake.value.manifest);
    if (!id.ok) throw new Error('fake');
    expect(failure(await verifyM1AdapterLineage({ store: bigRefs, runId: id.value, output: completeOutput }))).toEqual({ status: 'bounds', code: 'limit' });
  });

  it('bounds the manifest the store returns before it is parsed or canonicalized', async () => {
    const answering = (manifest: unknown): ArtifactStore => ({
      ...passThrough({} as ArtifactStore),
      read: () => Promise.reject(new Error('no read expected')),
      verify: () => Promise.reject(new Error('no read expected')),
      readRun: () => Promise.resolve({ ok: true, value: { runId: complete.runId, manifest: manifest as RunManifest } }),
    });
    const base = structuredClone(complete.manifest) as unknown as { semantic: Record<string, unknown>; execution: Record<string, unknown>; [k: string]: unknown };
    const verifyWith = (manifest: unknown): Promise<M1AdapterLineageResult> => verifyM1AdapterLineage({ store: answering(manifest), runId: complete.runId, output: completeOutput });
    // Too many inputs: rejected from the count, before the schema (whose entries these are not).
    const inputs = { ...base, semantic: { ...base.semantic, inputs: new Array<null>(M1_ADAPTER_LINEAGE_LIMITS.maxRunInputs + 1).fill(null) } };
    let r = await verifyWith(inputs);
    expect(failure(r)).toEqual({ status: 'bounds', code: 'limit' });
    expect(messageOf(r)).toBe('the run names more inputs or outputs than the lineage bounds allow');
    // Too long a string, too deep a value, too many values, a cycle: rejected by the bounded walk.
    r = await verifyWith({ ...base, execution: { ...base.execution, node: 'x'.repeat(M1_ADAPTER_LINEAGE_LIMITS.maxManifestStringLength + 1) } });
    expect(messageOf(r)).toBe(`the run manifest has a string longer than ${String(M1_ADAPTER_LINEAGE_LIMITS.maxManifestStringLength)} characters`);
    let deep: unknown = 'leaf';
    for (let i = 0; i <= M1_ADAPTER_LINEAGE_LIMITS.maxManifestDepth; i += 1) deep = [deep];
    r = await verifyWith({ ...base, extra: deep });
    expect(messageOf(r)).toBe(`the run manifest is nested more than ${String(M1_ADAPTER_LINEAGE_LIMITS.maxManifestDepth)} levels deep`);
    r = await verifyWith({ ...base, extra: new Array<number>(M1_ADAPTER_LINEAGE_LIMITS.maxManifestValues).fill(0) });
    expect(messageOf(r)).toBe(`the run manifest has more than ${String(M1_ADAPTER_LINEAGE_LIMITS.maxManifestValues)} values`);
    const cyclic: Record<string, unknown> = { ...base };
    cyclic['self'] = cyclic;
    r = await verifyWith(cyclic);
    expect(failure(r)).toEqual({ status: 'bounds', code: 'limit' });
    // A value that is not JSON.
    r = await verifyWith({ ...base, extra: () => 0 });
    expect(failure(r)).toEqual({ status: 'inconsistent', code: 'run-mismatch' });
    expect(messageOf(r)).toBe('the run manifest holds a value that is not JSON');
    // A manifest within the walk bounds but over the canonical size bound: rejected before it is hashed.
    const note = 'n'.repeat(M1_ADAPTER_LINEAGE_LIMITS.maxManifestStringLength);
    const gates = Array.from({ length: Math.ceil(M1_ADAPTER_LINEAGE_LIMITS.maxManifestBytes / note.length) + 1 }, (_, i) => ({ gate: `g${String(i)}`, status: 'not-run', note }));
    r = await verifyWith({ ...base, semantic: { ...base.semantic, validityGates: gates } });
    expect(failure(r)).toEqual({ status: 'bounds', code: 'limit' });
    expect(messageOf(r)).toBe(`the canonical run manifest exceeds ${String(M1_ADAPTER_LINEAGE_LIMITS.maxManifestBytes)} bytes or the read bound`);
  });

  it('counts the canonical manifest in the read bound', async () => {
    // The sizes the verification of the genuine run reads through its checked view, in order, and the graph output among them.
    const asked: ArtifactRef[] = [];
    await withStore(complete.ws, (store) =>
      verifyM1AdapterLineage({ store: { ...passThrough(store), read: (ref) => (asked.push(ref), store.read(ref)) }, runId: complete.runId, output: completeOutput }),
    );
    const graph = output(complete.manifest, 'graph');
    const at = asked.findIndex((r) => r.sha256 === graph.sha256);
    expect(at).toBeGreaterThan(0);
    const before = asked.slice(0, at).reduce((n, r) => n + r.size, 0);
    // A graph reference sized so that the reads fit the bound only if the manifest is not counted.
    const withGraph = (size: number): RunManifest => {
      const semantic = { ...complete.manifest.semantic, outputs: complete.manifest.semantic.outputs.map((o) => (o.role === 'graph' ? { ...o, ref: { ...o.ref, size } } : o)) };
      const d = canonicalDigest(semantic);
      if (!d.ok) throw new Error(d.error);
      return { ...complete.manifest, semantic, semanticDigest: d.value };
    };
    let manifest = withGraph(M1_ADAPTER_LINEAGE_LIMITS.maxReadBytes - before);
    const bytes = new TextEncoder().encode(JSON.stringify(manifest)).byteLength;
    manifest = withGraph(M1_ADAPTER_LINEAGE_LIMITS.maxReadBytes - before - Math.floor(bytes / 2));
    const id = canonicalDigest(manifest);
    if (!id.ok) throw new Error(id.error);
    const sizes: number[] = [];
    const r = await withStore(complete.ws, (store) =>
      verifyM1AdapterLineage({
        store: { ...passThrough(store), read: (ref) => (sizes.push(ref.size), store.read(ref)), readRun: () => Promise.resolve({ ok: true, value: { runId: id.value, manifest } }) },
        runId: id.value,
        output: completeOutput,
      }),
    );
    expect(failure(r)).toEqual({ status: 'bounds', code: 'run-integrity' });
    expect(sizes.reduce((n, s) => n + s, 0)).toBe(before);
  });

  it('bounds every object read through the checked view, the run integrity check included', async () => {
    // A run whose graph output claims more bytes than the read bound: the read is refused before it is made.
    const semantic = {
      ...complete.manifest.semantic,
      outputs: complete.manifest.semantic.outputs.map((o) => (o.role === 'graph' ? { ...o, ref: { ...o.ref, size: M1_ADAPTER_LINEAGE_LIMITS.maxReadBytes } } : o)),
    };
    const d = canonicalDigest(semantic);
    if (!d.ok) throw new Error(d.error);
    const manifest: RunManifest = { ...complete.manifest, semantic, semanticDigest: d.value };
    const id = canonicalDigest(manifest);
    if (!id.ok) throw new Error(id.error);
    const asked: number[] = [];
    const r = await withStore(complete.ws, (store) =>
      verifyM1AdapterLineage({
        store: {
          read: (ref) => {
            asked.push(ref.size);
            return store.read(ref);
          },
          verify: (ref) => store.verify(ref),
          readRun: () => Promise.resolve({ ok: true, value: { runId: id.value, manifest } }),
          putRaw: () => Promise.reject(new Error('no write expected')),
          putCanonical: () => Promise.reject(new Error('no write expected')),
          publishRun: () => Promise.reject(new Error('no write expected')),
          listRuns: () => store.listRuns(),
          dispose: () => Promise.resolve(),
        },
        runId: id.value,
        output: completeOutput,
      }),
    );
    expect(failure(r)).toEqual({ status: 'bounds', code: 'run-integrity' });
    expect(asked).not.toContain(M1_ADAPTER_LINEAGE_LIMITS.maxReadBytes);
  });
});

describe('adapter lineage: an untrusted store', () => {
  it('checks the manifest against the run id and every object against its reference, whatever the store returns', async () => {
    const otherManifest = other.manifest;
    const lying = (inner: ArtifactStore, swap: (ref: ArtifactRef) => Promise<Uint8Array | null>): ArtifactStore => ({
      read: async (ref) => {
        const s = await swap(ref);
        return s === null ? inner.read(ref) : { ok: true, value: s };
      },
      verify: (ref) => inner.verify(ref),
      readRun: (id) => inner.readRun(id),
      putRaw: () => Promise.reject(new Error('no write expected')),
      putCanonical: () => Promise.reject(new Error('no write expected')),
      publishRun: () => Promise.reject(new Error('no write expected')),
      listRuns: () => inner.listRuns(),
      dispose: () => Promise.resolve(),
    });
    // A store answering for the run id with the manifest of another run.
    const swappedRun = await withStore(complete.ws, (store) =>
      verifyM1AdapterLineage({ store: { ...lying(store, () => Promise.resolve(null)), readRun: () => Promise.resolve({ ok: true, value: { runId: complete.runId, manifest: otherManifest } }) }, runId: complete.runId, output: completeOutput }),
    );
    expect(failure(swappedRun)).toEqual({ status: 'inconsistent', code: 'run-mismatch' });
    // A store returning other bytes for the raw configuration.
    const configRef = input(complete.manifest, 'ingest-config');
    const swappedConfig = await withStore(complete.ws, (store) =>
      verifyM1AdapterLineage({ store: lying(store, (ref) => Promise.resolve(ref.sha256 === configRef.sha256 ? new TextEncoder().encode(JSON.stringify(config({ consistencyWindowSeconds: 1 }))) : null)), runId: complete.runId, output: completeOutput }),
    );
    expect(failure(swappedConfig)).toEqual({ status: 'inconsistent', code: 'object-mismatch' });
    // A store returning other bytes for a document, read only by the integrity check and the reproduction.
    const docRef = input(complete.manifest, 'policy-document', 'p/a.json');
    const swappedDoc = await withStore(complete.ws, (store) =>
      verifyM1AdapterLineage({ store: lying(store, (ref) => Promise.resolve(ref.sha256 === docRef.sha256 ? new TextEncoder().encode(POLICY_B) : null)), runId: complete.runId, output: completeOutput }),
    );
    expect(failure(swappedDoc)).toEqual({ status: 'inconsistent', code: 'run-integrity' });
  });
});

describe('adapter lineage: determinism and immutability', () => {
  it('gives the same result and the same diagnostics on repeated verification', async () => {
    const a = await lineageOf(complete.ws, { runId: complete.runId, output: completeOutput });
    const b = await lineageOf(complete.ws, { runId: complete.runId, output: completeOutput });
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    const otherOutput = await adapterOutputOf(other);
    const f1 = await lineageOf(complete.ws, { runId: complete.runId, output: otherOutput });
    const f2 = await lineageOf(complete.ws, { runId: complete.runId, output: otherOutput });
    expect(JSON.stringify(f1)).toBe(JSON.stringify(f2));
    expect(f1.ok ? [] : f1.issues.map((i) => i.code).filter((c) => !(M1_ADAPTER_LINEAGE_ISSUE_CODES as readonly string[]).includes(c))).toEqual([]);
  });

  it('changes neither the store, the run, the output nor the request, and never writes', async () => {
    const run = copyOf(complete);
    const before = tree(run.ws);
    const bytes = serializeM1AdapterOutput(completeOutput);
    if (!bytes.ok) throw new Error('serialize');
    const outputBytes = new Uint8Array(bytes.value);
    const plain = JSON.parse(JSON.stringify(completeOutput)) as unknown;
    const plainText = JSON.stringify(plain);
    const selection = ['p/c.json', 'p/a.json', 'p/b.json'];
    let writes = 0;
    await withStore(run.ws, async (store) => {
      const watched: ArtifactStore = {
        read: (r) => store.read(r),
        verify: (r) => store.verify(r),
        readRun: (id) => store.readRun(id),
        listRuns: () => store.listRuns(),
        dispose: () => Promise.resolve(),
        putRaw: (b) => ((writes += 1), store.putRaw(b)),
        putCanonical: (v) => ((writes += 1), store.putCanonical(v)),
        publishRun: (m) => ((writes += 1), store.publishRun(m)),
      };
      for (const output of [outputBytes, plain, completeOutput]) {
        const r = await verifyM1AdapterLineage({ store: watched, runId: run.runId, output, documentSelection: selection });
        expect(r.ok).toBe(true);
      }
    });
    expect(writes).toBe(0);
    expect(tree(run.ws)).toEqual(before);
    expect(outputBytes).toEqual(bytes.value);
    expect(JSON.stringify(plain)).toBe(plainText);
    expect(Object.isFrozen(plain)).toBe(false);
    expect(selection).toEqual(['p/c.json', 'p/a.json', 'p/b.json']);
  });
});
