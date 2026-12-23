// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Filesystem artefact store (M1b): integrity, create-only publication,
 * raw/canonical separation, confinement, interruption, concurrency.
 */
import { mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { FsArtifactStore, FsInputReader } from '../../src/adapters/index.js';
import { canonicalDigest, sha256Hex } from '../../src/foundation/index.js';
import type { CanonicalRef, RawRef, RunManifest } from '../../src/domain/index.js';
import type { ArtifactStore, StoreResult } from '../../src/ports/index.js';

let dir: string;
let store: FsArtifactStore;

beforeEach(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), 'sv-store-'));
  store = await FsArtifactStore.open(path.join(dir, 'ws'));
});

afterEach(async () => {
  await store.dispose();
  await rm(dir, { recursive: true, force: true });
});

function must<T>(result: StoreResult<T>): T {
  if (!result.ok) throw new Error(`${result.error.code}: ${result.error.message}`);
  return result.value;
}

function objectPath(ref: RawRef | CanonicalRef): string {
  return path.join(store.rootPath, 'objects', ref.kind, 'sha256', ref.sha256.slice(0, 2), ref.sha256);
}

async function manifestFor(target: ArtifactStore, rawText = 'raw input'): Promise<RunManifest> {
  const input = must(await target.putRaw(new TextEncoder().encode(rawText)));
  const config = must(await target.putCanonical({ analysisAsOf: '2026-12-01T00:00:00Z' }));
  const output = must(await target.putCanonical({ snapshot: true }));
  const semantic = {
    command: 'ingest' as const,
    inputs: [{ role: 'bundle', file: 'bundle.json', ref: input }],
    configuration: config,
    semanticConfigDigest: 'a'.repeat(64),
    versions: [{ name: 'normalizer', value: '0.1' }],
    outputs: [{ role: 'snapshot', ref: output }],
    outcome: 'snapshot-published' as const,
    validityGates: [],
  };
  const digest = canonicalDigest(semantic);
  if (!digest.ok) throw new Error(digest.error);
  return {
    schema: 'stratovigil.run-manifest/v0.1',
    semantic,
    semanticDigest: digest.value,
    execution: {
      startedAt: '2026-12-07T00:00:00.000Z',
      finishedAt: '2026-12-07T00:00:01.000Z',
      durationMs: 1000,
      node: process.version,
      platform: process.platform,
      peakRssBytes: 1,
    },
  };
}

describe('content addressing and integrity', () => {
  it('names raw objects by the SHA-256 of their exact bytes and reads them back verified', async () => {
    const bytes = new TextEncoder().encode('{"b":1, "a":2}');
    const ref = must(await store.putRaw(bytes));
    expect(ref).toEqual({ kind: 'raw', sha256: sha256Hex(bytes), size: bytes.byteLength });
    expect(Buffer.from(must(await store.read(ref))).toString()).toBe('{"b":1, "a":2}');
  });

  it('stores canonical objects over RFC 8785 bytes, separately from raw objects', async () => {
    const canonical = must(await store.putCanonical({ b: 1, a: 2 }));
    const raw = must(await store.putRaw(new TextEncoder().encode('{"a":2,"b":1}')));
    expect(canonical.sha256).toBe(raw.sha256);
    expect(objectPath(canonical)).not.toBe(objectPath(raw));
    // A raw reference never resolves to the canonical namespace and vice versa.
    await rm(objectPath(raw));
    expect((await store.read(raw)).ok).toBe(false);
    expect((await store.read(canonical)).ok).toBe(true);
  });

  it('detects tampering on read and never repairs it', async () => {
    const ref = must(await store.putRaw(new TextEncoder().encode('original')));
    await writeFile(objectPath(ref), 'tampered');
    const read = await store.read(ref);
    expect(read.ok).toBe(false);
    if (!read.ok) expect(read.error.code).toBe('integrity-mismatch');
  });

  it('detects truncation as a size mismatch', async () => {
    const ref = must(await store.putRaw(new TextEncoder().encode('original')));
    await writeFile(objectPath(ref), 'orig');
    const read = await store.read(ref);
    expect(!read.ok && read.error.code).toBe('size-mismatch');
  });

  it('refuses a canonical object that is no longer canonical', async () => {
    const ref = must(await store.putCanonical({ a: 1 }));
    // Same digest cannot be forged; simulate a store holding non-canonical bytes under a canonical name.
    const bytes = new TextEncoder().encode('{ "a" : 1 }');
    const fake: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(bytes), size: bytes.byteLength };
    await mkdir(path.dirname(objectPath(fake)), { recursive: true });
    await writeFile(objectPath(fake), bytes);
    expect((await store.read(ref)).ok).toBe(true);
    const read = await store.read(fake);
    expect(!read.ok && read.error.code).toBe('not-canonical');
  });

  it('reports a missing object as missing', async () => {
    const read = await store.read({ kind: 'raw', sha256: 'f'.repeat(64), size: 1 });
    expect(!read.ok && read.error.code).toBe('missing');
  });

  it.each([
    { kind: 'raw', sha256: '../../../etc/passwd', size: 1 },
    { kind: 'raw', sha256: 'F'.repeat(64), size: 1 },
    { kind: 'raw', sha256: 'a'.repeat(63), size: 1 },
    { kind: 'canonical', sha256: `${'a'.repeat(62)}/x`, size: 1 },
  ])('rejects a malformed reference %j before touching the filesystem', async (ref) => {
    const read = await store.read(ref as RawRef);
    expect(!read.ok && read.error.code).toBe('invalid-ref');
  });
});

describe('create-only publication', () => {
  it('does not overwrite an existing object; a tampered existing object fails the write', async () => {
    const bytes = new TextEncoder().encode('content');
    const ref = must(await store.putRaw(bytes));
    await writeFile(objectPath(ref), 'corrupt');
    const again = await store.putRaw(bytes);
    expect(again.ok).toBe(false);
    expect(await readFile(objectPath(ref), 'utf8')).toBe('corrupt');
  });

  it('accepts repeated and concurrent benign writes of the same bytes', async () => {
    const other = await FsArtifactStore.open(store.rootPath);
    const bytes = new TextEncoder().encode('same bytes');
    const results = await Promise.all(
      Array.from({ length: 24 }, (_, i) => (i % 2 === 0 ? store : other).putRaw(bytes)),
    );
    expect(results.every((r) => r.ok)).toBe(true);
    expect(new Set(results.map((r) => (r.ok ? r.value.sha256 : '')))).toHaveProperty('size', 1);
    await other.dispose();
    expect(await readdir(path.join(store.rootPath, 'tmp'))).toEqual([]);
  });
});

describe('a store that can no longer be written', () => {
  it('answers with a typed failure when a directory or a temporary file cannot be made', async () => {
    const bytes = new TextEncoder().encode('new');
    const root = store.rootPath;
    await rm(path.join(root, 'tmp'), { recursive: true });
    expect(await store.putRaw(bytes)).toMatchObject({ ok: false, error: { code: 'io' } });
    await mkdir(path.join(root, 'tmp'));
    await rm(path.join(root, 'objects', 'raw'), { recursive: true });
    await writeFile(path.join(root, 'objects', 'raw'), '');
    expect(await store.putRaw(bytes)).toMatchObject({ ok: false });
    expect(await readdir(path.join(root, 'tmp'))).toEqual([]);
  });
});

describe('opening for reading only', () => {
  it('reads what is there, refuses every write and creates nothing', async () => {
    const ref = must(await store.putRaw(new TextEncoder().encode('kept')));
    const names = async (): Promise<string[]> => (await readdir(store.rootPath, { recursive: true })).sort();
    const before = await names();
    const reader = await FsArtifactStore.openReadOnly(store.rootPath);
    expect(await reader.read(ref)).toMatchObject({ ok: true });
    expect(await reader.putRaw(new TextEncoder().encode('new'))).toMatchObject({ ok: false, error: { code: 'io' } });
    expect(await reader.putCanonical({ a: 1 })).toMatchObject({ ok: false, error: { code: 'io' } });
    await reader.dispose();
    expect(await names()).toEqual(before);
  });

  it('refuses a directory that is no workspace, and does not make it one', async () => {
    await expect(FsArtifactStore.openReadOnly(path.join(dir, 'none'))).rejects.toThrow();
    const empty = path.join(dir, 'empty');
    await mkdir(empty);
    await expect(FsArtifactStore.openReadOnly(empty)).rejects.toThrow('not a workspace');
    await mkdir(path.join(empty, 'objects'));
    await symlink(path.join(store.rootPath, 'runs'), path.join(empty, 'runs'), 'dir');
    await expect(FsArtifactStore.openReadOnly(empty)).rejects.toThrow('symbolic link');
    expect((await readdir(empty)).sort()).toEqual(['objects', 'runs']);
  });
});

describe('run manifests', () => {
  it('publishes the manifest last and reads it back fully verified', async () => {
    const manifest = await manifestFor(store);
    const published = must(await store.publishRun(manifest));
    expect(must(await store.listRuns())).toEqual([published.runId]);
    expect(must(await store.readRun(published.runId)).manifest).toEqual(manifest);
  });

  it('refuses to publish when a referenced object is missing or tampered', async () => {
    const manifest = await manifestFor(store);
    const output = manifest.semantic.outputs[0]?.ref;
    if (output === undefined) throw new Error('no output');
    await writeFile(objectPath(output), 'x');
    expect((await store.publishRun(manifest)).ok).toBe(false);
    await rm(objectPath(output));
    expect((await store.publishRun(manifest)).ok).toBe(false);
    expect(must(await store.listRuns())).toEqual([]);
  });

  it('refuses a manifest whose semantic digest does not match', async () => {
    const manifest = await manifestFor(store);
    const result = await store.publishRun({ ...manifest, semanticDigest: '0'.repeat(64) });
    expect(!result.ok && result.error.code).toBe('invalid-manifest');
  });

  it('an interrupted run (objects written, manifest not published) leaves no published run', async () => {
    await manifestFor(store);
    // Simulate a crash mid-write of another process: a stray temporary file.
    await writeFile(path.join(store.rootPath, 'tmp', '99999-stray.tmp'), 'partial');
    expect(must(await store.listRuns())).toEqual([]);
    await store.dispose();
    // dispose() removes only this instance's temporary files.
    expect(await readdir(path.join(store.rootPath, 'tmp'))).toEqual(['99999-stray.tmp']);
  });

  it('detects a tampered published manifest and tampered objects behind it', async () => {
    const manifest = await manifestFor(store);
    const { runId } = must(await store.publishRun(manifest));
    const input = manifest.semantic.inputs[0]?.ref;
    if (input === undefined) throw new Error('no input');
    await writeFile(objectPath(input), 'changed');
    expect((await store.readRun(runId)).ok).toBe(false);
    await writeFile(path.join(store.rootPath, 'runs', `${runId}.json`), '{}');
    const read = await store.readRun(runId);
    expect(!read.ok && read.error.code).toBe('integrity-mismatch');
  });

  it('is deterministic for repeated runs with identical content', async () => {
    const a = await manifestFor(store);
    const b = await manifestFor(store);
    expect(a.semanticDigest).toBe(b.semanticDigest);
    const first = must(await store.publishRun(a));
    const second = must(await store.publishRun(b));
    expect(second.runId).toBe(first.runId);
  });
});

describe('confinement', () => {
  it('refuses to read through a junction or symbolic link inside the store', async () => {
    const bytes = new TextEncoder().encode('outside');
    const ref: RawRef = { kind: 'raw', sha256: sha256Hex(bytes), size: bytes.byteLength };
    const outside = path.join(dir, 'outside');
    await mkdir(outside, { recursive: true });
    await writeFile(path.join(outside, ref.sha256), bytes);
    const prefixDir = path.dirname(objectPath(ref));
    await rm(prefixDir, { recursive: true, force: true });
    await symlink(outside, prefixDir, process.platform === 'win32' ? 'junction' : 'dir');
    const read = await store.read(ref);
    expect(!read.ok && read.error.code).toBe('path-escape');
    const write = await store.putRaw(bytes);
    expect(!write.ok && write.error.code).toBe('path-escape');
  });

  it('input reader refuses traversal, absolute, Windows and linked paths, and bounds size', async () => {
    const inputDir = path.join(dir, 'input');
    await mkdir(path.join(inputDir, 'policies'), { recursive: true });
    await writeFile(path.join(inputDir, 'policies', 'p.json'), '{}');
    await writeFile(path.join(dir, 'secret.json'), 'secret');
    await symlink(dir, path.join(inputDir, 'link'), process.platform === 'win32' ? 'junction' : 'dir');
    const reader = await FsInputReader.open(inputDir);
    expect(await reader.read('policies/p.json', 10)).toEqual({ state: 'read', bytes: new TextEncoder().encode('{}') });
    expect(await reader.read('policies/p.json', 1)).toEqual({ state: 'over-bound', size: 2 });
    expect(await reader.read('policies/none.json', 10)).toEqual({ state: 'missing' });
    for (const bad of ['../secret.json', 'link/secret.json', path.join(dir, 'secret.json'), 'policies\\p.json', 'C:/x', 'policies']) {
      const result = await reader.read(bad, 100);
      expect(result.state, bad).toBe('refused');
    }
  });
});
