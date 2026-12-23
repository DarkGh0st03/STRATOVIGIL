// SPDX-License-Identifier: AGPL-3.0-or-later
/** A store that rests on others which are only read, and the bounds on what one command writes (M6). */
import { mkdir, mkdtemp, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import type { CanonicalRef, RunManifest } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import type { StoreResult } from '../../src/ports/index.js';
import { tree } from '../application/classify-world.js';

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), 'sv-layers-'));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});
const at = (name: string): string => path.join(dir, name);
function must<T>(r: StoreResult<T>): T {
  if (!r.ok) throw new Error(`${r.error.code}: ${r.error.message}`);
  return r.value;
}
const codeOf = (r: StoreResult<unknown>): string => (r.ok ? 'ok' : r.error.code);
const objectOf = (root: string, ref: CanonicalRef): string => path.join(root, 'objects', 'canonical', 'sha256', ref.sha256.slice(0, 2), ref.sha256);

function manifest(configuration: CanonicalRef, startedAt = '2026-12-07T00:00:00.000Z'): RunManifest {
  const semantic: RunManifest['semantic'] = { command: 'ingest', inputs: [], configuration, semanticConfigDigest: 'a'.repeat(64), versions: [], outputs: [{ role: 'snapshot', ref: configuration }], outcome: 'snapshot-published', validityGates: [] };
  const digest = canonicalDigest(semantic);
  if (!digest.ok) throw new Error(digest.error);
  return {
    schema: 'stratovigil.run-manifest/v0.1',
    semantic,
    semanticDigest: digest.value,
    execution: { startedAt, finishedAt: startedAt, durationMs: 0, node: 'test', platform: 'test', peakRssBytes: 1 },
  };
}
/** A store with one object and one run over it. */
async function base(name: string, value: object): Promise<{ root: string; ref: CanonicalRef; run: string }> {
  const store = await FsArtifactStore.open(at(name));
  const ref = must(await store.putCanonical(value));
  const { runId } = must(await store.publishRun(manifest(ref)));
  await store.dispose();
  return { root: store.rootPath, ref, run: runId };
}
const files = async (root: string): Promise<string[]> => (await readdir(root, { recursive: true, withFileTypes: true })).filter((f) => f.isFile()).map((f) => f.name);

describe('a store over bases', () => {
  it('reads objects and runs of every layer and writes only in its own', async () => {
    const [a, b] = [await base('a', { a: 1 }), await base('b', { b: 1 })];
    const before = [tree(a.root), tree(b.root)];
    const store = await FsArtifactStore.openLayered({ bases: [a.root, b.root], output: at('out') });
    expect([codeOf(await store.read(a.ref)), codeOf(await store.read(b.ref))]).toEqual(['ok', 'ok']);
    // A manifest may name what only a base has, and what a base has is not copied.
    const own = must(await store.publishRun(manifest(b.ref, '2026-12-08T00:00:00.000Z')));
    expect(must(await store.putCanonical({ a: 1 }))).toEqual(a.ref);
    expect(await files(store.rootPath)).toEqual([`${own.runId}.json`]);
    expect(must(await store.listRuns())).toEqual([a.run, b.run, own.runId].sort());
    expect(codeOf(await store.readRun(b.run))).toBe('ok');
    await store.dispose();
    expect([tree(a.root), tree(b.root)]).toEqual(before);

    // The output alone lacks what it rests on, and says so.
    const alone = await FsArtifactStore.openReadOnly(at('out'));
    expect(codeOf(await alone.readRun(own.runId))).toBe('missing');
    const together = await FsArtifactStore.openLayered({ bases: [at('out'), b.root], output: null });
    expect(codeOf(await together.readRun(own.runId))).toBe('ok');
    expect(codeOf(await together.putCanonical({ c: 1 }))).toBe('io');
  });

  it('stops at a damaged object or run, whoever else has it intact', async () => {
    const [a, b] = [await base('a', { a: 1 }), await base('b', { a: 1 })];
    expect(a.run).toBe(b.run);
    await writeFile(objectOf(a.root, a.ref), '{"a":2}');
    const layered = (bases: string[]): Promise<FsArtifactStore> => FsArtifactStore.openLayered({ bases, output: at('out') });
    const store = await layered([a.root, b.root]);
    expect(codeOf(await store.read(a.ref))).toBe('integrity-mismatch');
    expect(codeOf(await store.putCanonical({ a: 1 }))).toBe('integrity-mismatch');
    // The same with the damaged base last: nothing may be written over what one base has damaged.
    await writeFile(path.join(a.root, 'runs', `${a.run}.json`), '{}');
    expect(codeOf(await (await layered([b.root, a.root])).readRun(a.run))).toBe('integrity-mismatch');
    expect(await files(at('out'))).toEqual([]);
  });

  it('refuses an output and a base that hold one another, also through a link, and a base that is no store', async () => {
    const a = await base('a', { a: 1 });
    const before = tree(a.root);
    await symlink(a.root, at('link'), 'dir');
    for (const output of [a.root, path.join(a.root, 'deep', 'er'), dir, at('link'), path.join(at('link'), 'new')]) {
      await expect(FsArtifactStore.openLayered({ bases: [a.root], output }), output).rejects.toThrow('hold one another');
    }
    expect(tree(a.root)).toBe(before);
    await mkdir(at('empty'));
    await expect(FsArtifactStore.openLayered({ bases: [a.root, at('empty')], output: at('out') })).rejects.toThrow('not a workspace');
    await expect(FsArtifactStore.openLayered({ bases: [], output: at('out') })).rejects.toThrow('no base');
    expect((await readdir(dir)).sort()).toEqual(['a', 'empty', 'link']);
  });
});

describe('what one command may write', () => {
  it('ends at a number of files and at a number of bytes, and publishes nothing past them', async () => {
    const few = await FsArtifactStore.open(at('few'), { maxWrittenFiles: 1 });
    const ref = must(await few.putCanonical({ a: 1 }));
    expect(codeOf(await few.putCanonical({ a: 1 }))).toBe('output-bound');
    expect(codeOf(await few.publishRun(manifest(ref)))).toBe('output-bound');
    expect(must(await few.listRuns())).toEqual([]);
    const small = await FsArtifactStore.open(at('small'), { maxWrittenBytes: 14 });
    expect([codeOf(await small.putCanonical({ a: 1 })), codeOf(await small.putCanonical({ b: 1 })), codeOf(await small.putCanonical({ c: 1 }))]).toEqual(['ok', 'ok', 'output-bound']);
  });
});
