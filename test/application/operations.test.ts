// SPDX-License-Identifier: AGPL-3.0-or-later
/** Commands over bases and an output, and the records that a command that publishes leaves (M6), through the command line. */
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore, OPERATION_LIMITS } from '../../src/adapters/index.js';
import { buildIdentity } from '../../src/application/build-info.js';
import { runCli } from '../../src/application/cli.js';
import { declaredConfinement } from '../../src/application/declared-confinement.js';
import { recorded } from '../../src/application/operation-record.js';
import { packageRoot } from '../../src/application/workspace.js';
import { OperationRecord } from '../../src/domain/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import { SCRATCH, request, saved, tree, worldFixture, type Json } from './classify-world.js';

afterAll(() => {
  SCRATCH.dispose();
});
afterEach(() => {
  vi.unstubAllEnvs();
});

interface Ran {
  readonly code: number;
  readonly out: Json;
  readonly error: string;
}
async function run(...args: readonly string[]): Promise<Ran> {
  const out: string[] = [];
  const error: string[] = [];
  const code = await runCli(args, { out: (l) => { out.push(l); }, error: (l) => { error.push(l); } });
  const text = out.join('\n');
  return { code, out: text.startsWith('{') ? (JSON.parse(text) as Json) : {}, error: error.join('\n') };
}
const operations = (dir: string): string => path.join(dir, 'operations');
const records = (dir: string): OperationRecord[] => readdirSync(operations(dir)).sort().map((n) => OperationRecord.parse(JSON.parse(readFileSync(path.join(operations(dir), n), 'utf8'))));
const last = (dir: string): Extract<OperationRecord, { state: 'ended' }> => {
  const ended = records(dir).filter((r) => r.state === 'ended').at(-1);
  if (ended === undefined) throw new Error('no end');
  return ended;
};

let base: string;
let ingestRun: string;
let fixture: string;
const asked = saved('request.json', request());
beforeAll(async () => {
  fixture = worldFixture({});
  base = SCRATCH.fresh('base');
  const r = await run('ingest', '--fixture', fixture, '--config', path.join(fixture, 'ingest-config.json'), '--workspace', base);
  expect([r.code, r.error]).toEqual([0, '']);
  ingestRun = r.out['runId'] as string;
});
const classifyRun = (...where: readonly string[]): Promise<Ran> => run('classify', ...where, '--run', ingestRun, '--request', asked, '--output', 'run');

describe('commands over bases', () => {
  it('give the result of one workspace, from three directories, and change no base', async () => {
    const [a, b] = [SCRATCH.fresh('a'), SCRATCH.fresh('b')];
    const before = tree(base);
    const classified = await classifyRun('--base', base, '--into', a);
    expect([classified.code, classified.error]).toEqual([0, '']);
    expect(classified.out['completeWith']).toBe('the bases it was made over');
    const id = classified.out['runId'] as string;
    const middle = tree(a);
    const verified = await run('verify', '--base', base, '--base', a, '--into', b, '--run', id);
    expect([verified.code, verified.out['status']]).toEqual([0, classified.out['status']]);
    expect([tree(base), tree(a)]).toEqual([before, middle]);

    const single = SCRATCH.fresh('single');
    await run('ingest', '--fixture', fixture, '--config', path.join(fixture, 'ingest-config.json'), '--workspace', single);
    const same = await run('classify', '--workspace', single, '--run', (await FsArtifactStore.openReadOnly(single).then((s) => s.listRuns()) as { value: string[] }).value[0] ?? '', '--request', asked, '--output', 'run');
    expect(same.out['completeWith']).toBeUndefined();
    expect(same.out['analysisDigest']).toBe(classified.out['analysisDigest']);

    const all = ['--base', b, '--base', a, '--base', base, '--run', id, '--verification', verified.out['runId'] as string];
    const file = SCRATCH.fresh('report.json');
    for (const args of [['explain', ...all], ['report', ...all, '--format', 'json', '--output', file]]) expect([args[0], (await run(...args)).code]).toEqual([args[0], 0]);
    expect(existsSync(file)).toBe(true);
    // Without the ingest run the result cannot be read.
    expect((await run('explain', '--base', b, '--base', a, '--run', id)).code).not.toBe(0);
    expect((await run('inspect', '--base', a, '--base', base, '--run', ingestRun)).code).toBe((await run('inspect', '--workspace', base, '--run', ingestRun)).code);
    expect(records(b).map((r) => [r.command, r.state])).toEqual([['verify', 'ended'], ['verify', 'started']]);
  });

  it('refuse the two forms together, too many bases, and an output where nothing is published', async () => {
    const out = SCRATCH.fresh('none');
    const usage = async (...args: readonly string[]): Promise<number> => (await run(...args)).code;
    const plain = ['classify', '--run', ingestRun, '--request', asked];
    for (const args of [
      [...plain],
      [...plain, '--into', out],
      [...plain, '--workspace', base, '--base', base],
      [...plain, '--workspace', base, '--into', out, '--output', 'run'],
      [...plain, '--base', base, '--into', out],
      [...plain, '--base', base, '--into', out, '--output', 'claim'],
      [...plain, ...Array.from({ length: 9 }, () => ['--base', base]).flat()],
      ['inspect', '--base', base, '--into', out, '--run', ingestRun],
      ['ingest', '--fixture', fixture, '--config', asked, '--base', base, '--into', out],
    ]) expect(await usage(...args), args.join(' ')).toBe(64);
    expect(await usage(...plain, '--base', base)).toBe(0);
    const missing = await classifyRun('--base', base);
    expect([missing.code, missing.error.includes('no-output')]).toEqual([74, true]);
    const overlap = await classifyRun('--base', base, '--into', path.join(base, 'in'));
    expect([overlap.code, overlap.error.includes('output-in-base')]).toEqual([65, true]);
    expect(existsSync(out)).toBe(false);
  });

  it('never write a record in a base, also when the output lies in it', async () => {
    const before = tree(base);
    await classifyRun('--base', base, '--into', path.join(base, 'in'));
    await classifyRun('--base', base, '--into', base);
    expect(tree(base)).toBe(before);
  });
});

describe('records of operations', () => {
  it('say what started and how it ended, by digest and by code', async () => {
    const [start, end] = [records(base).find((r) => r.state === 'started'), last(base)];
    const digest = (name: string): string => sha256Hex(readFileSync(path.join(fixture, name)));
    expect(end).toMatchObject({ command: 'ingest', run: null, ending: 'completed', stage: null, codes: [], published: ingestRun, declaredConfinement: null });
    expect(end.files).toEqual([{ role: 'config', sha256: digest('ingest-config.json') }, { role: 'bundle', sha256: digest('bundle.json') }]);
    expect(end.build).toEqual(await buildIdentity());
    expect(start?.operationId).toBe(end.operationId);
    expect(start?.files).toEqual(end.files);
  });

  it('hold no received value when the command fails', async () => {
    const out = SCRATCH.fresh('failed');
    const secret = 'canary-7731';
    const r = await run('classify', '--base', base, '--into', out, '--run', ingestRun, '--request', saved(`${secret}.json`, { schema: secret, [secret]: secret }), '--domains', path.join(SCRATCH.fresh(secret), 'none'), '--output', 'run');
    expect(r.code).not.toBe(0);
    expect(records(out)).toHaveLength(2);
    expect(last(out)).toMatchObject({ run: ingestRun, ending: 'input-error', published: null });
    expect(last(out).codes.length).toBeGreaterThan(0);
    expect(last(out).files.map((f) => [f.role, f.sha256 === null])).toEqual([['request', false], ['domains', true]]);
    for (const name of readdirSync(operations(out))) expect(readFileSync(path.join(operations(out), name), 'utf8')).not.toContain('canary');
    const other = SCRATCH.fresh('no-run');
    await run('verify', '--base', base, '--into', other, '--run', secret);
    expect(last(other)).toMatchObject({ run: null, published: null });
    for (const name of readdirSync(operations(other))) expect(readFileSync(path.join(operations(other), name), 'utf8')).not.toContain('canary');
  });

  it('come before the work: a command whose start cannot be recorded does not run', async () => {
    const out = SCRATCH.fresh('blocked');
    mkdirSync(out);
    writeFileSync(operations(out), 'a file');
    const r = await classifyRun('--base', base, '--into', out);
    expect([r.code, r.error.includes('not-recorded')]).toEqual([74, true]);
    expect(readdirSync(out)).toEqual(['operations']);
  });

  it('end also a command that throws, and a missing end does not undo a run', async () => {
    const out = SCRATCH.fresh('thrown');
    const op = { command: 'verify', workspace: out, run: null, files: {} } as const;
    const warned: string[] = [];
    const warn = (m: string): void => { warned.push(m); };
    await expect(recorded(op, () => Promise.reject(new Error('canary')), warn)).rejects.toThrow('canary');
    expect(last(out)).toMatchObject({ ending: 'internal-error', stage: null, published: null });
    const issues = [{ code: 'Not A Code canary', message: 'canary' }, { code: 'known', message: 'canary' }, 'canary'];
    await recorded(op, () => Promise.resolve({ kind: 'input-error', stage: 'request', issues }), warn);
    expect(last(out).ending === 'input-error' ? last(out).codes : records(out).filter((x) => x.state === 'ended').flatMap((x) => x.codes)).toEqual(['other', 'known']);
    expect(warned).toEqual([]);

    const gone = SCRATCH.fresh('gone');
    const kept = await recorded({ ...op, workspace: gone }, () => {
      const [started] = readdirSync(operations(gone));
      writeFileSync(path.join(operations(gone), (started ?? '').replace('.started.', '.ended.')), 'mine');
      return Promise.resolve({ kind: 'published', summary: { runId: 'a'.repeat(64) } });
    }, warn);
    expect(kept.kind).toBe('published');
    expect(warned).toHaveLength(1);
    expect(readdirSync(operations(gone)).map((n) => readFileSync(path.join(operations(gone), n), 'utf8'))).toContain('mine');
  });

  it('are bounded in number, and none is deleted to make room', async () => {
    const out = SCRATCH.fresh('full');
    mkdirSync(operations(out), { recursive: true });
    for (let i = 0; i < OPERATION_LIMITS.maxRecords - 1; i += 1) writeFileSync(path.join(operations(out), String(i)), '');
    const r = await classifyRun('--base', base, '--into', out);
    expect([r.code, r.error.includes('not-recorded')]).toEqual([74, true]);
    expect(readdirSync(operations(out))).toHaveLength(OPERATION_LIMITS.maxRecords - 1);
  });

  it('are written nowhere in the source tree', async () => {
    const inside = path.join(packageRoot(), 'no-such-output');
    try {
      expect((await classifyRun('--base', base, '--into', inside)).code).toBe(65);
      expect(existsSync(inside)).toBe(false);
    } finally {
      rmSync(inside, { recursive: true, force: true });
    }
  });
});

describe('the declared confinement', () => {
  it('is recorded as declared when both names are given, and refused in part', async () => {
    expect(declaredConfinement({})).toBeNull();
    expect(declaredConfinement({ STRATOVIGIL_PROFILE: 'p/v1', STRATOVIGIL_IMAGE: 'sha256:ab' })).toEqual({ profileId: 'p/v1', imageId: 'sha256:ab' });
    vi.stubEnv('STRATOVIGIL_PROFILE', 'confined/v1');
    vi.stubEnv('STRATOVIGIL_IMAGE', 'sha256:0123');
    const out = SCRATCH.fresh('declared');
    const r = await classifyRun('--base', base, '--into', out);
    expect(r.code).toBe(0);
    const declared = { profileId: 'confined/v1', imageId: 'sha256:0123' };
    expect(records(out).map((x) => x.declaredConfinement)).toEqual([declared, declared]);
    const store = await FsArtifactStore.openLayered({ bases: [out, base], output: null });
    const read = await store.readRun(r.out['runId'] as string);
    expect(read.ok && read.value.manifest.execution).toMatchObject({ declaredConfinement: declared });

    for (const [profile, image] of [['p', undefined], [undefined, 'i'], ['p', 'two words'], ['', 'i'], ['p\n', 'i']]) {
      vi.unstubAllEnvs();
      vi.stubEnv('STRATOVIGIL_PROFILE', profile);
      vi.stubEnv('STRATOVIGIL_IMAGE', image);
      const none = SCRATCH.fresh('refused');
      const refused = await classifyRun('--base', base, '--into', none);
      expect([refused.code, refused.error.includes('declared-confinement')]).toEqual([65, true]);
      expect(existsSync(none)).toBe(false);
    }
  });
});
