// SPDX-License-Identifier: AGPL-3.0-or-later
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { afterAll, describe, expect, it } from 'vitest';
import { DockerRuntime } from '../../src/adapters/docker-runtime.js';
import { runConfined } from '../../src/application/confinement/command.js';
import { baseImage, makeImage } from '../../tools/confined/build-image.mjs';
import { ROOT } from '../application/m3-world.js';

const directory = mkdtempSync(path.join(tmpdir(), 'stratovigil-docker-test-'));
afterAll(() => { rmSync(directory, { recursive: true, force: true }); });
let count = 0;

/** A `docker` that writes its arguments down, one per line, and then does as told. */
function docker(script: string): { runtime: DockerRuntime; seen: () => string[] } {
  count += 1;
  const executable = path.join(directory, `docker-${String(count)}`);
  const log = `${executable}.log`;
  writeFileSync(executable, `#!/bin/sh\nfor a in "$@"; do printf '%s\\n' "$a" >> '${log}'; done\n${script}\n`, { mode: 0o755 });
  return { runtime: new DockerRuntime(executable), seen: () => readFileSync(log, 'utf8').split('\n').slice(0, -1) };
}
const ID = 'a'.repeat(64);
const quiet = { maxStreamBytes: 1000, onOverflow: () => undefined };

describe.skipIf(process.platform === 'win32')('the docker client', () => {
  it('gets each argument as it is, without a shell', async () => {
    const { runtime, seen } = docker(`echo ${ID}`);
    expect(await runtime.create(['--env', 'A=$(id); "x" \'y\'', '*'])).toBe(ID);
    expect(seen()).toEqual(['create', '--env', 'A=$(id); "x" \'y\'', '*']);
  });

  it('removes with the volumes and by force, and never names a container it was not given', async () => {
    const { runtime, seen } = docker('');
    await runtime.remove(ID);
    expect(seen()).toEqual(['rm', '--force', '--volumes', ID]);
  });

  it('fails when a step fails, or answers something else', async () => {
    await expect(docker('echo broken >&2; exit 1').runtime.kill(ID)).rejects.toThrow('broken');
    await expect(docker('echo something').runtime.create([])).rejects.toThrow('container id');
    await expect(docker("echo '[]'").runtime.inspect(ID)).rejects.toThrow('exactly one');
    // A whole answer, followed by more than a step may print.
    await expect(docker(`echo ${ID}; head -c 20000000 /dev/zero | tr '\\0' '\\n'`).runtime.create([])).rejects.toThrow('too long');
    await expect(docker('echo no json').runtime.inspect(ID)).rejects.toThrow();
  });

  it('describes the engine', async () => {
    const { runtime } = docker(`case "$1" in version) echo '{"Client":{"Version":"1"},"Server":{"Version":"2"}}';; info) echo '{"OSType":"linux","CgroupVersion":"2","SecurityOptions":["name=seccomp"]}';; esac`);
    expect(await runtime.describe()).toMatchObject({ clientVersion: '1', serverVersion: '2', osType: 'linux', cgroupVersion: '2', kernelVersion: '', securityOptions: ['name=seccomp'] });
  });

  it('returns both streams of a run, whatever its exit code', async () => {
    expect(await docker('printf out; printf err >&2; exit 65').runtime.start(ID, quiet)).toEqual({ stdout: 'out', stderr: 'err', overflow: false, clientCode: 65 });
  });

  it('keeps no more than the bound of a stream and says so once', async () => {
    let calls = 0;
    const output = await docker('i=0; while [ $i -lt 200 ]; do printf 0123456789; printf 0123456789 >&2; i=$((i+1)); done').runtime.start(ID, { maxStreamBytes: 1000, onOverflow: () => { calls += 1; } });
    expect(output.overflow).toBe(true);
    expect([output.stdout.length, output.stderr.length, calls]).toEqual([1000, 1000, 1]);
  });

  it('lists nothing as nothing', async () => {
    expect(await docker('').runtime.list('x')).toEqual([]);
    expect(await docker(`echo ${ID}`).runtime.list('x')).toEqual([ID]);
  });
});

describe('without an engine', () => {
  it('nothing runs, and no native run takes its place', async () => {
    const fixture = path.join(ROOT, 'test', 'fixtures', 'm3', 't1b');
    let text = '';
    const image = path.join(directory, 'image.json');
    writeFileSync(image, JSON.stringify({ image: `sha256:${ID}`, distribution: 'x', contentSha256: ID }));
    const code = await runConfined(['--image', image, '--records', path.join(directory, 'records'), '--new-workspace', path.join(directory, 'new'), 'ingest', '--fixture', fixture, '--config', path.join(fixture, 'ingest-config.json')], {
      runtime: new DockerRuntime(path.join(directory, 'no-such-client')),
      distribution: 'x',
      io: { out: (t) => { text += t; }, error: (t) => { text += t; } },
    });
    expect(code).toBe(69);
    expect(text).toContain('cannot be started');
  });
});

describe('the image definition', () => {
  const dockerfile = readFileSync(path.join(ROOT, 'tools', 'confined', 'Dockerfile'), 'utf8');

  it('has one base image, pinned by digest, with the Node.js version of the toolchain', () => {
    expect(baseImage(dockerfile)).toMatch(new RegExp(`^node:${readFileSync(path.join(ROOT, '.nvmrc'), 'utf8').trim().replaceAll('.', '\\.')}-[a-z-]+@sha256:[0-9a-f]{64}$`));
    expect(() => baseImage('FROM node:26\n')).toThrow('pinned');
    expect(() => baseImage(`${dockerfile}FROM scratch\n`)).toThrow('one base image');
  });

  const [MANIFEST, CONFIGURATION, OTHER] = ['b', 'c', 'd'].map((digit) => `sha256:${digit.repeat(64)}`) as [string, string, string];
  /** An engine that writes `metadata` in a build and has the images `known`, each with the id it answers with. */
  function engine(metadata: Record<string, unknown>, known: Record<string, string>) {
    const calls: string[][] = [];
    const file = path.join(directory, `metadata-${String(count += 1)}.json`);
    const answer = (args: string[]): string => {
      calls.push(args);
      if (args[0] === 'build') {
        for (const name of ['--metadata-file', '--iidfile']) if (args.includes(name)) writeFileSync(args[args.indexOf(name) + 1] ?? '', name === '--iidfile' ? CONFIGURATION : JSON.stringify(metadata));
        return '';
      }
      const id = known[args.at(-1) ?? ''];
      if (id === undefined) throw new Error('No such image');
      return JSON.stringify([{ Id: id, Size: 5 }]);
    };
    /** What comes back, or why nothing does. */
    const make = () => {
      try { return makeImage(answer, '/context', file, 'a=b'); } catch (error) { return String(error); }
    };
    return { make, calls, removed: () => calls.filter((c) => c[1] === 'rm').map((c) => c[2]) };
  }

  // What versions 28 and 29 of the engine write and answer, for each of the two image stores.
  it.each([
    ['the containerd image store', { 'containerimage.config.digest': CONFIGURATION, 'containerimage.digest': MANIFEST }, MANIFEST],
    ['the containerd image store, by a later version', { 'containerimage.digest': MANIFEST }, MANIFEST],
    ['the older image store', { 'containerimage.config.digest': CONFIGURATION, 'containerimage.digest': CONFIGURATION }, CONFIGURATION],
  ])('names a built image as the engine does with %s', (_store, metadata, id) => {
    const { make, calls, removed } = engine(metadata, { [id]: id });
    expect(make()).toEqual({ image: id, bytes: 5 });
    expect(calls[0]).toEqual(expect.arrayContaining(['--network', 'none', '--pull=false', '--label', 'a=b']));
    expect(removed()).toEqual([]);
  });

  it('takes no image that the build did not name or that the engine knows by another id, and leaves none', () => {
    const both = { 'containerimage.config.digest': CONFIGURATION, 'containerimage.digest': MANIFEST };
    const answered = engine(both, { [MANIFEST]: OTHER });
    expect(answered.make()).toContain('another id');
    expect(answered.removed()).toEqual([MANIFEST, CONFIGURATION]);
    const unknown = engine(both, { [CONFIGURATION]: CONFIGURATION });
    expect(unknown.make()).toContain('No such image');
    expect(unknown.removed()).toEqual([MANIFEST, CONFIGURATION]);
    for (const digest of [undefined, 7, '', 'latest', MANIFEST.slice(7), `${MANIFEST}0`, `x${MANIFEST}`]) {
      const unnamed = engine({ ...both, 'containerimage.digest': digest }, {});
      expect(unnamed.make()).toContain('did not say');
      expect(unnamed.removed()).toEqual([CONFIGURATION]);
    }
  });

  it('runs nothing during the build and does not end as root', () => {
    expect(dockerfile).not.toMatch(/^(RUN|ADD|ARG|ENV|VOLUME|EXPOSE)\b/m);
    expect(dockerfile).toMatch(/^USER 10001:10001$/m);
  });
});
