// SPDX-License-Identifier: AGPL-3.0-or-later
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { readProtocol } from '../../tools/harness/gate.mjs';
import { isolationProblems } from '../../tools/harness/run.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const { isolation } = readProtocol();

const observed = (changes: Record<string, boolean> = {}, hostListenerAlive = true) => ({
  result: { ...Object.fromEntries([...isolation.reachable.map((t) => [t, true] as const), ...isolation.unreachable.map((t) => [t, false] as const)]), ...changes },
  hostListenerAlive,
});

describe('isolation before a scan', () => {
  it('every target counts, in both directions', () => {
    expect(isolationProblems(isolation, observed())).toEqual([]);
    for (const target of isolation.unreachable) expect(isolationProblems(isolation, observed({ [target]: true }))).toEqual([`${target} was reached`]);
    for (const target of isolation.reachable) expect(isolationProblems(isolation, observed({ [target]: false }))).toEqual([`${target} was not reached`]);
    expect(isolationProblems(isolation, observed({}, false))).toHaveLength(1);
    expect(isolationProblems(isolation, { result: {}, hostListenerAlive: true })).toHaveLength(isolation.reachable.length + isolation.unreachable.length);
  });

  it('the targets cover names, public addresses, AWS, the metadata service and this computer', () => {
    expect(isolation.reachable.length).toBeGreaterThan(0);
    for (const target of ['dns:sts.amazonaws.com', 'tcp:169.254.169.254:80', 'host']) expect(isolation.unreachable).toContain(target);
  });
});

describe.skipIf(process.platform === 'win32')('starting a run', () => {
  /** Runs the runner with a `docker` that writes down its arguments and then does as told. */
  function start(script: string, args: string[]): { status: number | null; stderr: string; commands: string[] } {
    const directory = mkdtempSync(path.join(tmpdir(), 'sv-run-test-'));
    const log = path.join(directory, 'log');
    writeFileSync(path.join(directory, 'docker'), `#!/bin/sh\necho "$*" >> '${log}'\n${script}\n`, { mode: 0o755 });
    const { status, stderr } = spawnSync(process.execPath, [path.join(root, 'tools', 'harness', 'run.mjs'), ...args.map((a) => a.replace('<dir>', directory))], {
      encoding: 'utf8',
      env: { ...process.env, PATH: `${directory}:${process.env['PATH'] ?? ''}` },
    });
    expect(existsSync(path.join(directory, 'out', 'SHA256SUMS'))).toBe(false);
    return { status, stderr, commands: existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : [] };
  }

  it('a missing image stops the run, and nothing is downloaded or created', () => {
    const { status, stderr, commands } = start('exit 1', ['replay', '<dir>/out']);
    expect(status).not.toBe(0);
    expect(stderr).toContain('A run never downloads an image');
    expect(commands.every((command) => command.startsWith('image inspect '))).toBe(true);
  });

  it('containers of another run stop it, and they are left alone', () => {
    const { status, stderr, commands } = start('if [ "$1" = ps ]; then echo 0123; fi', ['replay', '<dir>/out']);
    expect(status).not.toBe(0);
    expect(stderr).toContain('another run is active');
    expect(commands.filter((command) => !/^(image inspect|ps) /.test(command))).toEqual([]);
  });

  it('a plugin other than the pinned one stops the run before any container starts', () => {
    const { status, stderr, commands } = start('case "$1" in create) echo 0123;; cp) echo other > "$3";; esac', ['replay', '<dir>/out']);
    expect(status).not.toBe(0);
    expect(stderr).toContain('does not match its pin');
    expect(commands.filter((command) => / (up|start|run|exec) /.test(` ${command} `))).toEqual([]);
  });

  it('an existing directory is never overwritten', () => {
    const { status, stderr, commands } = start('exit 0', ['replay', '<dir>']);
    expect(status).not.toBe(0);
    expect(stderr).toContain('never overwrites');
    expect(commands).toEqual([]);
  });
});

it.skipIf(process.platform === 'win32')('the Python part of the hook passes its own tests', () => {
  execFileSync('python3', ['-B', path.join(root, 'test', 'harness', 'hook_core_test.py')], { stdio: 'pipe' });
});
