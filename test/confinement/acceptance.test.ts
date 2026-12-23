// SPDX-License-Identifier: AGPL-3.0-or-later
import { writeFileSync } from 'node:fs';
import { afterAll, describe, expect, it } from 'vitest';
import { follow, obstacles, steps } from '../../tools/confined/acceptance.mjs';
import { Scratch } from '../application/m3-world.js';

const scratch = new Scratch('acceptance-test');
afterAll(() => { scratch.dispose(); });

describe('a computer', () => {
  const ready = { node: 'v1.0.0', wantedNode: 'v1.0.0', packages: true, engine: 'linux', commit: 'a', changed: false, freeDiskBytes: 6e9, freeMemoryBytes: 3e9, free: true };

  it.each([
    ['another Node.js', { node: 'v2.0.0' }, 'v1.0.0 is needed'],
    ['no packages', { packages: false }, 'npm ci'],
    ['no engine', { engine: null }, 'start Docker'],
    ['Windows containers', { engine: 'windows' }, 'Linux containers'],
    ['no clone', { commit: null, changed: true }, 'not a clone'],
    ['changed files', { changed: true }, 'fresh clone'],
    ['a full disk', { freeDiskBytes: 1e9 }, 'disk'],
    ['little memory', { freeMemoryBytes: 1e9 }, 'memory'],
    ['a directory in use', { free: false }, 'name a new one'],
  ])('is not ready with %s', (_name, change, reason) => {
    expect(obstacles(ready)).toEqual([]);
    expect(obstacles({ ...ready, ...change })).toEqual([expect.stringContaining(reason)]);
  });
});

describe('the steps', () => {
  const run = (codes: Readonly<Record<string, number | null>>, silent: readonly string[] = []): Record<string, string> => {
    const list = steps(scratch.fresh('run')).map((s) => (s.report === undefined ? s : { ...s, report: scratch.fresh(`${s.name}.json`) }));
    const results = follow(list, (step) => {
      if (step.report !== undefined && !silent.includes(step.name)) writeFileSync(step.report, JSON.stringify({ of: step.name }));
      return Object.hasOwn(codes, step.name) ? (codes[step.name] ?? null) : 0;
    });
    for (const r of results) if (r.report !== null) expect(r).toMatchObject({ report: { of: r.name }, sha256: expect.stringMatching(/^[0-9a-f]{64}$/) as string });
    return Object.fromEntries(results.map((r) => [r.name, r.state]));
  };

  it('pass only together', () => {
    expect(run({})).toEqual({ download: 'passed', image: 'passed', proof: 'passed', campaign: 'passed' });
    expect(run({ download: 1 })).toEqual({ download: 'failed', image: 'not run', proof: 'not run', campaign: 'not run' });
    expect(run({ image: 1 })).toEqual({ download: 'passed', image: 'failed', proof: 'not run', campaign: 'not run' });
    expect(run({ proof: 1 })).toEqual({ download: 'passed', image: 'passed', proof: 'failed', campaign: 'passed' });
    expect(run({ campaign: null })).toEqual({ download: 'passed', image: 'passed', proof: 'passed', campaign: 'failed' });
  });

  it('do not pass without their report', () => {
    expect(run({}, ['proof'])['proof']).toBe('failed');
  });
});
