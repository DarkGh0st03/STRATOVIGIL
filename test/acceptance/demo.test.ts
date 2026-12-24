// SPDX-License-Identifier: AGPL-3.0-or-later
/** The demonstration that the guide for new users describes: what it writes, and that the guide says the same. */
import { mkdirSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { afterAll, expect, it, vi } from 'vitest';
import { SCRATCH } from '../application/classify-world.js';
import { ROOT, requireBuild } from '../application/m3-world.js';
import { node } from './cli-world.js';

vi.setConfig({ testTimeout: 180_000 });
afterAll(() => {
  SCRATCH.dispose();
});
const DEMO = path.join(ROOT, 'tools', 'demo', 'm5-demo.mjs');

it('gives the outcomes of the guide, each verified and in a report', () => {
  requireBuild();
  const guide = readFileSync(path.join(ROOT, 'docs', 'GETTING_STARTED.md'), 'utf8');
  const promised = [...guide.matchAll(/^\| `([\w-]+)` \|.*?\| `([A-Z]+)` \|/gm)].map((m) => [m[1], m[2]]);
  expect(promised).toHaveLength(7);
  const directory = SCRATCH.fresh('demo');
  const r = node([DEMO, directory]);
  expect([r.code, r.error]).toEqual([0, '']);
  const { cases } = JSON.parse(r.out) as { cases: { name: string; outcome: string; verificationStatus: string }[] };
  expect(cases.map((c) => [c.name, c.outcome])).toEqual(promised);
  expect(new Set(cases.map((c) => c.verificationStatus))).toEqual(new Set(['VERIFIED']));
  for (const [name, outcome] of promised) expect(readFileSync(path.join(directory, `${name ?? ''}.html`), 'utf8')).toContain(outcome);
  expect(readdirSync(directory)).toHaveLength(8);
});

it('writes into no directory that is already there', () => {
  const directory = SCRATCH.fresh('present');
  mkdirSync(directory);
  expect(node([DEMO, directory]).code).toBe(2);
  expect(readdirSync(directory)).toEqual([]);
});
