// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The compiled product by itself, on evidence it ingests anew (AC08, NFR02,
 * NFR03, SEC01, SEC07). The first pass is the program of this checkout. The
 * second is a copy with the built files and the delivered packages only: no
 * test, no tool, no harness of another program. There the functions of node that
 * open a connection, ask for a name or start a process throw. Both have to
 * conclude the same.
 *
 * Repeatability is this comparison, of everything but the provenance. The
 * digests in the provenance cover the ids of the ingest runs, and those cover
 * times, so two ingests of the same evidence may not have them equal.
 */
import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { Report } from '../../src/domain/index.js';
import { SCRATCH, type Json } from '../application/classify-world.js';
import { ROOT, requireBuild } from '../application/m3-world.js';
import { OFFLINE } from './cli-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 240_000 });
const M5 = path.join(ROOT, 'test', 'fixtures', 'm5');
const T1A = path.join(ROOT, 'test', 'fixtures', 'm3', 't1a');
const GROUPS = ['--group-fixture', path.join(M5, 'groups'), '--group-config', path.join(M5, 'groups', 'group-config.json')];
const CASES = { candidate: 'VALIDATED', request: 'VALIDATED', granted: 'VALIDATED', denied: 'REJECTED' } as const;
type Name = keyof typeof CASES;

/** What one directory of the program says about a case, from an ingest of its own. */
function pass(root: string, preload: readonly string[], name: Name): Report {
  const run = (...args: string[]): Json => {
    const r = spawnSync(process.execPath, [...preload, path.join(root, 'dist', 'application', 'main.js'), ...args], { cwd: root, encoding: 'utf8' });
    expect([args[0], r.status, r.stderr]).toEqual([args[0], 0, '']);
    return JSON.parse(r.stdout) as Json;
  };
  const report = (workspace: string, classified: Json): Report => {
    const id = classified['runId'] as string;
    const verification = run('verify', '--workspace', workspace, '--run', id)['runId'] as string;
    const out = SCRATCH.fresh('alone-report');
    mkdirSync(out);
    const file = path.join(out, 'report.json');
    run('report', '--workspace', workspace, '--run', id, '--verification', verification, '--format', 'json', '--output', file);
    return Report.parse(JSON.parse(readFileSync(file, 'utf8')));
  };
  const from = (fixture: string, ...more: string[]): string[] => {
    const workspace = SCRATCH.fresh('alone-ws');
    return ['--workspace', workspace, '--run', run('ingest', '--fixture', fixture, '--config', path.join(fixture, 'ingest-config.json'), '--workspace', workspace, ...more)['runId'] as string];
  };
  const one = (command: string, at: string[], ...more: string[]): Report => report(at[1] ?? '', run(command, ...at, ...more));
  const snapshot = path.join(M5, 'snapshot');
  const cases: Record<Name, () => Report> = {
    candidate: () => one('validate', from(T1A, '--candidates', path.join(T1A, 'candidates.json')), '--spec', path.join(T1A, 'validation-spec.json')),
    request: () => one('classify', from(snapshot), ...GROUPS, '--request', path.join(M5, 'requests', 'analyst-to-deploy.json'), '--output', 'run'),
    granted: () => one('classify-path', from(snapshot), ...GROUPS, '--path', path.join(M5, 'paths', 'analyst-to-reader.json')),
    denied: () => one('classify-path', from(snapshot), ...GROUPS, '--path', path.join(M5, 'paths', 'analyst-to-vault.json')),
  };
  return cases[name]();
}

let alone = '';
beforeAll(() => {
  requireBuild();
  alone = SCRATCH.fresh('alone');
  mkdirSync(alone);
  const lock = JSON.parse(readFileSync(path.join(ROOT, 'package-lock.json'), 'utf8')) as { packages: Record<string, { dev?: boolean }> };
  const packages = Object.entries(lock.packages).filter(([name, p]) => name !== '' && p.dev !== true).map(([name]) => name);
  for (const part of ['package.json', 'package-lock.json', 'dist', ...packages]) cpSync(path.join(ROOT, part), path.join(alone, part), { recursive: true });
});
afterAll(() => {
  SCRATCH.dispose();
});

describe.each(Object.entries(CASES) as [Name, string][])('%s', (name, label) => {
  let first: Report;
  let second: Report;
  it('has its outcome, verified, also from the product alone and without a connection', () => {
    first = pass(ROOT, [], name);
    second = pass(alone, OFFLINE, name);
    for (const r of [first, second]) expect([r.view.outcome.verificationStatus, r.view.outcome.exposed.label]).toEqual(['VERIFIED', label]);
  });
  it('says the same of evidence that is ingested again, but for where it comes from', () => {
    const { provenance: a, ...concluded } = first.view;
    const { provenance: b, ...again } = second.view;
    expect(again).toEqual(concluded);
    expect([b.ingestRunSemanticDigest, b.versions, b.build]).toEqual([a.ingestRunSemanticDigest, a.versions, a.build]);
    // They are two runs, and not one that is read twice.
    expect([b.ingestRunId, b.runId].filter((id) => id === a.ingestRunId || id === a.runId)).toEqual([]);
  });
});

it.each([
  "require('node:child_process').execSync('true')",
  "require('node:child_process').execFileSync('true')",
  "require('node:child_process').spawn('true')",
  "require('node:cluster').fork()",
  "require('node:dns').resolve4('localhost', () => undefined)",
  "new (require('node:dns').Resolver)().resolve4('localhost', () => undefined)",
  "new (require('node:dns').promises.Resolver)().resolve4('localhost')",
  "require('node:dns').promises.reverse('127.0.0.1')",
  "require('node:http').get('http://127.0.0.1:9')",
  "require('node:dgram').createSocket('udp4')",
])('would have been seen: %s', (code) => {
  const r = spawnSync(process.execPath, [...OFFLINE, '-e', code], { cwd: ROOT, encoding: 'utf8' });
  expect(r.stderr).toMatch(/^offline: .* was tried$/mu);
  expect(r.status).not.toBe(0);
});

it('the copy held nothing but the product', () => {
  expect(readdirSync(alone).sort()).toEqual(['dist', 'node_modules', 'package-lock.json', 'package.json']);
});
