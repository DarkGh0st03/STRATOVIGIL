// SPDX-License-Identifier: AGPL-3.0-or-later
/** The command line as a user has it, each command a process of its own, over synthetic evidence as files. */
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import { expect } from 'vitest';
import { Report, type ResultView } from '../../src/domain/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import { SCRATCH, ingested, request, saved, worldFixture, type Json } from '../application/classify-world.js';
import { ROOT, fixtureCopy, type FixtureEdit, type Scenario } from '../application/m3-world.js';
import { CALLER, TARGET, doc, environment, trusts } from '../verification/request-world.js';

export const MAIN = path.join(ROOT, 'dist', 'application', 'main.js');
export const OFFLINE = ['--import', pathToFileURL(path.join(ROOT, 'test', 'acceptance', 'offline-preload.ts')).href];
/** Shaped like secrets, and none; put together here, so that no scan of the source takes one for a secret. */
export const CANARIES = { AWS_SECRET_ACCESS_KEY: ['canary', 'env', '7731', 'wJalrXUtnFEMI'].join('/'), AWS_SESSION_TOKEN: 'canary-token-7731' };

interface Ran {
  readonly code: number | null;
  readonly out: string;
  readonly error: string;
}
export function node(args: readonly string[]): Ran {
  const r = spawnSync(process.execPath, args, { cwd: ROOT, encoding: 'utf8', env: { ...process.env, ...CANARIES } });
  return { code: r.status, out: r.stdout, error: r.stderr };
}
export const cli = (...args: readonly string[]): Ran => node([MAIN, ...args]);
/** The JSON a command that has to succeed prints, without a word on standard error. */
export function done(r: Ran): Json {
  expect([r.code, r.error]).toEqual([0, '']);
  return JSON.parse(r.out) as Json;
}
export const idOf = (r: Json): string => r['runId'] as string;

export interface Case {
  readonly workspace: string;
  readonly run: string;
  readonly verification: string;
}
export const named = (c: Case): string[] => ['--workspace', c.workspace, '--run', c.run, '--verification', c.verification];
function verified(workspace: string, run: string): Case {
  return { workspace, run, verification: idOf(done(cli('verify', '--workspace', workspace, '--run', run))) };
}
export function pathCase(scenario: Scenario, edit: FixtureEdit = {}, config: (c: Json) => void = () => undefined): Case {
  const fixture = fixtureCopy(SCRATCH, scenario, edit);
  const file = path.join(fixture, 'ingest-config.json');
  const value = JSON.parse(readFileSync(file, 'utf8')) as Json;
  config(value);
  writeFileSync(file, JSON.stringify(value));
  const workspace = SCRATCH.fresh('ws');
  const ingested = idOf(done(cli('ingest', '--fixture', fixture, '--config', file, '--candidates', path.join(fixture, 'candidates.json'), '--workspace', workspace)));
  return verified(workspace, idOf(done(cli('validate', '--workspace', workspace, '--run', ingested, '--spec', path.join(fixture, 'validation-spec.json')))));
}
export const world = (inline: Record<string, object>, trust: object = doc(trusts())): string =>
  worldFixture({ principals: [
    { arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }), inline, boundary: null },
    { arn: TARGET, type: 'role', trust, boundary: null },
  ] });
export async function requestCase(fixture: string, asked: Json = request(), domains: readonly unknown[] | null = null): Promise<Case> {
  const at = await ingested(fixture);
  const args = ['classify', '--workspace', at.workspace, '--run', at.run, '--request', saved('request.json', asked), '--output', 'run', ...(domains === null ? [] : ['--domains', saved('domains.json', domains)])];
  return verified(at.workspace, idOf(done(cli(...args))));
}
export const IP = { IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } };
export const byIp = (fixture: string): Promise<Case> => requestCase(fixture, request({ declaredContext: [environment('aws:SourceIp', 'network')] }));

export function written(c: Case, format: 'json' | 'html'): Buffer {
  const dir = SCRATCH.fresh('out');
  mkdirSync(dir);
  const file = path.join(dir, `report.${format}`);
  const printed = done(cli('report', ...named(c), '--format', format, '--output', file));
  const bytes = readFileSync(file);
  expect(printed['sha256']).toBe(sha256Hex(bytes));
  return bytes;
}
export const viewOf = (c: Case): ResultView => Report.parse(JSON.parse(written(c, 'json').toString('utf8'))).view;
