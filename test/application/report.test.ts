// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `report` and `explain` over stored runs (M5; FR21, FR38, NFR03, SEC03):
 * one new file outside the workspace, or text; the workspace stays as it is.
 * Synthetic evidence, real evaluator.
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { writeNewFile } from '../../src/adapters/index.js';
import { runCli } from '../../src/application/cli.js';
import { trustedModules } from '../../src/application/build-info.js';
import { report } from '../../src/application/report.js';
import { verify } from '../../src/application/verify.js';
import { Report } from '../../src/domain/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import { ROOT, Scratch, fixtureCopy, ingestAndValidate, requireBuild, summaryOf, workerFactory, type Scenario } from './m3-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });
const SCRATCH = new Scratch('report');

interface Done {
  readonly workspace: string;
  readonly run: string;
  readonly verification: string;
}
async function done(scenario: Scenario): Promise<Done> {
  const v = await ingestAndValidate(SCRATCH, fixtureCopy(SCRATCH, scenario));
  const { runId } = summaryOf(v.outcome);
  return { workspace: v.workspace, run: runId, verification: summaryOf(await verify({ workspace: v.workspace, run: runId, evaluatorFactory: workerFactory })).runId };
}
let VALID: Done;
beforeAll(async () => {
  requireBuild();
  VALID = await done('t1a');
});
afterAll(() => {
  SCRATCH.dispose();
});

/** A name in a new directory. */
function place(name: string): string {
  const dir = SCRATCH.fresh('out');
  mkdirSync(dir, { recursive: true });
  return path.join(dir, name);
}
async function cli(...args: string[]): Promise<{ readonly code: number; readonly out: string; readonly error: string }> {
  const [out, error]: [string[], string[]] = [[], []];
  const code = await runCli(args, { out: (l) => out.push(l), error: (l) => error.push(l) });
  return { code, out: out.join('\n'), error: error.join('\n') };
}
const named = (d: Done): string[] => ['--workspace', d.workspace, '--run', d.run, '--verification', d.verification];
/** Every file of a directory with its digest and its time of change. */
const contents = (dir: string): unknown => readdirSync(dir, { recursive: true, encoding: 'utf8' }).sort().map((f) => {
  const s = statSync(path.join(dir, f));
  return [f, s.isFile() ? sha256Hex(readFileSync(path.join(dir, f))) : 'dir', s.mtimeMs];
});

describe('report', () => {
  it('writes the same bytes for the same run, prints what it wrote and leaves the workspace as it was', async () => {
    const [one, two] = [place('one.json'), place('two.json')];
    const before = contents(VALID.workspace);
    const first = await cli('report', ...named(VALID), '--format', 'json', '--output', one);
    const second = await cli('report', ...named(VALID), '--format', 'json', '--output', two);
    expect([first.code, second.code, first.error]).toEqual([0, 0, '']);
    expect(contents(VALID.workspace)).toEqual(before);
    const bytes = readFileSync(one);
    expect(readFileSync(two).equals(bytes)).toBe(true);
    expect(JSON.parse(first.out)).toEqual({ result: 'report-written', format: 'json', bytes: bytes.byteLength, sha256: sha256Hex(bytes), exposed: { label: 'VALIDATED', provisional: false, blocker: null }, verificationStatus: 'VERIFIED', notBound: [], authorization: 'not-established' });
    const { view } = Report.parse(JSON.parse(bytes.toString('utf8')));
    expect([view.provenance.runId, view.provenance.verificationRunId]).toEqual([VALID.run, VALID.verification]);
  });

  it('never replaces a file, follows no link, and stays out of the workspace', async () => {
    const attempt = async (output: string): Promise<unknown> => {
      const o = await report({ ...VALID, format: 'json', output });
      return o.kind === 'published' ? o.kind : [o.kind, o.stage, (o.issues[0] as { code: string }).code];
    };
    const taken = place('taken.json');
    writeFileSync(taken, 'mine');
    expect(await attempt(taken)).toEqual(['input-error', 'output', 'exists']);
    expect(readFileSync(taken, 'utf8')).toBe('mine');
    const [aim, link] = [place('aim.json'), place('link.json')];
    symlinkSync(aim, link);
    expect(await attempt(link)).toEqual(['input-error', 'output', 'exists']);
    expect(existsSync(aim)).toBe(false);
    const before = contents(VALID.workspace);
    expect(await attempt(path.join(VALID.workspace, 'report.json'))).toEqual(['input-error', 'output', 'refused-place']);
    expect(await attempt(path.join(VALID.workspace, 'objects', 'report.json'))).toEqual(['input-error', 'output', 'refused-place']);
    const door = place('door');
    symlinkSync(path.join(VALID.workspace, 'runs'), door);
    expect(await attempt(path.join(door, 'report.json'))).toEqual(['input-error', 'output', 'refused-place']);
    expect(contents(VALID.workspace)).toEqual(before);
    expect(await attempt(path.join(place('nowhere'), 'report.json'))).toEqual(['input-error', 'output', 'no-directory']);
    // A name that only starts like the one of the workspace is another place.
    const beside = `${VALID.workspace}-beside`;
    mkdirSync(beside);
    expect(await attempt(path.join(beside, 'report.json'))).toBe('published');
    expect(statSync(path.join(beside, 'report.json')).mode & 0o077).toBe(0);
    expect(await writeNewFile(place('x.json'), new Uint8Array(1), [place('no-such-place')])).toMatchObject({ ok: false, code: 'io' });
    // What cannot be written to its end leaves no part.
    const part = place('part.json');
    expect(await writeNewFile(part, 7 as never, [])).toMatchObject({ ok: false, code: 'io' });
    expect(existsSync(part)).toBe(false);
  });

  it('without a record that counts is written like any other, and says why', async () => {
    const [output, bare] = [place('build.json'), place('bare.json')];
    const build = { product: 'another', verifierVersion: '1', lockfileSha256: 'c'.repeat(64), evaluatorIntegrity: 'x', distributionSha256: 'c'.repeat(64) };
    expect(await report({ ...VALID, format: 'json', output, build })).toMatchObject({ kind: 'published', summary: { exposed: { label: 'VALIDATED', provisional: true }, verificationStatus: 'PENDING', notBound: ['other-build'] } });
    expect(await report({ ...VALID, verification: null, format: 'json', output: bare })).toMatchObject({ kind: 'published', summary: { verificationStatus: 'PENDING', notBound: ['no-record'] } });
  });

  it('is not written when there is nothing to show', async () => {
    const output = place('none.json');
    const wrong = await cli('report', '--workspace', VALID.workspace, '--run', VALID.verification, '--format', 'json', '--output', output);
    expect([wrong.code, wrong.out, existsSync(output)]).toEqual([65, '', false]);
    // No workspace is made where there was none.
    const nothing = SCRATCH.fresh('empty');
    const elsewhere = await cli('report', '--workspace', nothing, '--run', VALID.run, '--format', 'json', '--output', output);
    expect([elsewhere.code, elsewhere.out, existsSync(output), existsSync(nothing)]).toEqual([74, '', false, false]);
    for (const args of [['--format', 'pdf', '--output', output], ['--format', 'json'], ['--output', output]]) expect((await cli('report', ...named(VALID), ...args)).code).toBe(64);
    expect(existsSync(output)).toBe(false);
  });
});

describe('the page', () => {
  it('is written like the JSON form, with the same outcome', async () => {
    const [one, two] = [place('one.html'), place('two.html')];
    const first = await cli('report', ...named(VALID), '--format', 'html', '--output', one);
    expect((await cli('report', ...named(VALID), '--format', 'html', '--output', two)).code).toBe(0);
    const bytes = readFileSync(one);
    expect(readFileSync(two).equals(bytes)).toBe(true);
    expect(JSON.parse(first.out)).toMatchObject({ format: 'html', bytes: bytes.byteLength, sha256: sha256Hex(bytes), exposed: { label: 'VALIDATED' } });
    expect(bytes.toString('utf8')).toContain('<h1>Outcome: <strong>VALIDATED</strong></h1>');
    expect((await cli('report', ...named(VALID), '--format', 'html', '--output', one)).code).toBe(65);
  });
});

describe('explain', () => {
  it('prints the outcome first, for a path of each kind', async () => {
    const all = await cli('explain', ...named(VALID));
    expect([all.code, all.error]).toEqual([0, '']);
    expect(all.out.startsWith('VALIDATED\n=========\n\nWhat was concluded\n')).toBe(true);
    expect(all.out).toContain('Action: sts:AssumeRole');
    const refuted = await done('t1b');
    expect((await cli('explain', ...named(refuted))).out.startsWith('REJECTED\n')).toBe(true);
    const unchecked = await cli('explain', '--workspace', refuted.workspace, '--run', refuted.run);
    expect([unchecked.code, unchecked.out.startsWith('UNKNOWN\n')]).toEqual([0, true]);
  });

  it('shows one step, and refuses one that is not there', async () => {
    const one = await cli('explain', ...named(VALID), '--step', '1');
    expect([one.code, one.out.includes('Only one step is shown.'), one.out.includes('Where it comes from')]).toEqual([0, true, false]);
    const two = await cli('explain', ...named(VALID), '--step', '2');
    expect([two.code, two.out]).toEqual([65, '']);
    expect(two.error).toContain('no-such-step');
    for (const step of ['0', '01', '-1', '1.5', 'x', '1000']) expect((await cli('explain', ...named(VALID), '--step', step)).code).toBe(64);
  });
});

it('neither command reaches the engine or its evaluation', async () => {
  const modules = (await trustedModules(ROOT, [path.posix.join('application', 'report.js')])) ?? [];
  expect(modules).toContain('reporting/document.js');
  expect(modules.filter((m) => m.startsWith('validation/'))).toEqual([]);
});
