// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The confined commands with an engine that runs the real product commands in
 * this process, on the directories the container would see.
 */
import { spawnSync } from 'node:child_process';
import { chmodSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { runCli as RunCli } from '../../src/application/cli.js';
import { runConfined } from '../../src/application/confinement/command.js';
import { DEFAULT_LIMITS, type ConfinementLimits } from '../../src/application/confinement/profile.js';
import { WriteError, watchWorkspace, writeNew } from '../../src/application/confinement/staging.js';
import { visible } from '../../src/application/confinement/text.js';
import { LONG_TERM_CAPABILITY, OperationRecord, PATH_SPEC_SCHEMA } from '../../src/domain/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import { SCRATCH as WORLDS, groupRun } from '../application/classify-world.js';
import { M3_FIXTURES, ROOT, Scratch, expectedOutcomes, requireBuild } from '../application/m3-world.js';
import { DISTRIBUTION, FakeRuntime, IMAGE, type Started } from './fake-runtime.js';

/** The compiled command line, because the evaluator worker exists only in the build. */
let runCli: typeof RunCli;
const scratch = new Scratch('confined-test');
const FIXTURE = path.join(M3_FIXTURES, 't1b');
const INGEST = ['ingest', '--fixture', FIXTURE, '--config', path.join(FIXTURE, 'ingest-config.json'), '--candidates', path.join(FIXTURE, 'candidates.json')];

type Json = Record<string, unknown>;
const parse = (text: string): Json => JSON.parse(text) as Json;

/** Runs the product command of the container on the host directories behind its mounts. */
async function product({ mounts, argv }: Started): Promise<{ code: number; stdout: string; stderr: string }> {
  const [main, ...args] = argv;
  if (main !== '/app/dist/application/main.js') throw new Error(`unexpected program ${String(main)}`);
  const local = args.map((arg) => {
    const mount = [...mounts].find(([target]) => arg === target || arg.startsWith(`${target}/`));
    return mount === undefined ? arg : path.join(mount[1], arg.slice(mount[0].length));
  });
  const text = { stdout: '', stderr: '' };
  const code = await runCli(local, { out: (l) => { text.stdout += `${l}\n`; }, error: (l) => { text.stderr += `${l}\n`; } });
  return { code, ...text };
}

/** What the image build writes about an image. */
function imageFile(changes: Json = {}): string {
  const file = scratch.fresh('image.json');
  writeFileSync(file, JSON.stringify({ image: IMAGE, distribution: DISTRIBUTION, contentSha256: '4'.repeat(64), ...changes }));
  return file;
}

interface Outcome {
  readonly code: number;
  readonly out: string;
  readonly error: string;
  readonly report: Json;
  readonly records: Json[];
  readonly workspace: string;
  readonly runtime: FakeRuntime;
}

async function confined(args: readonly string[], options: { behaviour?: FakeRuntime['behaviour']; runtime?: FakeRuntime; limits?: Partial<ConfinementLimits>; publishes?: boolean; workspace?: string; records?: string; image?: string } = {}): Promise<Outcome> {
  const runtime = options.runtime ?? new FakeRuntime();
  runtime.behaviour = options.behaviour ?? product;
  const recordsDirectory = options.records ?? scratch.fresh('records');
  const workspace = options.workspace ?? scratch.fresh('workspace');
  const text = { out: '', error: '' };
  const code = await runConfined(['--image', options.image ?? imageFile(), '--records', recordsDirectory, ...(options.publishes === false ? [] : ['--new-workspace', workspace]), ...args], {
    runtime,
    distribution: DISTRIBUTION,
    limits: { ...DEFAULT_LIMITS, ...options.limits },
    io: { out: (t) => { text.out += t; }, error: (t) => { text.error += t; } },
  });
  const names = existsSync(recordsDirectory) ? readdirSync(recordsDirectory) : [];
  for (const name of names) expect(name).toBe(`${sha256Hex(readFileSync(path.join(recordsDirectory, name)))}.json`);
  const last = text.error.lastIndexOf('\n{\n');
  const report = text.error.includes('{\n') ? parse(text.error.slice(last === -1 ? text.error.indexOf('{\n') : last)) : {};
  return { code, out: text.out, error: text.error, report, records: names.map((n) => parse(readFileSync(path.join(recordsDirectory, n), 'utf8'))), workspace, runtime };
}

const tree = (directory: string): string[] => readdirSync(directory, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => `${path.relative(directory, path.join(e.parentPath, e.name))} ${sha256Hex(readFileSync(path.join(e.parentPath, e.name)))}`).sort();
/** A temporary directory of its own shows what the wrapper leaves behind; other tests use the common one. */
const temporary = scratch.fresh('temporary');
const scratches = (): string[] => readdirSync(temporary);

let ingested: Outcome;
let ingestRun: string;
beforeAll(async () => {
  requireBuild();
  mkdirSync(temporary);
  for (const name of ['TMPDIR', 'TEMP', 'TMP']) process.env[name] = temporary;
  expect(os.tmpdir()).toBe(temporary);
  ({ runCli } = (await import(pathToFileURL(path.join(ROOT, 'dist', 'application', 'cli.js')).href)) as { runCli: typeof RunCli });
  ingested = await confined(INGEST);
  expect([ingested.code, existsSync(ingested.workspace)], ingested.error).toEqual([0, true]);
  ingestRun = String(parse(ingested.out)['runId']);
});
afterAll(() => { scratch.dispose(); WORLDS.dispose(); });

describe('a chain of confined commands', () => {
  it('gives the frozen outcome and the native digests, and never changes the workspace it reads', async () => {
    const before = tree(ingested.workspace);
    const validated = await confined(['validate', '--workspace', ingested.workspace, '--run', ingestRun, '--spec', path.join(FIXTURE, 'validation-spec.json')]);
    expect(validated.code, JSON.stringify(validated.report)).toBe(0);
    const validateRun = String(parse(validated.out)['runId']);
    const verified = await confined(['verify', '--workspace', validated.workspace, '--run', validateRun]);
    const inspected = await confined(['inspect', '--workspace', verified.workspace, '--run', validateRun, '--verification', String(parse(verified.out)['runId'])], { publishes: false });
    expect([ingested, validated, verified, inspected].map((o) => o.code)).toEqual([0, 0, 0, 0]);
    const expected = expectedOutcomes().t1b;
    expect(parse(inspected.out)).toMatchObject({ engineLabel: expected.engineLabel, verificationStatus: expected.verificationStatus, exposed: expected.exposedAfterVerification });

    const native = scratch.fresh('native');
    const lines: string[] = [];
    const io = { out: (l: string): void => { lines.push(l); }, error: (l: string): void => { lines.push(l); } };
    expect(await runCli([...INGEST, '--workspace', native], io)).toBe(0);
    expect(await runCli(['validate', '--workspace', native, '--run', String(parse(lines[0] ?? '')['runId']), '--spec', path.join(FIXTURE, 'validation-spec.json')], io)).toBe(0);
    expect(lines.map((l) => parse(l)['semanticDigest'])).toEqual([ingested, validated].map((o) => parse(o.out)['semanticDigest']));

    expect(tree(ingested.workspace)).toEqual(before);
    for (const file of before.filter((f) => !f.startsWith('operations'))) expect(tree(verified.workspace)).toContain(file);
    // Each new workspace has the two records of its own command, and none of an earlier one.
    for (const [command, o] of Object.entries({ ingest: ingested, validate: validated, verify: verified })) {
      const records = readdirSync(path.join(o.workspace, 'operations')).sort().map((n) => OperationRecord.parse(parse(readFileSync(path.join(o.workspace, 'operations', n), 'utf8'))));
      expect(records.map((r) => [r.command, r.state]).sort()).toEqual([[command, 'ended'], [command, 'started']]);
    }
  });

  it('keeps the run of a verification that failed, and its exit code', async () => {
    const validated = await confined(['validate', '--workspace', ingested.workspace, '--run', ingestRun, '--spec', path.join(FIXTURE, 'validation-spec.json')]);
    const verify = ['verify', '--workspace', validated.workspace, '--run', String(parse(validated.out)['runId'])];
    const failed = await confined(verify, { behaviour: async (s) => ({ ...(await product(s)), code: 76 }) });
    expect([failed.code, failed.report['workspace']]).toEqual([76, failed.workspace]);
    expect(failed.records).toEqual([expect.objectContaining({ ending: 'exited', exitCode: 76, outputs: expect.objectContaining({ run: parse(failed.out)['runId'] }) as unknown })]);
    expect(existsSync(path.join(failed.workspace, 'runs', `${String(parse(failed.out)['runId'])}.json`))).toBe(true);
    // The code without a published run is no result.
    expect((await confined(verify, { behaviour: () => Promise.resolve({ code: 76 }) })).code).toBe(75);
  });

  it('records the run without a path of the host', () => {
    expect(ingested.records).toHaveLength(1);
    const [record = {}] = ingested.records;
    expect(record).toMatchObject({ schema: 'stratovigil.confinement-record/v0.2', comparison: 'conforms', ending: 'exited', exitCode: 0, containerRemoved: true, outputs: { run: ingestRun }, image: { id: IMAGE, distribution: DISTRIBUTION, contentSha256: '4'.repeat(64) }, profile: { command: 'ingest', limits: DEFAULT_LIMITS } });
    expect((record['inputs'] as Json[]).map((i) => i['role'])).toEqual(['fixture', 'config', 'candidates']);
    for (const word of [scratch.dir, 'stratovigil-confined-', ROOT]) expect(JSON.stringify(record)).not.toContain(word);
  });

  it('records what the process reported about itself, prints it nowhere, and lets it decide nothing', async () => {
    expect(ingested.records[0]).toMatchObject({ resources: null, host: { cpus: expect.any(Number) as unknown } });
    const line = 'stratovigil.resources/v0.1 {"userMicros":5,"systemMicros":6,"maxRssBytes":7}\n';
    const ending = (last: string, code?: number): Promise<Outcome> => confined(INGEST, { behaviour: async (s) => { const r = await product(s); return { ...r, code: code ?? r.code, stderr: `${r.stderr}said\n${last}` }; } });
    const [with_, wrong, failed] = [await ending(line), await ending(line.replace('5', '-5')), await ending(line, 65)];
    expect([with_.code, wrong.code, failed.code]).toEqual([0, 0, 65]);
    expect([with_, wrong, failed].map((o) => o.records[0]?.['resources'])).toEqual([{ source: 'reported by the process', userMicros: 5, systemMicros: 6, maxRssBytes: 7 }, null, { source: 'reported by the process', userMicros: 5, systemMicros: 6, maxRssBytes: 7 }]);
    for (const o of [with_, wrong, failed]) {
      expect(o.error).toContain('said\n');
      expect(o.error).not.toContain('stratovigil.resources');
    }
  });

  it('prints the evidence review, which writes nothing', async () => {
    const review = path.join(ROOT, 'test', 'fixtures', 'iam-group', 'review-a');
    const outcome = await confined(['access-review', '--fixture', review, '--config', `${review}.config.json`], { publishes: false });
    expect(outcome.code).toBe(0);
    expect(outcome.records[0]).toMatchObject({ outputs: null });
    expect([...((outcome.runtime.container?.['Mounts'] ?? []) as Json[])].map((m) => m['Destination'])).toEqual(['/in']);
  });
});

describe('a workspace that is given', () => {
  const REQUEST = {
    schema: 'stratovigil.request-spec/v0.1', requestId: 'req-1', principalArn: 'arn:aws:iam::111111111111:role/t1-caller', action: 'sts:AssumeRole', resourceArn: 'arn:aws:iam::111111111111:role/t1-target', resourceAccountId: '111111111111',
    sessionPolicy: { state: 'unknown' }, network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' }, declaredContext: [],
  };
  const file = (name: string, text: string): string => {
    const at = scratch.fresh(name);
    writeFileSync(at, text);
    return at;
  };
  const SPEC = path.join(FIXTURE, 'validation-spec.json');
  const argvOf = (o: Outcome): string[] => ((o.runtime.container?.['Args'] ?? []) as string[]).slice(1);
  let validated: Outcome;
  let view: string[];
  let asked: string[];
  beforeAll(async () => {
    validated = await confined(['validate', '--workspace', ingested.workspace, '--run', ingestRun, '--spec', SPEC]);
    expect(validated.code, JSON.stringify(validated.report)).toBe(0);
    view = ['--workspace', validated.workspace, '--run', String(parse(validated.out)['runId'])];
    asked = ['--workspace', ingested.workspace, '--run', ingestRun, '--request', file('request.json', JSON.stringify(REQUEST))];
  });

  it('is a base the run cannot write, and what the run writes is apart', () => {
    expect(argvOf(validated)).toEqual(['validate', '--base', '/in/workspace', '--into', '/workspace', '--run', ingestRun, '--spec', '/in/spec/validation-spec.json']);
    const mounts = (validated.runtime.container?.['Mounts'] ?? []) as Json[];
    expect(mounts.map((m) => [m['Destination'], m['RW']])).toEqual([['/in', false], ['/workspace', true]]);
  });

  it('is not counted as output of the run', async () => {
    const [record = {}] = validated.records;
    const outputs = record['outputs'] as { files: number; bytes: number };
    const [before, after] = [tree(ingested.workspace), tree(validated.workspace)];
    expect(outputs.files).toBe(after.filter((f) => !before.includes(f)).length);
    // Room for what is added is enough, although the new workspace holds more.
    const outcome = await confined(['validate', '--workspace', ingested.workspace, '--run', ingestRun, '--spec', SPEC], { limits: { outputFiles: outputs.files } });
    expect(outcome.code).toBe(0);
    expect((await confined(['validate', '--workspace', ingested.workspace, '--run', ingestRun, '--spec', SPEC], { limits: { outputFiles: outputs.files - 1 } })).report).toMatchObject({ ending: 'output-limit' });
  });

  it('stays complete in the new workspace when the run writes a file of it again', async () => {
    const outcome = await confined(['validate', '--workspace', ingested.workspace, '--run', ingestRun, '--spec', SPEC], {
      behaviour: async (s) => {
        const done = await product(s);
        cpSync(path.join(s.mounts.get('/in') ?? '', 'workspace', 'objects'), path.join(s.mounts.get('/workspace') ?? '', 'objects'), { recursive: true, force: true });
        return done;
      },
    });
    expect(outcome.code).toBe(0);
    expect((outcome.records[0]?.['outputs'] as Json)['files']).toBe((validated.records[0]?.['outputs'] as Json)['files']);
  });

  it.each(['json', 'html'])('gives a report as %s in one new file, as the native command does', async (format) => {
    const [native, output] = [scratch.fresh(`native.${format}`), scratch.fresh(`report.${format}`)];
    expect(await runCli(['report', ...view, '--format', format, '--output', native], { out: () => undefined, error: () => undefined })).toBe(0);
    const outcome = await confined(['report', ...view, '--format', format, '--output', output], { publishes: false });
    expect([outcome.code, outcome.report['file'], outcome.report['workspace']]).toEqual([0, output, null]);
    const bytes = readFileSync(output);
    expect(bytes.equals(readFileSync(native))).toBe(true);
    expect(outcome.records).toEqual([expect.objectContaining({ ending: 'exited', outputs: { file: sha256Hex(bytes), bytes: bytes.byteLength } })]);
    expect(argvOf(outcome)).toEqual(expect.arrayContaining(['--output', '/workspace/output']));
    expect(JSON.stringify(outcome.records)).not.toContain(scratch.dir);
  });

  it.each<[string, (directory: string) => void]>([
    ['nothing', (w) => { rmSync(path.join(w, 'output')); }],
    ['one more file', (w) => { writeFileSync(path.join(w, 'more'), 'x'); }],
    ['a file with another name', (w) => { cpSync(path.join(w, 'output'), path.join(w, 'other')); rmSync(path.join(w, 'output')); }],
    ['a link', (w) => { rmSync(path.join(w, 'output')); symlinkSync('/etc/passwd', path.join(w, 'output')); }],
  ])('gives no report when the run leaves %s', async (_name, spoil) => {
    const output = scratch.fresh('report.json');
    const outcome = await confined(['report', ...view, '--format', 'json', '--output', output], { publishes: false, behaviour: async (s) => { const done = await product(s); spoil(s.mounts.get('/workspace') ?? ''); return done; } });
    expect([outcome.code, outcome.out, existsSync(output)]).toEqual([75, '', false]);
    expect(outcome.records).toEqual([expect.objectContaining({ ending: 'unusable-output', outputs: null })]);
  });

  it('keeps no file of a report that failed or was stopped', async () => {
    const output = scratch.fresh('report.json');
    const failing = async (code: number): Promise<Outcome> => confined(['report', ...view, '--format', 'json', '--output', output], { publishes: false, behaviour: async (s) => ({ ...(await product(s)), code }) });
    expect([(await failing(74)).code, (await failing(137)).code, existsSync(output)]).toEqual([74, 75, false]);
  });

  it('writes a report only to a new file in a directory outside the inputs', async () => {
    const existing = file('existing', 'kept');
    const link = scratch.fresh('link');
    symlinkSync(scratch.fresh('nowhere'), link);
    for (const output of [existing, link, path.join(scratch.fresh('missing'), 'r.json'), path.join(existing, 'r.json'), path.join(validated.workspace, 'r.json')]) {
      const outcome = await confined(['report', ...view, '--format', 'json', '--output', output], { publishes: false });
      expect([outcome.code, outcome.runtime.steps, outcome.records], output).toEqual([65, [], []]);
    }
    expect(readFileSync(existing, 'utf8')).toBe('kept');
  });

  it('gives a report that only its owner can read, also when the name ends with a slash', async () => {
    const output = scratch.fresh('report.json');
    const outcome = await confined(['report', ...view, '--format', 'json', '--output', `${output}${path.sep}`], { publishes: false });
    expect([outcome.code, outcome.report['file']]).toEqual([0, output]);
    if (process.platform !== 'win32') expect(statSync(output).mode & 0o777).toBe(0o600);
    expect((outcome.records[0]?.['outputs'] as Json)['file']).toBe(sha256Hex(readFileSync(output)));
  });

  it('says that a report could not be written, in the record too', async () => {
    const directory = scratch.fresh('gone');
    mkdirSync(directory);
    const outcome = await confined(['report', ...view, '--format', 'json', '--output', path.join(directory, 'r.json')], { publishes: false, behaviour: async (s) => { const done = await product(s); rmSync(directory, { recursive: true }); return done; } });
    expect([outcome.code, outcome.out, outcome.report['ending'], existsSync(directory)]).toEqual([74, '', 'not-written', false]);
    expect(outcome.records).toEqual([expect.objectContaining({ ending: 'not-written', exitCode: 0, outputs: null })]);
  });

  it('says that a new workspace found its place taken, and leaves what is there', async () => {
    const workspace = scratch.fresh('workspace');
    const outcome = await confined(INGEST, { workspace, behaviour: async (s) => { const done = await product(s); mkdirSync(workspace); writeFileSync(path.join(workspace, 'theirs'), 'x'); return done; } });
    expect([outcome.code, outcome.out, readdirSync(workspace)]).toEqual([74, '', ['theirs']]);
    expect(outcome.records).toEqual([expect.objectContaining({ ending: 'not-written', outputs: null })]);
    expect(readdirSync(path.dirname(workspace)).filter((n) => n.includes('.incomplete-'))).toEqual([]);
  });

  it.each(['a report', 'a workspace'])('removes %s that has no record', async (what) => {
    const [records, workspace, output] = [scratch.fresh('records'), scratch.fresh('workspace'), scratch.fresh('report.json')];
    let recorded = true;
    const behaviour: FakeRuntime['behaviour'] = async (s) => { const done = await product(s); rmSync(records, { recursive: true }); writeFileSync(records, ''); recorded = false; return done; };
    const args = what === 'a report' ? ['report', ...view, '--format', 'json', '--output', output] : INGEST;
    const io = { text: '' };
    const code = await runConfined(['--image', imageFile(), '--records', records, ...(what === 'a report' ? [] : ['--new-workspace', workspace]), ...args], { runtime: Object.assign(new FakeRuntime(), { behaviour }), distribution: DISTRIBUTION, limits: DEFAULT_LIMITS, io: { out: (t) => { io.text += t; }, error: () => undefined } });
    expect([code, io.text, recorded, existsSync(output), existsSync(workspace)]).toEqual([74, '', false, false, false]);
  });

  it('leaves no part of a file that could not be written', async () => {
    const at = scratch.fresh('part');
    await expect(writeNew(at, 1 as unknown as Uint8Array)).rejects.toBeInstanceOf(WriteError);
    expect(existsSync(at)).toBe(false);
    writeFileSync(at, 'kept');
    await expect(writeNew(at, new Uint8Array(1))).rejects.toBeInstanceOf(WriteError);
    expect(readFileSync(at, 'utf8')).toBe('kept');
  });

  it('is stopped while it writes a report past the bound', async () => {
    const outcome = await confined(['report', ...view, '--format', 'json', '--output', scratch.fresh('report.json')], { publishes: false, limits: { outputBytes: 10, wallMs: 5000 }, behaviour: async (s) => { await product(s); return new Promise(() => undefined); } });
    expect([outcome.code, outcome.report['ending']]).toEqual([75, 'output-limit']);
  });

  it('says nothing of bases beside a workspace that is complete', async () => {
    expect(validated.out).not.toContain('completeWith');
    const text = JSON.stringify({ result: 'x', completeWith: 'the bases it was made over' }, null, 2);
    const outcome = await confined(['validate', '--workspace', ingested.workspace, '--run', ingestRun, '--spec', SPEC], { behaviour: async (s) => ({ ...(await product(s)), stdout: `${text}\n` }) });
    expect(outcome.out).toBe('{\n  "result": "x"\n}\n');
  });

  it.each<[string, 'in' | 'workspace', string]>([
    ['the copy of it was changed', 'in', 'the copy of the workspace has'],
    ['the run left a file of its name with other content', 'workspace', 'the run left'],
  ])('is not put together when %s', async (_name, where, message) => {
    const outcome = await confined(['validate', '--workspace', ingested.workspace, '--run', ingestRun, '--spec', SPEC], {
      behaviour: async (s) => {
        const done = await product(s);
        const [given = ''] = readdirSync(path.join(s.mounts.get('/in') ?? '', 'workspace', 'runs'));
        const file = path.join(...(where === 'in' ? [s.mounts.get('/in') ?? '', 'workspace'] : [s.mounts.get('/workspace') ?? '']), 'runs', given);
        rmSync(file, { force: true });
        writeFileSync(file, '{}');
        return done;
      },
    });
    expect([outcome.code, outcome.report['ending'], existsSync(outcome.workspace)]).toEqual([75, 'unusable-output', false]);
    expect(outcome.report['message']).toMatch(new RegExp(`^${message} runs/.* with other content`, 'u'));
  });

  it('explains a result, classifies a request and checks the claim, writing nothing', async () => {
    const same = async (args: readonly string[]): Promise<Outcome> => {
      const lines: string[] = [];
      const code = await runCli(args, { out: (l) => { lines.push(l); }, error: (l) => { lines.push(l); } });
      const outcome = await confined(args, { publishes: false });
      expect([outcome.code, outcome.out]).toEqual([code, `${lines.join('\n')}\n`]);
      expect(code).toBe(0);
      expect(outcome.records).toEqual([expect.objectContaining({ outputs: null })]);
      expect(((outcome.runtime.container?.['Mounts'] ?? []) as Json[]).map((m) => m['Destination'])).toEqual(['/in']);
      return outcome;
    };
    await same(['explain', ...view]);
    await same(['explain', ...view, '--step', '1']);
    await same(['classify', ...asked]);
    const claim = await same(['classify', ...asked, '--output', 'claim']);
    await same(['verify-classification', ...asked, '--classification', file('claim.json', claim.out)]);
  });

  it('imports exposure, and repeats it in a report as the native commands do', async () => {
    const evidence = { schema: 'stratovigil.exposure-evidence/v0.1', evidenceId: 'e-1', origin: 'synthetic', source: { tool: 'some-scanner', toolVersion: '1', method: 'manual' }, claims: [{ claimId: 'c-1', resourceArn: 'arn:aws:s3:::other', claim: 'exposed', observedAt: 'unknown' }] };
    const imported = await confined(['import-exposure', '--workspace', validated.workspace, '--run', ingestRun, '--exposure', file('exposure.json', JSON.stringify(evidence))]);
    expect(imported.code, JSON.stringify(imported.report)).toBe(0);
    const shown = ['--workspace', imported.workspace, ...view.slice(2, 4), '--exposure', String(parse(imported.out)['runId'])];
    const [native, output] = [scratch.fresh('native.json'), scratch.fresh('report.json')];
    expect(await runCli(['report', ...shown, '--format', 'json', '--output', native], { out: () => undefined, error: () => undefined })).toBe(0);
    expect((await confined(['report', ...shown, '--format', 'json', '--output', output], { publishes: false })).code).toBe(0);
    expect(readFileSync(output).equals(readFileSync(native))).toBe(true);
    expect(readFileSync(output, 'utf8')).toContain('not-validated-by-stratovigil');
    const explained = await confined(['explain', ...shown], { publishes: false });
    expect([explained.code, explained.out.includes('"some-scanner", version "1"')]).toEqual([0, true]);
    // No other command has the flag, and a run that must be another kind is refused.
    const inspected = await confined(['inspect', ...shown], { publishes: false });
    expect([inspected.code, inspected.records]).toEqual([64, []]);
    expect((await confined(['verify', '--workspace', imported.workspace, '--run', String(parse(imported.out)['runId'])])).code).toBe(65);
  });

  it('publishes a classification, which is verified as any other run', async () => {
    const classified = await confined(['classify', ...asked, '--output', 'run']);
    expect(classified.code, JSON.stringify(classified.report)).toBe(0);
    const verified = await confined(['verify', '--workspace', classified.workspace, '--run', String(parse(classified.out)['runId'])]);
    expect(verified.code, JSON.stringify(verified.report)).toBe(0);
    expect([verified.code, parse(verified.out)['verificationStatus']]).toEqual([0, 'VERIFIED']);
  });

  it('publishes a declared path, which is verified as any other run', async () => {
    const { at, request, groups } = await groupRun();
    const asks = parse(readFileSync(request, 'utf8')) as typeof REQUEST;
    const [from, to] = [asks.principalArn, asks.resourceArn].map((arn) => ({ kind: 'principal', arn }));
    const spec = {
      schema: PATH_SPEC_SCHEMA,
      historyId: 'h-1',
      candidate: {
        candidateId: 'declared-1',
        initialState: { foothold: from, capabilities: [LONG_TERM_CAPABILITY], abstractState: [] },
        goal: { kind: 'action-on-resource', action: 'sts:AssumeRole', resource: to },
        transitions: [{ step: 1, family: 'assume-role', actor: from, target: to, parameters: [{ name: 'RoleSessionName', value: 'session-s1' }] }],
        controlledParameters: [],
        assumptions: [{ assumptionId: 'no-endpoint', statement: 'nothing else is on the network' }],
        domain: { accountIds: [asks.resourceAccountId], regions: [], services: ['sts'] },
        bounds: { maxSteps: 4, maxBranches: 1, maxEvaluations: 8 },
      },
      start: asks.principalArn,
      steps: [{ kind: 'assume-role', stepId: 's1', roleArn: asks.resourceArn, sessionName: 'session-s1', sourceIdentity: null, sessionTags: [], transitiveTagKeys: [], sessionPolicy: false }],
      requests: [{ stepId: 's1', spec: asks, domains: [] }],
    };
    const args = ['classify-path', '--workspace', at.workspace, '--run', at.run, '--path', file('path.json', JSON.stringify(spec)), '--group-fixture', groups.fixture, '--group-config', groups.config];
    const classified = await confined(args);
    expect(classified.code, JSON.stringify(classified.report) + classified.error).toBe(0);
    const verified = await confined(['verify', '--workspace', classified.workspace, '--run', String(parse(classified.out)['runId'])]);
    expect(verified.code, JSON.stringify(verified.report)).toBe(0);
    expect(parse(verified.out)['verificationStatus']).toBe('VERIFIED');
    // The baseline over the same inputs is one new file, the one of a native run.
    const [mine, theirs] = [scratch.fresh('baseline.json'), scratch.fresh('baseline.json')];
    const measured = await confined(['baseline', ...args.slice(1), '--output', mine], { publishes: false });
    expect(measured.code, JSON.stringify(measured.report) + measured.error).toBe(0);
    expect((measured.records[0]?.['outputs'] as Json)['file']).toBe(sha256Hex(readFileSync(mine)));
    expect(await runCli(['baseline', ...args.slice(1), '--output', theirs], { out: () => undefined, error: () => undefined })).toBe(0);
    expect(readFileSync(mine).equals(readFileSync(theirs))).toBe(true);
    // Last, because the native command writes into the workspace it is given.
    const lines: string[] = [];
    expect(await runCli(args, { out: (l) => { lines.push(l); }, error: (l) => { lines.push(l); } })).toBe(0);
    expect(parse(classified.out)['semanticDigest']).toBe(parse(lines.join('\n'))['semanticDigest']);
  });

  it('gives the inputs of a declared path to the run', async () => {
    const groups = path.join(ROOT, 'test', 'fixtures', 'iam-group', 'review-a');
    const outcome = await confined(['classify-path', '--workspace', ingested.workspace, '--run', ingestRun, '--path', file('path.json', '{}'), '--group-fixture', groups, '--group-config', `${groups}.config.json`]);
    expect(outcome.code).toBe(65);
    expect((outcome.records[0]?.['inputs'] as Json[]).map((i) => i['role'])).toEqual(['workspace', 'path', 'group-fixture', 'group-config']);
    expect(argvOf(outcome)).toEqual(['classify-path', '--base', '/in/workspace', '--into', '/workspace', '--run', ingestRun, '--path', expect.stringMatching(/^\/in\/path\//), '--group-fixture', '/in/group-fixture', '--group-config', '/in/group-config/review-a.config.json']);
    expect(existsSync(outcome.workspace)).toBe(false);
  });
});

describe('a run that gives no result', () => {
  const nothing = (outcome: Outcome): void => {
    expect(outcome.out).toBe('');
    expect(existsSync(outcome.workspace)).toBe(false);
    expect(readdirSync(path.dirname(outcome.workspace)).filter((n) => n.includes('.incomplete-'))).toEqual([]);
    expect(scratches()).toEqual([]);
  };

  it('is refused with a record when the profile is not applied', async () => {
    const runtime = new FakeRuntime();
    runtime.alter = (c) => { (c['HostConfig'] as Json)['NetworkMode'] = 'bridge'; };
    const outcome = await confined(INGEST, { runtime });
    expect(outcome.code).toBe(69);
    expect(outcome.records).toEqual([expect.objectContaining({ schema: 'stratovigil.confinement-refusal/v0.1', reasons: ['HostConfig.NetworkMode is "bridge"'] })]);
    expect(runtime.steps).not.toContain('start');
    nothing(outcome);
  });

  it('has a record of its own when two runs are refused, or lost, in the same millisecond', async () => {
    const [refused, lost] = [scratch.fresh('records'), scratch.fresh('records')];
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-01-01T00:00:00Z') });
    try {
      const altered = (): FakeRuntime => Object.assign(new FakeRuntime(), { alter: (c: Json) => { (c['HostConfig'] as Json)['NetworkMode'] = 'bridge'; } });
      const outcomes = await Promise.all([1, 2].map(() => confined(INGEST, { runtime: altered(), records: refused })));
      expect(outcomes.map((o) => o.code)).toEqual([69, 69]);
      expect(new Set(outcomes.map((o) => o.report['record'])).size).toBe(2);
      const broken = (): FakeRuntime => Object.assign(new FakeRuntime(), { start: () => Promise.reject(new Error('connection lost')) });
      expect((await Promise.all([1, 2].map(() => confined(INGEST, { runtime: broken(), records: lost })))).map((o) => o.code)).toEqual([75, 75]);
    } finally {
      vi.useRealTimers();
    }
    for (const directory of [refused, lost]) {
      const records = readdirSync(directory).map((n) => parse(readFileSync(path.join(directory, n), 'utf8')));
      expect(records).toHaveLength(2);
      expect(new Set(records.map((r) => (r['startedAt'] ?? r['at']) as string)).size).toBe(1);
      expect(records.every((r) => /^[0-9a-f]{32}$/.test(String(r['recordId'])))).toBe(true);
    }
  });

  it.each<[string, Partial<ConfinementLimits>, FakeRuntime['behaviour']]>([
    ['timeout', { wallMs: 50 }, () => new Promise(() => undefined)],
    ['output-limit', { outputBytes: 10 }, product],
    ['output-limit', { outputFiles: 3 }, product],
    ['killed', {}, async (s) => ({ ...(await product(s)), code: 137 })],
  ])('ends as %s with limits %j, also when files were written', async (ending, limits, behaviour) => {
    const outcome = await confined(INGEST, { limits, behaviour });
    expect(outcome.code).toBe(75);
    expect(outcome.report).toMatchObject({ result: 'stopped', ending });
    expect(outcome.records).toEqual([expect.objectContaining({ ending, outputs: null })]);
    nothing(outcome);
  });

  it('names the settings that the engine reports otherwise after the run', async () => {
    const runtime = new FakeRuntime();
    runtime.alterAfter = (c) => { Object.assign(c['HostConfig'] as Json, { Memory: 1 }); };
    const outcome = await confined(INGEST, { runtime });
    expect(outcome.code).toBe(75);
    expect(outcome.report).toMatchObject({ ending: 'killed', message: 'the engine reports other settings after the run: HostConfig.Memory' });
    expect(outcome.records).toEqual([expect.objectContaining({ ending: 'killed', changedSettings: ['HostConfig.Memory'], outputs: null })]);
    nothing(outcome);
  });

  it('keeps the exit code and the message of a command that failed', async () => {
    const outcome = await confined(['validate', '--workspace', ingested.workspace, '--run', 'f'.repeat(64), '--spec', path.join(FIXTURE, 'validation-spec.json')]);
    expect([65, 74]).toContain(outcome.code);
    expect(outcome.records).toEqual([expect.objectContaining({ ending: 'exited', exitCode: outcome.code, outputs: null })]);
    nothing(outcome);
  });

  it('is lost when the engine fails during the run', async () => {
    const runtime = new FakeRuntime();
    runtime.start = () => Promise.reject(new Error('connection lost'));
    const outcome = await confined(INGEST, { runtime });
    expect(outcome.code).toBe(75);
    expect(outcome.report).toMatchObject({ ending: 'lost', record: expect.stringMatching(/[0-9a-f]{64}\.json$/) as string });
    expect(outcome.records).toEqual([expect.objectContaining({ schema: 'stratovigil.confinement-record/v0.2', ending: 'lost', effective: null, outputs: null })]);
    nothing(outcome);
  });

  const objects = (workspace: string): string[] => readdirSync(path.join(workspace, 'objects'), { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => path.join(e.parentPath, e.name));
  it.each<[string, (workspace: string) => void]>([
    ['a file that is not of a workspace', (w) => { writeFileSync(path.join(w, 'notes.txt'), 'x'); }],
    ['a temporary file', (w) => { writeFileSync(path.join(w, 'tmp', 'x.tmp'), 'x'); }],
    ['a link', (w) => { symlinkSync('/etc/passwd', path.join(w, 'runs', `${'a'.repeat(64)}.json`)); }],
    ['a link to a file with the right content', (w) => { const [file = ''] = objects(w); const elsewhere = scratch.fresh('elsewhere'); cpSync(file, elsewhere); rmSync(file, { force: true }); symlinkSync(elsewhere, file); }],
    ['an object with other content', (w) => { const [file = ''] = objects(w); chmodSync(file, 0o644); writeFileSync(file, 'x'); }],
    ['a record of an operation that is none', (w) => { writeFileSync(path.join(w, 'operations', `20261201000000000-${'a'.repeat(32)}.started.json`), '{}'); }],
    ['a record under the name of another', (w) => { const [name = ''] = readdirSync(path.join(w, 'operations')); writeFileSync(path.join(w, 'operations', name.replace(/-[0-9a-f]{32}/u, `-${'a'.repeat(32)}`)), readFileSync(path.join(w, 'operations', name))); }],
    ['the record of an end as that of a start', (w) => { const name = readdirSync(path.join(w, 'operations')).find((n) => n.includes('ended')) ?? ''; const file = path.join(w, 'operations', name.replace('ended', 'started')); rmSync(file); writeFileSync(file, readFileSync(path.join(w, 'operations', name))); }],
    ['another file among the records', (w) => { writeFileSync(path.join(w, 'operations', 'notes.json'), '{}'); }],
    ['a manifest that is none', (w) => { const bytes = '{}'; writeFileSync(path.join(w, 'runs', `${sha256Hex(new TextEncoder().encode(bytes))}.json`), bytes); }],
  ])('is unusable when it leaves %s', async (_name, spoil) => {
    const outcome = await confined(INGEST, { behaviour: async (s) => { const done = await product(s); spoil(s.mounts.get('/workspace') ?? ''); return done; } });
    expect(outcome.code).toBe(75);
    expect(outcome.records).toEqual([expect.objectContaining({ ending: 'unusable-output', outputs: null })]);
    nothing(outcome);
  });

  it('is unusable when it publishes two intact runs', async () => {
    const outcome = await confined(INGEST, { behaviour: async (s) => { await product(s); return product(s); } });
    expect(outcome.report['message']).toContain('published 2 manifests');
    nothing(outcome);
  });

  it('is unusable when it publishes nothing, or the manifest of another command', async () => {
    const verify = ['verify', '--workspace', ingested.workspace, '--run', ingestRun];
    expect((await confined(verify, { behaviour: () => Promise.resolve({ code: 0 }) })).code).toBe(75);
    const other = await confined(verify, { behaviour: async (s) => product({ ...s, argv: [s.argv[0] ?? '', ...INGEST, '--workspace', '/workspace'] }) });
    expect(other.report['message']).toContain('did not publish a manifest of verify');
    nothing(other);
    const spec = path.join(FIXTURE, 'validation-spec.json');
    const declared = await confined(['classify-path', '--workspace', ingested.workspace, '--run', ingestRun, '--path', spec], {
      behaviour: async (s) => product({ ...s, argv: [s.argv[0] ?? '', 'validate', '--base', '/in/workspace', '--into', '/workspace', '--run', ingestRun, '--spec', '/in/path/validation-spec.json'] }),
    });
    expect(declared.report['message']).toContain('did not publish a manifest of classify-path');
    nothing(declared);
  });

  it.each(['given', 'written'])('is unusable when a file it was %s is missing', async (which) => {
    const outcome = await confined(['validate', '--workspace', ingested.workspace, '--run', ingestRun, '--spec', path.join(FIXTURE, 'validation-spec.json')], {
      behaviour: async (s) => {
        const done = await product(s);
        const files = objects(which === 'given' ? path.join(s.mounts.get('/in') ?? '', 'workspace') : (s.mounts.get('/workspace') ?? ''));
        if (files.length === 0) throw new Error('nothing to remove');
        for (const file of files) rmSync(file);
        return done;
      },
    });
    expect(outcome.report).toMatchObject({ ending: 'unusable-output' });
    nothing(outcome);
  });
});

describe('inputs that are not given to a run', () => {
  const fixtureWith = (change: (directory: string) => void): string[] => {
    const directory = scratch.fresh('fixture');
    mkdirSync(directory);
    writeFileSync(path.join(directory, 'bundle.json'), '{}');
    change(directory);
    return ['ingest', '--fixture', directory, '--config', path.join(FIXTURE, 'ingest-config.json')];
  };
  const CONFIG = path.join(FIXTURE, 'ingest-config.json');
  /** A fixture at `name` below a new directory, with one more in `in`. */
  const placed = (name: string): string => {
    const directory = path.join(scratch.fresh('place'), name);
    mkdirSync(path.join(directory, 'in'), { recursive: true });
    for (const d of [directory, path.join(directory, 'in')]) writeFileSync(path.join(d, 'bundle.json'), '{}');
    return directory;
  };
  const refused = async (args: readonly string[], options: Parameters<typeof confined>[1] = {}): Promise<void> => {
    const outcome = await confined(args, options);
    expect(outcome.code).toBe(65);
    expect(outcome.runtime.steps).toEqual([]);
    expect(outcome.records).toEqual([]);
    expect(existsSync(outcome.workspace)).toBe(false);
  };

  it.each<[string, () => string[]]>([
    ['a link in a directory', () => fixtureWith((d) => { symlinkSync('/etc/passwd', path.join(d, 'policy.json')); })],
    ['a repository', () => fixtureWith((d) => { mkdirSync(path.join(d, '.git')); })],
    ['labels', () => fixtureWith((d) => { mkdirSync(path.join(d, 'x')); writeFileSync(path.join(d, 'x', 't2.labels.json'), '{}'); })],
    ['the root of the computer', () => ['ingest', '--fixture', path.parse(ROOT).root, '--config', path.join(FIXTURE, 'ingest-config.json')]],
    ['the source tree', () => ['ingest', '--fixture', ROOT, '--config', path.join(FIXTURE, 'ingest-config.json')]],
    ['a file named labels.json', () => fixtureWith((d) => { writeFileSync(path.join(d, 'labels.json'), '{}'); })],
    ['a directory named holdout', () => ['ingest', '--fixture', placed('holdout'), '--config', CONFIG]],
    ['a directory below one named Holdout', () => ['ingest', '--fixture', placed('Holdout/a/b'), '--config', CONFIG]],
    ['a repository itself', () => ['ingest', '--fixture', placed('.git'), '--config', CONFIG]],
    ...['holdout.json', 'holdout-v1.json', 'my-holdout.json', 'Holdout_2026'].map((name): [string, () => string[]] => [`a file named ${name}`, () => fixtureWith((d) => { writeFileSync(path.join(d, name), '{}'); })]),
    ['a directory below holdout-2026', () => ['ingest', '--fixture', placed('holdout-2026/a'), '--config', CONFIG]],
    ['a link to a directory below holdout', () => { const link = scratch.fresh('link'); symlinkSync(placed('holdout/x'), link); return ['ingest', '--fixture', path.join(link, 'in'), '--config', CONFIG]; }],
    ['a link named holdout to an ordinary directory', () => { const at = placed('plain'); const link = path.join(path.dirname(at), 'holdout'); symlinkSync(at, link); return ['ingest', '--fixture', path.join(link, 'in'), '--config', CONFIG]; }],
    ['a file below holdout', () => ['ingest', '--fixture', FIXTURE, '--config', path.join(placed('holdout'), 'bundle.json')]],
    ['a workspace below holdout', () => { const at = path.join(placed('holdout'), 'w'); cpSync(ingested.workspace, at, { recursive: true }); return ['verify', '--workspace', at, '--run', ingestRun]; }],
    ['a missing file', () => ['ingest', '--fixture', FIXTURE, '--config', path.join(FIXTURE, 'none.json')]],
    ['a directory in place of a file', () => ['ingest', '--fixture', FIXTURE, '--config', FIXTURE]],
    ['a directory that is not a workspace', () => ['verify', '--workspace', FIXTURE, '--run', ingestRun]],
  ])('refuses %s', async (_name, args) => {
    await refused(args());
  });

  it('refuses a home directory, and one above it, whatever they hold', async () => {
    const above = scratch.fresh('above');
    const home = path.join(above, 'home');
    mkdirSync(home, { recursive: true });
    const before = { HOME: process.env['HOME'], USERPROFILE: process.env['USERPROFILE'] };
    Object.assign(process.env, { HOME: home, USERPROFILE: home });
    try {
      for (const directory of [home, above]) await refused(['ingest', '--fixture', directory, '--config', path.join(FIXTURE, 'ingest-config.json')]);
    } finally {
      for (const [name, value] of Object.entries(before)) {
        if (value === undefined) Reflect.deleteProperty(process.env, name);
        else process.env[name] = value;
      }
    }
  });

  it('refuses a workspace with an altered object', async () => {
    const copy = scratch.fresh('altered');
    cpSync(ingested.workspace, copy, { recursive: true });
    writeFileSync(path.join(copy, 'runs', `${ingestRun}.json`), '{}');
    await refused(['verify', '--workspace', copy, '--run', ingestRun]);
  });

  it('puts nothing into a directory it reads, and no record into the new workspace', async () => {
    const before = tree(ingested.workspace);
    const link = scratch.fresh('link-to-workspace');
    symlinkSync(ingested.workspace, link);
    const verify = ['verify', '--workspace', ingested.workspace, '--run', ingestRun];
    for (const at of [ingested.workspace, link]) {
      await refused(verify, { records: path.join(at, 'records') });
      await refused(verify, { workspace: path.join(at, 'new', 'one') });
    }
    const workspace = scratch.fresh('both');
    await refused(INGEST, { workspace, records: path.join(workspace, 'records') });
    await refused(['ingest', '--fixture', FIXTURE, '--config', path.join(FIXTURE, 'ingest-config.json')], { records: path.join(FIXTURE, 'records') });
    expect(tree(ingested.workspace)).toEqual(before);
  });

  it('takes an image only from the description its build wrote', async () => {
    for (const image of [IMAGE, scratch.fresh('none'), imageFile({ contentSha256: undefined }), imageFile({ image: 1 }), imageFile({ contentSha256: 'x' })]) await refused(INGEST, { image });
    const other = await confined(INGEST, { image: imageFile({ distribution: '5'.repeat(64) }) });
    expect(other.code).toBe(69);
    expect(other.runtime.steps).toEqual([]);
    // An image made from the right one has its label and another id.
    const derived = new FakeRuntime();
    derived.image = { ...derived.image, Id: `sha256:${'6'.repeat(64)}` };
    expect((await confined(INGEST, { runtime: derived })).code).toBe(69);
  });

  it('refuses the source tree by its place, not by what is in it', async () => {
    const outcome = await confined(['ingest', '--fixture', ROOT, '--config', path.join(FIXTURE, 'ingest-config.json')]);
    expect(outcome.report['message']).toContain('holds more than the input of a run');
  });

  it('refuses a temporary directory that cannot be mounted', async () => {
    const odd = path.join(scratch.fresh('odd'), 'a,b');
    mkdirSync(odd, { recursive: true });
    const names = ['TMPDIR', 'TEMP', 'TMP'];
    for (const name of names) process.env[name] = odd;
    try {
      const outcome = await confined(INGEST);
      expect([outcome.code, outcome.report['message'], outcome.runtime.steps]).toEqual([65, 'the path of the temporary directory cannot be mounted', []]);
      expect(readdirSync(odd)).toEqual([]);
    } finally {
      for (const name of names) process.env[name] = temporary;
    }
  });

  it('does not write over an existing directory or into the source tree', async () => {
    const existing = scratch.fresh('existing');
    mkdirSync(existing);
    expect((await confined(INGEST, { workspace: existing })).code).toBe(65);
    expect(readdirSync(existing)).toEqual([]);
    expect((await confined(INGEST, { workspace: path.join(ROOT, 'src', 'new') })).code).toBe(65);
  });
});

describe('the measure of a workspace', () => {
  const wide = { files: 10, bytes: 1000 };

  it('counts what the disk lost, also when no file shows it', async () => {
    const directory = scratch.fresh('measured');
    mkdirSync(directory);
    expect(await (await watchWorkspace(directory, wide, 1e15))()).toBeNull();
    // As if the disk had lost more than the bound and the margin.
    expect(await (await watchWorkspace(directory, wide, -1e15))()).toBe('disk-space');
    writeFileSync(path.join(directory, 'x'), 'x'.repeat(1001));
    expect(await (await watchWorkspace(directory, wide, 1e15))()).toBe('output-limit');
    // What is in the workspace is the first thing to say.
    expect(await (await watchWorkspace(directory, wide, -1e15))()).toBe('output-limit');
  });

  it.each<[string, readonly number[], readonly boolean[]]>([
    ['the bound and 256 MiB, and no more', [5000, 5000 - 1000 - 256, 5000 - 1000 - 257], [true, false]],
    ['a loss after another program freed space', [5000, 6500, 5300, 5200], [true, true, false]],
    ['a loss once', [5000, 4000, 4000, 4000], [true, true, true]],
    ['temporary files of another program only while they are there', [5000, 4000, 5000, 4000, 5000, 4000], [true, true, true, true, true]],
    ['small losses that add up', [5000, 4600, 4200, 3800, 3700], [true, true, true, false]],
    ['nothing when space is only freed', [5000, 6000, 9000, 9000], [true, true, true]],
  ])('counts %s', async (_name, free, expected) => {
    const directory = scratch.fresh('measured');
    mkdirSync(directory);
    const MiB = 1024 * 1024;
    const values = [...free];
    const within = await watchWorkspace(directory, wide, 1000 * MiB, () => Promise.resolve((values.shift() ?? 0) * MiB));
    for (const answer of expected) expect(await within()).toBe(answer ? null : 'disk-space');
  });

  it('is asked during a run', async () => {
    const outcome = await confined(INGEST, { limits: { outputBytes: 2000, wallMs: 5000 }, behaviour: async (s) => { await product(s); return new Promise(() => undefined); } });
    expect(outcome.report).toMatchObject({ ending: 'output-limit' });
    expect(outcome.runtime.steps).toContain('kill');
  });
});

describe('text for a terminal', () => {
  it('has no character that directs it, and keeps the value of JSON', () => {
    const value = { a: 'è 漢 \u{1f600}\n\t', b: '\u001b[2J\u009b31m\u202e\u2066\u200b\ufeff\u2028\u007f\r', c: '\u{e0001}' };
    const text = JSON.stringify(value, null, 2);
    expect(visible(text)).toMatch(/^[\n\u0020-\u007e\u00e8\u6f22\u{1f600}]*$/u);
    expect(JSON.parse(visible(text))).toEqual(value);
    expect(visible('a\r\nb\u001b')).toBe('a\\u000d\nb\\u001b');
  });
});

describe('the command line', () => {
  it('prints no character that directs a terminal, also in a message', () => {
    const main = path.join(ROOT, 'dist', 'application', 'confinement', 'main.js');
    const { status, stdout, stderr } = spawnSync(process.execPath, [main, '--image', scratch.fresh('no\u009b2J\u202eimage.json'), '--records', scratch.fresh('records'), '--new-workspace', scratch.fresh('new'), ...INGEST], { encoding: 'utf8' });
    expect([status, stdout]).toEqual([65, '']);
    expect(stderr).toContain('no\\u009b2J\\u202eimage.json');
    expect(stderr).not.toMatch(/[\u009b\u202e]/);
  });
});

describe('arguments', () => {
  const run = async (args: readonly string[]): Promise<number> => runConfined(args, { runtime: new FakeRuntime(), distribution: DISTRIBUTION, io: { out: () => undefined, error: () => undefined } });
  const own = ['--image', 'image.json', '--records', 'r'];

  it.each<[string, readonly string[]]>([
    ['nothing', []],
    ['no image', ['--records', 'r', '--new-workspace', 'w', ...INGEST]],
    ['no records', ['--image', IMAGE, '--new-workspace', 'w', ...INGEST]],
    ['no new workspace for a command that publishes', [...own, ...INGEST]],
    ['a new workspace for one that does not', [...own, '--new-workspace', 'w', 'inspect', '--workspace', 'x', '--run', 'a'.repeat(64)]],
    ['a command without a profile', [...own, 'score', '--labels', 'x']],
    ['a property of every object', [...own, 'constructor']],
    ['the workspace to write, as in the native form', [...own, '--new-workspace', 'w', ...INGEST, '--workspace', 'x']],
    ['an unknown option of the wrapper', [...own, '--no-check', 'x', '--new-workspace', 'w', ...INGEST]],
    ['an option twice', [...own, '--image', IMAGE, '--new-workspace', 'w', ...INGEST]],
    ['a run id that is a path', [...own, '--new-workspace', 'w', 'verify', '--workspace', 'x', '--run', '../x']],
    ['a missing argument', [...own, '--new-workspace', 'w', 'verify', '--workspace', 'x']],
    ['a new workspace for a classification that is only printed', [...own, '--new-workspace', 'w', 'classify', '--workspace', 'x', '--run', 'a'.repeat(64), '--request', 'y', '--output', 'claim']],
    ['no new workspace for a classification that is published', [...own, 'classify', '--workspace', 'x', '--run', 'a'.repeat(64), '--request', 'y', '--output', 'run']],
    ['a new workspace for a report', [...own, '--new-workspace', 'w', 'report', '--workspace', 'x', '--run', 'a'.repeat(64), '--format', 'json', '--output', 'z']],
    ['a report without its file', [...own, 'report', '--workspace', 'x', '--run', 'a'.repeat(64), '--format', 'json']],
    ['a declared path without its file', [...own, '--new-workspace', 'w', 'classify-path', '--workspace', 'x', '--run', 'a'.repeat(64)]],
    ['a base, as in the native form', [...own, '--new-workspace', 'w', 'verify', '--base', 'x', '--run', 'a'.repeat(64)]],
    ['an output form with other characters', [...own, 'access-review', '--fixture', 'x', '--config', 'y', '--output', 'a b']],
  ])('refuses %s', async (_name, args) => {
    expect(await run(args)).toBe(64);
  });

  it('explains itself', async () => {
    expect(await run(['--help'])).toBe(0);
  });
});

it('runs as another user than root', () => {
  const user = String((ingested.runtime.container?.['Config'] as Json)['User']);
  expect(user).toMatch(process.getuid?.() === 0 ? /^10001:10001$/ : /^[1-9]\d*:[1-9]\d*$/);
});
