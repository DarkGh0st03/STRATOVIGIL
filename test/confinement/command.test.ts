// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The confined commands with an engine that runs the real product commands in
 * this process, on the directories the container would see.
 */
import { spawnSync } from 'node:child_process';
import { chmodSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { runCli as RunCli } from '../../src/application/cli.js';
import { runConfined } from '../../src/application/confinement/command.js';
import { DEFAULT_LIMITS, type ConfinementLimits } from '../../src/application/confinement/profile.js';
import { watchWorkspace } from '../../src/application/confinement/staging.js';
import { visible } from '../../src/application/confinement/text.js';
import { OperationRecord } from '../../src/domain/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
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
  return { code, out: text.out, report, records: names.map((n) => parse(readFileSync(path.join(recordsDirectory, n), 'utf8'))), workspace, runtime };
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
  expect(ingested.code, ingested.out).toBe(0);
  ingestRun = String(parse(ingested.out)['runId']);
});
afterAll(() => { scratch.dispose(); });

describe('a chain of confined commands', () => {
  it('gives the frozen outcome and the native digests, and never changes the workspace it reads', async () => {
    const before = tree(ingested.workspace);
    const validated = await confined(['validate', '--workspace', ingested.workspace, '--run', ingestRun, '--spec', path.join(FIXTURE, 'validation-spec.json')]);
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
    expect(record).toMatchObject({ schema: 'stratovigil.confinement-record/v0.1', comparison: 'conforms', ending: 'exited', exitCode: 0, containerRemoved: true, outputs: { run: ingestRun }, image: { id: IMAGE, distribution: DISTRIBUTION, contentSha256: '4'.repeat(64) }, profile: { command: 'ingest', limits: DEFAULT_LIMITS } });
    expect((record['inputs'] as Json[]).map((i) => i['role'])).toEqual(['fixture', 'config', 'candidates']);
    for (const word of [scratch.dir, 'stratovigil-confined-', ROOT]) expect(JSON.stringify(record)).not.toContain(word);
  });

  it('prints the evidence review, which writes nothing', async () => {
    const review = path.join(ROOT, 'test', 'fixtures', 'iam-group', 'review-a');
    const outcome = await confined(['access-review', '--fixture', review, '--config', `${review}.config.json`], { publishes: false });
    expect(outcome.code).toBe(0);
    expect(outcome.records[0]).toMatchObject({ outputs: null });
    expect([...((outcome.runtime.container?.['Mounts'] ?? []) as Json[])].map((m) => m['Destination'])).toEqual(['/in']);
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
    expect(outcome.records).toEqual([expect.objectContaining({ schema: 'stratovigil.confinement-record/v0.1', ending: 'lost', effective: null, outputs: null })]);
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
  });

  it.each(['given', 'written'])('is unusable when a file it was %s is missing', async (which) => {
    const given = new Set(tree(ingested.workspace).map((line) => line.split(' ')[1]));
    const outcome = await confined(['validate', '--workspace', ingested.workspace, '--run', ingestRun, '--spec', path.join(FIXTURE, 'validation-spec.json')], {
      behaviour: async (s) => {
        const done = await product(s);
        const [file] = objects(s.mounts.get('/workspace') ?? '').filter((f) => given.has(path.basename(f)) === (which === 'given'));
        if (file === undefined) throw new Error('nothing to remove');
        rmSync(file);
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
    expect(await (await watchWorkspace(directory, wide, 1e15))()).toBe(true);
    // As if the disk had lost more than the bound and the margin.
    expect(await (await watchWorkspace(directory, wide, -1e15))()).toBe(false);
    writeFileSync(path.join(directory, 'x'), 'x'.repeat(1001));
    expect(await (await watchWorkspace(directory, wide, 1e15))()).toBe(false);
  });

  it.each<[string, readonly number[], readonly boolean[]]>([
    ['the bound and 256 MiB, and no more', [5000, 5000 - 1000 - 256, 5000 - 1000 - 257], [true, false]],
    ['losses that another program hides by freeing space', [5000, 4300, 6000, 5300], [true, true, false]],
    ['a loss once', [5000, 4000, 4000, 4000], [true, true, true]],
    ['nothing when space is only freed', [5000, 6000, 9000, 9000], [true, true, true]],
  ])('adds up %s', async (_name, free, expected) => {
    const directory = scratch.fresh('measured');
    mkdirSync(directory);
    const MiB = 1024 * 1024;
    const values = [...free];
    const within = await watchWorkspace(directory, wide, 1000 * MiB, () => Promise.resolve((values.shift() ?? 0) * MiB));
    for (const answer of expected) expect(await within()).toBe(answer);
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
