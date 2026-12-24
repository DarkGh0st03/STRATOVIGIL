// SPDX-License-Identifier: AGPL-3.0-or-later
/** The confined score (M7b) with an engine that starts nothing: which labels a run is given, and where they may go. Labels are invented here and say nothing about the product. */
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { classificationBuildIdentity } from '../../src/application/build-info.js';
import { partsOfBuild } from '../../src/application/benchmark/protocol.js';
import { runConfined } from '../../src/application/confinement/command.js';
import { DEFAULT_LIMITS } from '../../src/application/confinement/profile.js';
import { runScoring } from '../../src/application/scoring/host.js';
import { LABEL_SET_SCHEMA, SCORE_REPORT_SCHEMA, ScoreReport, type AnchorProof } from '../../src/domain/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import { M3_FIXTURES, Scratch } from '../application/m3-world.js';
import { anchored, digest, documents, preEntry, type Changes, type Documents } from '../scoring/score-world.js';
import { DISTRIBUTION, FakeRuntime, IMAGE, type Started } from './fake-runtime.js';

const SCRATCH = new Scratch('confined-score');
afterAll(() => { SCRATCH.dispose(); });
const HUMAN = { author: 'human', reviewer: 'ai-separate-context' };

const onHost = (mounts: Started['mounts'], file: string): string => {
  const mount = [...mounts].find(([target]) => file.startsWith(`${target}/`));
  return mount === undefined ? file : path.join(mount[1], file.slice(mount[0].length));
};
/** The score of the container, on the host directories behind its mounts. */
async function product({ mounts, argv }: Started): Promise<{ code: number; stdout: string; stderr: string }> {
  const [main, ...args] = argv;
  if (main !== '/app/dist/application/scoring/main.js') throw new Error(`unexpected program ${String(main)}`);
  const local = args.map((arg) => onHost(mounts, arg));
  const text = { stdout: '', stderr: '' };
  const code = await runScoring(local, { out: (t) => { text.stdout += t; }, error: (t) => { text.stderr += t; } });
  return { code, ...text };
}

interface Outcome {
  readonly code: number;
  readonly out: string;
  readonly error: string;
  readonly records: Record<string, unknown>[];
  readonly steps: readonly string[];
}
async function confined(args: readonly string[], behaviour: FakeRuntime['behaviour'] = product): Promise<Outcome> {
  const runtime = new FakeRuntime();
  runtime.behaviour = behaviour;
  const image = SCRATCH.fresh('image.json');
  writeFileSync(image, JSON.stringify({ image: IMAGE, distribution: DISTRIBUTION, contentSha256: '4'.repeat(64) }));
  const records = SCRATCH.fresh('records');
  const text = { out: '', error: '' };
  const code = await runConfined(['--image', image, '--records', records, ...args], { runtime, distribution: DISTRIBUTION, limits: DEFAULT_LIMITS, io: { out: (t) => { text.out += t; }, error: (t) => { text.error += t; } } });
  const written = existsSync(records) ? readdirSync(records) : [];
  return { code, ...text, records: written.map((n) => JSON.parse(readFileSync(path.join(records, n), 'utf8')) as Record<string, unknown>), steps: runtime.steps };
}

/** A new directory with a path without links, as the labels need it. */
const directory = (...below: readonly string[]): string => {
  const at = path.join(SCRATCH.fresh('at'), ...below);
  mkdirSync(at, { recursive: true });
  return realpathSync(at);
};
const saved = (name: string, value: unknown, at = directory()): string => {
  const file = path.join(at, name);
  writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value));
  return file;
};
interface World {
  readonly d: Documents;
  readonly proof: AnchorProof;
  readonly files: Readonly<Record<'--protocol' | '--sealed' | '--gate' | '--anchor' | '--labels', string>>;
}
async function world(labels: Changes = HUMAN): Promise<World> {
  const d = documents({ protocol: await partsOfBuild(), gate: { build: await classificationBuildIdentity() }, labels });
  const { proof } = anchored(SCRATCH.fresh('repo'), d);
  return { d, proof, files: { '--protocol': saved('p.json', d.protocol), '--sealed': saved('s.json', d.sealed), '--gate': saved('g.json', d.gate), '--anchor': saved('a.json', proof), '--labels': saved('labels.json', d.labels) } };
}
const scoreArgs = (files: Readonly<Record<string, string>>, output = path.join(directory(), 'score.labels.json')): string[] => ['score', ...Object.entries({ ...files, '--output': output }).flat()];
/** Nothing was started and nothing was written; the reason. */
async function refused(args: readonly string[]): Promise<string> {
  const output = args[args.indexOf('--output') + 1] ?? '';
  const before = existsSync(output);
  const r = await confined(args);
  expect([r.code, r.steps, r.records, r.out, existsSync(output)], r.error).toEqual([65, [], [], '', before]);
  return (JSON.parse(r.error) as { message: string }).message;
}

describe('the confined score', () => {
  it('gives the bytes of the native one, and a record without a label', async () => {
    const { d, files } = await world();
    const [mine, theirs] = [path.join(directory(), 'score.labels.json'), path.join(directory(), 'native.json')];
    const r = await confined(scoreArgs(files, mine));
    expect(r.code, r.error).toBe(0);
    const native = { out: '' };
    expect(await runScoring(scoreArgs(files, theirs), { out: (t) => { native.out += t; }, error: () => undefined })).toBe(0);
    expect(readFileSync(mine)).toEqual(readFileSync(theirs));
    expect(r.out).toBe(native.out);
    // The command computed the digest of the labels again, from what it was given.
    const report = ScoreReport.parse(JSON.parse(readFileSync(mine, 'utf8')));
    expect([report.status, report.provenance.labelSetDigest]).toEqual(['ANCHORED', digest(d.labels)]);
    expect(r.records).toHaveLength(1);
    expect(r.records[0]).toMatchObject({ ending: 'exited', exitCode: 0, profile: { command: 'score' } });
    expect(r.records[0]?.['inputs']).toContainEqual({ role: 'labels', sha256: sha256Hex(readFileSync(files['--labels'])) });
    const recorded = JSON.stringify(r.records);
    for (const secret of [d.labels.nonce, 'VALIDATED', 'REJECTED', path.dirname(mine)]) expect(recorded).not.toContain(secret);
  });

  it('takes its labels only with an anchor', async () => {
    const { files } = await world();
    const { '--anchor': anchor, ...others } = files;
    expect((await confined([...scoreArgs(others), '--development'])).code).toBe(64);
    expect((await confined(scoreArgs(others))).code).toBe(64);
    expect(await refused(scoreArgs({ ...files, '--anchor': files['--gate'] }))).toBe('the anchor is not the proof of a ledger');
    expect(await refused(scoreArgs({ ...files, '--anchor': `${anchor}.none` }))).toContain('ENOENT');
  });

  it('takes the digest from the one entry before the run', async () => {
    const { d, proof, files } = await world();
    const blob = (value: unknown): AnchorProof['objects'][number] => ({ type: 'blob', base64: Buffer.from(JSON.stringify(value)).toString('base64') });
    const isEntry = (o: AnchorProof['objects'][number]): boolean => o.type === 'blob' && Buffer.from(o.base64, 'base64').includes('pre-run-entry');
    const withObjects = (objects: AnchorProof['objects']): string => saved('a.json', { ...proof, objects });
    expect(await refused(scoreArgs({ ...files, '--anchor': withObjects(proof.objects.filter((o) => !isEntry(o))) }))).toContain('0 entries');
    expect(await refused(scoreArgs({ ...files, '--anchor': withObjects([...proof.objects, blob({ ...preEntry(d), labelSetDigest: 'e'.repeat(64) })]) }))).toContain('2 entries');
    // A proof made up for other labels gets them into the run, and the command refuses it.
    const other = { ...d.labels, nonce: 'c'.repeat(64) };
    const made = withObjects(proof.objects.map((o) => (isEntry(o) ? blob({ ...preEntry(d), labelSetDigest: digest(other) }) : o)));
    const r = await confined(scoreArgs({ ...files, '--anchor': made, '--labels': saved('labels.json', other) }));
    expect([r.code, r.out, r.steps.includes('start')], r.error).toEqual([65, '', true]);
    expect(r.error).toContain('object-missing');
  });

  it('refuses other labels than those of the entry, before a container starts', async () => {
    const { d, files } = await world();
    const text = JSON.stringify(d.labels);
    const changed = { ...d.labels, labels: d.labels.labels.map((l, i) => (i === 0 ? { ...l, label: 'REJECTED' } : l)) };
    for (const value of [changed, text.replace('"human"', '"humaN"'), `${text}x`, '', '{}']) expect(await refused(scoreArgs({ ...files, '--labels': saved('labels.json', value) }))).toBe('the labels are not those of the entry before the run');
  });

  it('refuses a link to the labels, and a link above them', async () => {
    const { files } = await world();
    const at = directory();
    symlinkSync(files['--labels'], path.join(at, 'labels.json'));
    symlinkSync(path.dirname(files['--labels']), path.join(at, 'link'));
    for (const file of [path.join(at, 'labels.json'), path.join(at, 'link', 'labels.json')]) expect(await refused(scoreArgs({ ...files, '--labels': file }))).toContain('without links');
    const folder = path.join(directory(), 'labels.json');
    mkdirSync(folder);
    expect(await refused(scoreArgs({ ...files, '--labels': folder }))).toContain('not a regular file');
  });

  it('gives the run what it compared, whatever becomes of the file, and the command compares it again', async () => {
    const { files, d } = await world();
    const later = await confined(scoreArgs(files), (s) => {
      writeFileSync(files['--labels'], '{}');
      return product(s);
    });
    expect(later.code, later.error).toBe(0);
    const again = await world();
    const inside = await confined(scoreArgs(again.files), (s) => {
      writeFileSync(onHost(s.mounts, s.argv[s.argv.indexOf('--labels') + 1] ?? ''), JSON.stringify({ ...d.labels, nonce: 'c'.repeat(64) }));
      return product(s);
    });
    expect([inside.code, inside.out]).toEqual([65, '']);
    expect(inside.error).toContain('other-label-set');
  });

  it('takes labels only by a name that every other command refuses, and never of the holdout', async () => {
    const { d, files } = await world();
    expect(await refused(scoreArgs({ ...files, '--labels': saved('answers.json', d.labels) }))).toContain('has to be named labels.json');
    expect(await refused(scoreArgs({ ...files, '--labels': saved('holdout.labels.json', d.labels) }))).toContain('has to be named');
    for (const name of ['holdout', 'Holdout-1', '.git']) expect(await refused(scoreArgs({ ...files, '--labels': saved('labels.json', d.labels, directory(name, 'x')) }))).toContain(`given to a run: ${name}`);
    expect((await confined(scoreArgs({ ...files, '--labels': saved('invented.labels.json', d.labels) }))).code).toBe(0);
  });

  it('refuses labels that are another input too', async () => {
    const { files } = await world();
    expect(await refused(scoreArgs({ ...files, '--gate': files['--labels'] }))).toBe('the labels are inside another input');
  });
});

describe('the result of a confined score', () => {
  it('has a name that every other command refuses', async () => {
    const { files } = await world();
    for (const name of ['score.json', 'labels.json.txt', 'holdout.labels.json']) expect(await refused(scoreArgs(files, path.join(directory(), name)))).toContain('has to be named');
  });

  it.each<[string, (at: string) => void, string]>([
    ['the results of a run', (at) => { writeFileSync(path.join(at, 'journal.json'), '{}'); }, 'the results of a run'],
    ['a scenario', (at) => { writeFileSync(path.join(at, 'scenario.json'), '{}'); }, 'a scenario'],
    ['a workspace', (at) => { for (const n of ['objects', 'runs']) mkdirSync(path.join(at, n)); }, 'a workspace'],
  ])('does not go into %s, nor below it, nor through a link', async (_name, make, kind) => {
    const { files } = await world();
    const at = directory();
    make(at);
    const below = path.join(at, 'x', 'y');
    mkdirSync(below, { recursive: true });
    const link = path.join(directory(), 'link');
    symlinkSync(below, link);
    for (const place of [at, below, link]) expect(await refused(scoreArgs(files, path.join(place, 'score.labels.json')))).toBe(`the result has labels in it and may not go into ${kind}`);
  });

  it('does not go beside the scenarios of a set', async () => {
    const { files } = await world();
    const at = directory();
    mkdirSync(path.join(at, 'invented-1'));
    saved('scenario.json', {}, path.join(at, 'invented-1'));
    expect(await refused(scoreArgs(files, path.join(at, 'score.labels.json')))).toContain('a set of scenarios');
  });
});

describe('every other command', () => {
  const FIXTURE = path.join(M3_FIXTURES, 't1b');
  const CONFIG = path.join(FIXTURE, 'ingest-config.json');

  it.each<[string, unknown]>([
    ['a set of labels', { schema: LABEL_SET_SCHEMA }],
    ['the report of a score', { schema: SCORE_REPORT_SCHEMA }],
  ])('refuses %s, whatever its name', async (_name, value) => {
    const at = directory();
    saved('bundle.json', '{}', at);
    mkdirSync(path.join(at, 'x'));
    saved('policy.json', value, path.join(at, 'x'));
    const workspace = path.join(directory(), 'new');
    const ingest = (fixture: string, config: string): readonly string[] => ['--new-workspace', workspace, 'ingest', '--fixture', fixture, '--config', config];
    expect(await refused(ingest(at, CONFIG))).toBe('x/policy.json has labels in it and may not be given to a run');
    expect(await refused(ingest(FIXTURE, saved('config.json', value)))).toBe('config.json has labels in it and may not be given to a run');
    expect(existsSync(workspace)).toBe(false);
  });

  it('has no flag for labels: one command has it, once', async () => {
    const { files } = await world();
    const all = ['ingest', 'validate', 'verify', 'inspect', 'report', 'explain', 'classify', 'classify-path', 'baseline', 'seal', 'gate', 'verify-classification', 'access-review', 'import-exposure'];
    for (const command of all) expect([command, (await confined([command, '--labels', files['--labels']])).code]).toEqual([command, 64]);
    expect(await refused(['seal', '--protocol', files['--labels'], '--results', directory(), '--output', path.join(directory(), 'o.json')])).toContain('may not be given to a run');
    const source = readFileSync(path.join(import.meta.dirname, '..', '..', 'src', 'application', 'confinement', 'command.ts'), 'utf8');
    expect(source.match(/kind: 'labels'/gu)).toHaveLength(1);
  });
});
