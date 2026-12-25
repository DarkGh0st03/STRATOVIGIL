// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A whole benchmark run of invented scenarios (M7b): protocol, the confined
 * commands, the seal and the gate, with the real evaluator. Then the same run
 * altered in every way the gate has to notice. No label exists here.
 */
import { cpSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { bench } from '../../src/application/benchmark/bench.js';
import { gate } from '../../src/application/benchmark/gate.js';
import { runBenchmark } from '../../src/application/benchmark/host.js';
import { seal } from '../../src/application/benchmark/results.js';
import { digestOfList } from '../../src/application/confinement/staging.js';
import { resultView } from '../../src/application/result-view.js';
import type { CommandOutcome } from '../../src/application/validate.js';
import { observedEvidence, relevantEvidence } from '../../src/benchmark/index.js';
import { Scenario, labelFieldIn, tellingNameIn, BenchmarkJournal, BenchmarkProtocol, GateRecord, GroupEvidence, PathSpec, type EvidenceProfile } from '../../src/domain/index.js';
import { canonicalDigest, sha256Hex } from '../../src/foundation/index.js';
import { readGroupInput } from '../../src/application/group-input.js';
import { SCRATCH, groupRun, ingested, printed, saved, worldFixture, type Json } from '../application/classify-world.js';
import { requireBuild } from '../application/m3-world.js';
import { forge } from '../../tools/confined/inputs.mjs';
import { DISTRIBUTION, FakeRuntime, type Started } from '../confinement/fake-runtime.js';
import { MEMBER } from '../validation/world.js';
import { BOB, BOB_ID } from '../verification/group-request-world.js';
import { TARGET, allow, deny, doc, trusts } from '../verification/request-world.js';
import { benched, builtProduct, digest, freeze, imageFile, prepared, readJson, writeJson, type Bench, type Draft } from './bench-world.js';
import { chain, sessionIn, type Assumption } from './path-world.js';

vi.setConfig({ testTimeout: 180_000, hookTimeout: 600_000 });
afterAll(() => { SCRATCH.dispose(); });

const role = (name: string): string => `arn:aws:iam::${MEMBER}:role/${name}`;
const [APP, OTHER, STRONG, FAR, SOURCED] = [role('app'), role('other'), role('strong'), role('far'), role('sourced')];
const [AGENT, KNOWN] = ['aws:UserAgent', 'console'];
/** A value of the declared context that no record may repeat. */
const CANARY = 'canary-7f3a';
const byAgent: Pick<Assumption, 'context' | 'domains'> = {
  context: [{ key: AGENT, value: { state: 'known-absent' }, justification: { kind: 'environment', variable: 'agent', scope: 'per-request' } }],
  domains: [{ key: AGENT, valued: 'single', absent: false, empty: false, values: [KNOWN, 'other'], assumptionId: 'no-endpoint' }],
};
const FIRST: Assumption = { id: 's1', from: BOB, to: TARGET };
const second = (to: string, over: Partial<Assumption> = {}): Assumption => ({ id: 's2', from: TARGET, to, session: sessionIn(TARGET, 's1'), ...over });

let product: FakeRuntime['behaviour'];
let drafts: Draft[];
let at: Bench;
let record: GateRecord;

const gateOf = (b: Bench, output = SCRATCH.fresh('gate.json')): Promise<CommandOutcome> => gate({ protocol: b.protocol, scenarios: b.scenarios, results: b.results, sealed: b.sealed, output });
async function judged(b: Bench): Promise<GateRecord> {
  const output = SCRATCH.fresh('gate.json');
  const summary = printed(await gateOf(b, output));
  expect(summary['sha256']).toBe(sha256Hex(readFileSync(output)));
  return GateRecord.parse(readJson(output));
}
const reasons = (g: GateRecord): string[] => [...new Set(g.run.reasons.map((r) => r.code))].sort();
const refused = (o: CommandOutcome): string[] => (o.kind === 'published' ? ['published'] : (o.issues as readonly { readonly code: string }[]).map((i) => i.code));

/** What the author of a scenario would freeze if nothing about its evidence surprised them. */
async function honest(fixture: string, groups: Draft['groups'], paths: Draft['paths']): Promise<Draft['profile']> {
  const run = await ingested(fixture);
  const store = await FsArtifactStore.openReadOnly(run.workspace);
  try {
    const found = await store.readRun(run.run);
    const ref = found.ok ? found.value.manifest.semantic.outputs.find((o) => o.role === 'snapshot')?.ref : undefined;
    const bytes = ref === undefined ? null : await store.read(ref);
    if (bytes?.ok !== true) throw new Error('no snapshot');
    const evidence = groups === null ? null : GroupEvidence.parse((await readGroupInput(groups)).evidence);
    const { observed, gaps } = observedEvidence(JSON.parse(new TextDecoder().decode(bytes.value)) as Parameters<typeof observedEvidence>[0], evidence, Object.values(paths).map((p) => PathSpec.parse(p).candidate));
    const relevant = [...new Set(Object.values(paths).flatMap((p) => relevantEvidence(PathSpec.parse(p).candidate)))].sort();
    const deliberate: EvidenceProfile['deliberate'] = gaps.filter((g) => relevant.includes(g.kind) || g.kind === 'undetermined').map((g) => ({ ...g, purpose: 'omission', reasonCode: 'invented' }));
    return { acquisition: relevant.map((kind) => ({ kind, state: observed.includes(kind) ? ('observed' as const) : ('not-observed' as const) })), deliberate };
  } finally {
    await store.dispose();
  }
}

beforeAll(async () => {
  requireBuild();
  product = await builtProduct();
  const { groups } = await groupRun();
  const of = (arn: string, uniqueId: string, inline: Readonly<Record<string, object>>, condition?: object) => ({ arn, type: 'role' as const, uniqueId, trust: doc(trusts(condition)), inline, boundary: null });
  const fixture = worldFixture({
    principals: [
      { arn: BOB, type: 'user', uniqueId: BOB_ID, inline: {}, boundary: null },
      of(TARGET, 'AROATARGETTARGETTAR1', { ask: doc(allow(undefined, { Resource: [APP, STRONG, FAR, SOURCED] }), deny(undefined, { Resource: OTHER })) }),
      of(APP, 'AROAAPPAPPAPPAPPAPP1', {}),
      of(OTHER, 'AROAOTHEROTHEROTHER1', {}),
      of(STRONG, 'AROASTRONGSTRONGSTR1', { ask: doc(allow(undefined, { Resource: FAR, Condition: { StringEquals: { [AGENT]: KNOWN } } })) }, { StringEquals: { [AGENT]: KNOWN } }),
      of(FAR, 'AROAFARFARFARFARFAR1', {}, { StringEquals: { [AGENT]: KNOWN } }),
      of(SOURCED, 'AROASOURCEDSOURCEDS1', {}, { StringEquals: { 'aws:SourceIdentity': CANARY } }),
      // No path has this role: its listing is a gap that a profile has to declare.
      { ...of(role('aside'), 'AROAASIDEASIDEASIDE1', {}), listings: 'truncated' as const },
    ],
  });
  const third: Assumption = { id: 's3', from: STRONG, to: FAR, session: sessionIn(STRONG, 's2'), ...byAgent };
  const twice = chain(BOB, [FIRST, second(APP)]) as { requests: unknown[] };
  const draft = async (id: string, paths: Draft['paths']): Promise<Draft> => ({ id, fixture, groups, paths, profile: await honest(fixture, groups, paths) });
  drafts = [
    // One path is refuted and the other holds: the scenario holds.
    await draft('a-two-paths', { 'path-app.json': chain(BOB, [FIRST, second(APP)]), 'path-other.json': chain(BOB, [FIRST, second(OTHER)]) }),
    // Two conditional steps: the baseline says conditional, the product does not decide.
    await draft('b-composed', { 'path.json': chain(BOB, [FIRST, second(STRONG, byAgent), third]) }),
    // The commands refuse a second request for one step.
    await draft('c-defect', { 'path.json': { ...twice, requests: [...twice.requests, twice.requests[0]] } }),
  ];
  at = await prepared(freeze(drafts));
  printed(await benched(at, product));
  record = await judged(at);
});

describe('a benchmark run', () => {
  it('is valid, with every scenario decided once', () => {
    expect(record.run).toEqual({ status: 'VALID', reasons: [], moreReasons: 0 });
    expect(record.scenarios.map((s) => [s.scenarioId, s.evaluable, s.reasons.map((r) => r.code)])).toEqual([
      ['a-two-paths', true, []],
      ['b-composed', true, []],
      ['c-defect', false, ['protocol-defect']],
    ]);
    const outcomes = record.scenarios.map((s) => [s.arms?.sv.exposed, s.arms?.sv.engine, s.arms?.b1.exposed, s.arms?.b1.engine]);
    expect(outcomes).toEqual([
      ['VALIDATED', 'VALIDATED', 'VALIDATED', 'VALIDATED'],
      ['UNKNOWN', 'UNKNOWN', 'CONDITIONAL', 'CONDITIONAL'],
      [undefined, undefined, undefined, undefined],
    ]);
    expect(record.scenarios[0]?.paths.map((p) => [p.path, p.arms.sv.exposed, p.arms.b1.exposed])).toEqual([['path-app.json', 'VALIDATED', 'VALIDATED'], ['path-other.json', 'REJECTED', 'REJECTED']]);
    expect(record.scenarios[1]?.arms).toMatchObject({ sv: { dependsOn: null }, b1: { dependsOn: AGENT.toLowerCase(), unknown: [] } });
    expect(record.scenarios[1]?.arms?.sv.unknown.length).toBeGreaterThan(0);
  });

  it('runs every command of the plan under a record of its own, and changes the arm that goes first', () => {
    const { passes } = BenchmarkJournal.parse(readJson(path.join(at.results, 'journal.json')));
    expect(passes.map((p) => `${p.scenarioId} ${String(p.repetition)}`)).toEqual([1, 2, 3].flatMap((r) => ['a-two-paths', 'b-composed', 'c-defect'].map((s) => `${s} ${String(r)}`)));
    expect(passes.filter((p) => p.scenarioId === 'b-composed').map((p) => p.steps.map((s) => s.command))).toEqual([['ingest', 'classify-path', 'verify', 'baseline'], ['ingest', 'baseline', 'classify-path', 'verify'], ['ingest', 'classify-path', 'verify', 'baseline']]);
    // Only what follows a failed command is not run.
    expect(passes.filter((p) => p.scenarioId === 'c-defect').map((p) => p.steps.filter((s) => s.record === null).map((s) => s.command))).toEqual([['verify'], ['verify'], ['verify']]);
    const records = passes.flatMap((p) => p.steps.flatMap((s) => s.record ?? []));
    expect(new Set(records).size).toBe(records.length);
    expect(readdirSync(path.join(at.results, 'records')).sort()).toEqual(records.map((r) => `${r}.json`).sort());
    expect(record.measurements).toHaveLength(records.length);
    expect(record.measurements.every((m) => m.wallMs !== null && m.resources?.maxRssBytes === 1024)).toBe(true);
    expect(record.environments).toHaveLength(1);
  });

  it('reports the outcome of the view of the stored run', async () => {
    const dir = path.join(at.results, 'passes/001/1/02-verify');
    const store = await FsArtifactStore.openReadOnly(dir);
    try {
      const runs = await store.listRuns();
      const by = new Map<string, string>();
      for (const id of runs.ok ? runs.value : []) {
        const r = await store.readRun(id);
        if (r.ok) by.set(r.value.manifest.semantic.command, id);
      }
      const view = await resultView({ store, run: by.get('classify') ?? '', verification: by.get('verify-classification') ?? '' });
      expect(view.outcome.exposed.label).toBe('REJECTED');
      expect(record.scenarios[0]?.paths[1]?.arms.sv.exposed).toBe(view.outcome.exposed.label);
    } finally {
      await store.dispose();
    }
  });

  it('repeats no value of the evidence or of a request in any document of the benchmark', () => {
    const inside = readFileSync(path.join(at.scenarios, 'a-two-paths/evidence/bundle.json'), 'utf8') + readdirSync(path.join(at.scenarios, 'a-two-paths/evidence')).map((n) => readFileSync(path.join(at.scenarios, 'a-two-paths/evidence', n), 'utf8')).join('');
    expect(inside).toContain(CANARY);
    for (const text of [JSON.stringify(record), readFileSync(path.join(at.results, 'journal.json'), 'utf8'), readFileSync(at.sealed, 'utf8'), readFileSync(at.protocol, 'utf8')]) {
      expect(text).not.toContain(CANARY);
      // The invented image has an id of ones, as the account has.
      expect(text.replaceAll('1'.repeat(64), '')).not.toContain(MEMBER);
    }
  });
});

/** A copy of the run that a test may change. It is sealed again unless the test is about the seal. */
function copied(): Bench {
  const results = SCRATCH.fresh('results');
  cpSync(at.results, results, { recursive: true });
  return { ...at, results };
}
async function resealed(b: Bench): Promise<Bench> {
  const sealed = SCRATCH.fresh('sealed.json');
  printed(await seal({ protocol: b.protocol, results: b.results, output: sealed }));
  return { ...b, sealed };
}
type Step = BenchmarkJournal['passes'][number]['steps'][number];
/** Changes the journal of a copy. */
function journal(b: Bench, change: (j: { protocolDigest: string; passes: { scenarioId: string; repetition: number; steps: Step[] }[] }) => void): void {
  const file = path.join(b.results, 'journal.json');
  const value = readJson(file) as unknown as Parameters<typeof change>[0];
  change(value);
  writeJson(file, value);
}
/** Replaces the record of one step by a changed one, which has its proper name. */
function altered(b: Bench, pass: number, step: number, change: (r: Json) => void): void {
  journal(b, (j) => {
    const at_ = j.passes[pass]?.steps[step];
    if (at_?.record == null) throw new Error('no record');
    const from = path.join(b.results, 'records', `${at_.record}.json`);
    const value = readJson(from);
    change(value);
    rmSync(from);
    const text = JSON.stringify(value);
    const record_ = sha256Hex(Buffer.from(text));
    writeFileSync(path.join(b.results, 'records', `${record_}.json`), text);
    j.passes[pass]?.steps.splice(step, 1, { ...at_, record: record_ });
  });
}

describe('the seal', () => {
  it.each<readonly [string, (b: Bench) => void]>([
    ['a file changed', (b) => { writeFileSync(path.join(b.results, 'passes/001/1/01-baseline'), '{}'); }],
    ['a file removed', (b) => { rmSync(path.join(b.results, 'passes/001/1/01-baseline')); }],
    ['a file added', (b) => { writeFileSync(path.join(b.results, 'passes/note.txt'), 'x'); }],
    ['a file renamed', (b) => { renameSync(path.join(b.results, 'passes/001/1/01-baseline'), path.join(b.results, 'passes/001/1/03-baseline')); }],
  ])('refuses results with %s', async (_name, change) => {
    const b = copied();
    change(b);
    expect(refused(await gateOf(b))).toEqual(['not-sealed']);
  });

  it('is not given to a run that did not come to its end, and replaces nothing', async () => {
    const b = copied();
    rmSync(path.join(b.results, 'journal.json'));
    expect(refused(await seal({ protocol: b.protocol, results: b.results, output: SCRATCH.fresh('s.json') }))).toEqual(['no-journal']);
    expect(refused(await seal({ protocol: at.protocol, results: at.results, output: at.sealed }))).toEqual(['exists']);
    expect(refused(await seal({ protocol: at.protocol, results: at.results, output: path.join(at.results, 'sealed.json') }))).toEqual(['refused-place']);
  });
});

describe('a run that cannot be used', () => {
  // Pass 0 is the first of `a-two-paths`: ingest, then classify-path, verify and baseline of its first path.
  const other = 'f'.repeat(64);
  it.each<readonly [string, string[], (b: Bench) => void]>([
    ['the journal of another protocol', ['other-protocol'], (b) => { journal(b, (j) => { j.protocolDigest = other; }); }],
    ['a scenario twice', ['other-plan'], (b) => { journal(b, (j) => { const [p] = j.passes; if (p !== undefined) j.passes.push(p); }); }],
    ['one more record than steps', ['other-plan'], (b) => { writeFileSync(path.join(b.results, 'records', `${sha256Hex(Buffer.from('{}'))}.json`), '{}'); }],
    ['a file that no step left', ['other-plan'], (b) => { writeFileSync(path.join(b.results, 'passes/001/1/03-baseline'), '{}'); }],
    ['one record for two steps', ['other-plan'], (b) => { journal(b, (j) => { const [first, , third] = j.passes[0]?.steps ?? []; if (first === undefined || third === undefined) return; rmSync(path.join(b.results, 'records', `${String(third.record)}.json`)); j.passes[0]?.steps.splice(2, 1, { ...third, record: first.record }); }); }],
    ['a verification without a record', ['no-record'], (b) => { journal(b, (j) => { const s = j.passes[0]?.steps[2]; if (s === undefined) return; rmSync(path.join(b.results, 'records', `${String(s.record)}.json`)); j.passes[0]?.steps.splice(2, 1, { ...s, record: null }); }); }],
    ['a record that is not there', ['no-record'], (b) => { journal(b, (j) => { const s = j.passes[0]?.steps[2]; if (s === undefined) return; rmSync(path.join(b.results, 'records', `${String(s.record)}.json`)); j.passes[0]?.steps.splice(2, 1, { ...s, record: other }); }); }],
    ['a record with other bytes than its name says', ['no-record'], (b) => { const f = path.join(b.results, 'records', `${String(BenchmarkJournal.parse(readJson(path.join(b.results, 'journal.json'))).passes[0]?.steps[2]?.record)}.json`); writeFileSync(f, `${readFileSync(f, 'utf8')} `); }],
    ['a command under other limits', ['other-profile'], (b) => { altered(b, 0, 2, (r) => { r['profileSha256'] = other; }); }],
    ['another image', ['other-image'], (b) => { altered(b, 0, 1, (r) => { (r['image'] as Json)['contentSha256'] = other; }); }],
    ['the evidence of another scenario', ['other-input'], (b) => { altered(b, 0, 0, (r) => { (r['inputs'] as Json[])[0] = { role: 'fixture', sha256: other }; }); }],
    ['a baseline that is not the one of the record', ['other-output'], (b) => { writeFileSync(path.join(b.results, 'passes/001/1/01-baseline'), '{}'); }],
    ['the output of the engine in place of the verification', ['other-output'], (b) => { rmSync(path.join(b.results, 'passes/001/1/01-verify'), { recursive: true }); cpSync(path.join(b.results, 'passes/001/1/01-classify-path'), path.join(b.results, 'passes/001/1/01-verify'), { recursive: true }); }],
    ['an output after a command that failed', ['other-plan'], (b) => { mkdirSync(path.join(b.results, 'passes/003/1/01-verify')); writeFileSync(path.join(b.results, 'passes/003/1/01-verify/x'), 'x'); }],
    ['a failure without what it left', ['other-output'], (b) => { altered(b, 0, 2, (r) => { r['outputs'] = null; }); }],
  ])('has %s', async (_name, codes, change) => {
    const b = copied();
    change(b);
    const g = await judged(await resealed(b));
    expect([g.run.status, reasons(g)]).toEqual(['INVALID', codes]);
    // Nothing is decided about a scenario, and nothing looks like a result.
    expect([g.scenarios, g.semanticDigest]).toEqual([[], null]);
  });

  it('has a baseline of another build or of another ingest run, although a record covers it', async () => {
    for (const change of [(r: Json) => { (r['build'] as Json)['distributionSha256'] = other; }, (r: Json) => { r['ingestRun'] = other; }, (r: Json) => { r['schema'] = 'x'; }]) {
      const b = copied();
      const file = path.join(b.results, 'passes/001/1/01-baseline');
      const value = readJson(file);
      change(value);
      writeJson(file, value);
      const bytes = readFileSync(file);
      altered(b, 0, 3, (r) => { r['outputs'] = { file: sha256Hex(bytes), bytes: bytes.byteLength }; });
      expect(reasons(await judged(await resealed(b)))).toEqual(['verification-not-bound']);
    }
  });

  it('has repetitions that conclude something else', async () => {
    const b = copied();
    const file = path.join(b.results, 'passes/001/2/01-baseline');
    const value = readJson(file) as { versions: Json[] };
    value.versions[0] = { name: 'product', value: 'another' };
    writeJson(file, value);
    const bytes = readFileSync(file);
    // The second repetition runs the baseline first.
    altered(b, 3, 1, (r) => { r['outputs'] = { file: sha256Hex(bytes), bytes: bytes.byteLength }; });
    const g = await judged(await resealed(b));
    expect(g.run.reasons).toEqual([{ code: 'repetitions-differ', scenarioId: 'a-two-paths', repetition: null, command: null }]);
  });

  it('is told from a record by what is there, also for files a record leaves out', () => {
    // The digest of a list is over the names and the digests, in the order of the names.
    expect(digestOfList([{ name: 'a', sha256: 'x' }, { name: 'b', sha256: 'y' }])).toBe(sha256Hex(Buffer.from('a\0x\nb\0y\n')));
  });
});

describe('a scenario that is not evaluated', () => {
  it.each([['first', 2], ['second', 4]])('was stopped in the %s repetition, and the others are decided all the same', async (_name, stopped) => {
    const [one, two] = drafts;
    if (one === undefined || two === undefined) throw new Error('no draft');
    const set = freeze([{ ...one, paths: { 'path-app.json': one.paths['path-app.json'] } }, two]);
    const b = await prepared(set);
    let baselines = 0;
    const o = await benched(b, async (s: Started) => {
      // Each repetition runs a baseline of `a-two-paths` and then one of `b-composed`, which never ends by itself in this one.
      if (s.argv[1] === 'baseline' && (baselines += 1) === stopped) return { code: 137 };
      return product(s);
    });
    printed(o);
    const g = await judged(b);
    expect(g.run.status).toBe('VALID');
    expect(g.scenarios.map((s) => [s.scenarioId, s.evaluable, s.reasons.map((r) => r.code), s.arms === null])).toEqual([['a-two-paths', true, [], false], ['b-composed', false, ['aborted'], true]]);
    // Its evidence was read, and the scenario that ran is as before.
    expect(g.scenarios[1]?.evidence).toEqual(record.scenarios[1]?.evidence);
    expect(g.measurements.filter((m) => m.exitCode !== 0).map((m) => [m.scenarioId, m.repetition, m.command, m.exitCode])).toEqual([['b-composed', stopped / 2, 'baseline', 137]]);
    expect(g.scenarios[0]?.paths).toEqual(record.scenarios[0]?.paths.slice(0, 1));
  });

  /** A run of one path in which every run of a command says something else than its command found, and every file has the content its name says. */
  async function forged(command: string, role: string, edit: (v: Json) => void): Promise<GateRecord> {
    const [one] = drafts;
    if (one === undefined) throw new Error('no draft');
    const b = await prepared(freeze([{ ...one, paths: { 'path-app.json': one.paths['path-app.json'] } }]));
    printed(await benched(b, async (s) => {
      const done = await product(s);
      const into = s.mounts.get(s.argv[s.argv.indexOf('--into') + 1] ?? '');
      if (s.argv[1] !== command || into === undefined) return done;
      const [run = ''] = readdirSync(path.join(into, 'runs')).map((n) => path.basename(n, '.json'));
      forge(into, run, role, edit);
      return done;
    }));
    return judged(b);
  }

  it('keeps the claim of the engine apart from the outcome when the verification fails', async () => {
    const g = await forged('classify-path', 'path-binding', (v) => { v['candidateId'] = 'another'; });
    expect(g.run).toMatchObject({ status: 'VALID', reasons: [] });
    expect(g.scenarios[0]?.arms?.sv).toMatchObject({ exposed: 'UNKNOWN', engine: 'VALIDATED', dependsOn: null });
    expect(g.scenarios[0]?.arms?.sv.unknown).toContain('verification-failure');
  });

  it('has no outcome from a verification that is not one of this build, and the run is not used', async () => {
    const g = await forged('verify', 'classification-check', (v) => { (v['build'] as Json)['distributionSha256'] = 'f'.repeat(64); });
    expect([g.run.status, reasons(g), g.scenarios]).toEqual(['INVALID', ['verification-not-bound'], []]);
  });

  it('has evidence that its profile does not describe', async () => {
    const [one] = drafts;
    if (one === undefined) throw new Error('no draft');
    const kinds = one.profile.acquisition;
    const [gap, ...rest] = one.profile.deliberate;
    const observed = kinds.find((k) => k.state === 'observed');
    if (gap === undefined || observed === undefined) throw new Error('the world has no gap');
    const profile = {
      acquisition: kinds.map((k) => (k === observed ? { ...k, state: 'not-observed' as const } : k)),
      deliberate: [...rest, { ...gap, subject: 'something that is there' }],
    };
    const b = await prepared(freeze([{ ...one, paths: { 'path-app.json': one.paths['path-app.json'] }, profile }]));
    printed(await benched(b, product));
    const [s] = (await judged(b)).scenarios;
    expect(s?.reasons).toEqual([
      { code: 'coverage-mismatch', kind: observed.kind, gap: null },
      { code: 'unexpected-gap', kind: gap.kind, gap: { code: gap.code, subject: gap.subject } },
      { code: 'omission-not-applied', kind: gap.kind, gap: { code: gap.code, subject: 'something that is there' } },
    ]);
    // The outcome is there, and the decision did not change it.
    expect([s?.evaluable, s?.arms?.sv.exposed]).toEqual([false, 'VALIDATED']);
  });
});

describe('what a run needs before it starts', () => {
  const never: FakeRuntime['behaviour'] = () => Promise.reject(new Error('a container was started'));
  const fresh = (): Bench => ({ ...at, results: SCRATCH.fresh('results'), sealed: SCRATCH.fresh('sealed.json') });

  it('is the protocol of this set, image and build, in every field', async () => {
    const value = readJson(at.protocol);
    const changed: Readonly<Record<string, unknown>> = {
      scenarioSetDigest: '0'.repeat(64),
      image: { ...(value['image'] as Json), id: 'sha256:other' },
      builds: { ...(value['builds'] as Json), wrapper: (value['builds'] as Json)['classification'] },
      fragmentProfileDigest: '0'.repeat(64),
      versions: [{ name: 'product', value: 'another' }],
      metricsVersion: '9.9.9',
      confinement: (value['confinement'] as Json[]).map((c) => ({ ...c, profileSha256: '0'.repeat(64) })),
    };
    // The other fields are fixed by the contract or belong to whoever makes the protocol.
    expect([...Object.keys(changed), 'arms', 'measurements', 'protocolId', 'provisionalLabels', 'repetitions', 'schema'].sort()).toEqual(Object.keys(BenchmarkProtocol.shape).sort());
    for (const [field, other] of Object.entries(changed)) {
      const b = { ...fresh(), protocol: saved('protocol.json', { ...value, [field]: other }) };
      const o = await benched(b, never);
      expect([field, refused(o)]).toEqual([field, ['other-protocol']]);
      expect(JSON.stringify(o)).toContain(field);
      if (field !== 'image') expect([field, refused(await gateOf({ ...at, protocol: b.protocol }))]).toEqual([field, ['other-protocol']]);
    }
    // The gate has no image to compare with: every record says another one.
    const g = await judged({ ...at, protocol: saved('protocol.json', { ...value, image: changed['image'] }) });
    expect([g.run.status, reasons(g)]).toEqual(['INVALID', ['other-protocol']]);
  });

  it('has no field that is named like a label, in any document', async () => {
    const value = readJson(at.protocol);
    expect(refused(await benched({ ...fresh(), protocol: saved('p.json', { ...value, Label: 'x' }) }, never))).toEqual(['label-field']);
    expect(refused(await benched({ ...fresh(), protocol: saved('p.json', { ...value, image: { ...(value['image'] as Json), ground_truth: 1 } }) }, never))).toEqual(['label-field']);
    for (const [file, where] of [['set.json', 'expected'], ['b-composed/scenario.json', 'expected-outcome'], ['b-composed/evidence-profile.json', 'Rationale']] as const) {
      const scenarios = SCRATCH.fresh('scenarios');
      cpSync(at.scenarios, scenarios, { recursive: true });
      writeJson(path.join(scenarios, file), { ...readJson(path.join(scenarios, file)), [where]: 'VALIDATED' });
      expect([file, refused(await benched({ ...fresh(), scenarios }, never))]).toEqual([file, ['label-field']]);
    }
    for (const name of ['expectedResult', 'expected_status', 'verdict', 'Answer', 'solution', 'ground truth']) expect([name, labelFieldIn({ a: [{ [name]: 1 }] })]).toEqual([name, `/a/0/${name}`]);
    for (const name of ['unexpected', 'labelled', 'reason', 'outcome']) expect([name, labelFieldIn({ [name]: 1 })]).toEqual([name, null]);
    const b = copied();
    journal(b, (j) => { (j as unknown as Json)['labels'] = []; });
    expect(refused(await gateOf(await resealed(b)))).toEqual(['label-field']);
  });

  /** The scenario `b-composed` with other fields, and its entry in the set made to fit. */
  const rewritten = (dir: string, over: Json, entry: Json = {}): void => {
    const [file, setFile] = [path.join(dir, 'b-composed/scenario.json'), path.join(dir, 'set.json')];
    const scenario = { ...readJson(file), ...over };
    const digest = canonicalDigest(scenario);
    writeJson(file, scenario);
    const set = readJson(setFile);
    writeJson(setFile, { ...set, scenarios: (set['scenarios'] as Json[]).map((x) => (x['scenarioId'] === 'b-composed' ? { ...x, scenarioDigest: digest.ok ? digest.value : '', ...entry } : x)) });
  };
  it.each<readonly [string, string, (dir: string) => void]>([
    ['a file nobody names', 'stray-file', (d) => { writeFileSync(path.join(d, 'a-two-paths/notes.txt'), 'x'); }],
    ['a document with as many other bytes', 'other-file', (d) => { const f = path.join(d, 'a-two-paths/evidence/bundle.json'); writeFileSync(f, readFileSync(f, 'utf8').replace('synthetic', 'synthetiK')); }],
    ['a changed document', 'other-file', (d) => { writeFileSync(path.join(d, 'a-two-paths/evidence/bundle.json'), '{}'); }],
    ['a changed path', 'other-file', (d) => { const f = path.join(d, 'b-composed/path.json'); writeFileSync(f, `${readFileSync(f, 'utf8')} `); }],
    ['a scenario of another digest', 'other-scenario', (d) => { const f = path.join(d, 'b-composed/scenario.json'); writeJson(f, { ...readJson(f), variant: 'other' }); }],
    ['a name for a result', 'telling-name', (d) => { rewritten(d, { variant: 'b-Rejected' }); }],
    ['a scenario that names another profile', 'other-profile', (d) => { rewritten(d, { evidenceProfileDigest: 'a'.repeat(64) }); }],
    ['another profile in the set', 'other-profile', (d) => { rewritten(d, {}, { evidenceProfileDigest: 'a'.repeat(64) }); }],
    ['a profile of another digest', 'other-profile', (d) => { const f = path.join(d, 'b-composed/evidence-profile.json'); writeJson(f, { ...readJson(f), deliberate: [] }); }],
    ['a file that is missing', 'file-missing', (d) => { rmSync(path.join(d, 'b-composed/path.json')); }],
  ])('is a set without %s', async (_name, code, change) => {
    const scenarios = SCRATCH.fresh('scenarios');
    cpSync(at.scenarios, scenarios, { recursive: true });
    change(scenarios);
    expect(refused(await benched({ ...fresh(), scenarios }, never))).toEqual([code]);
  });

  it('has no name that tells the answer', () => {
    const honest = Scenario.parse(readJson(path.join(at.scenarios, 'b-composed/scenario.json')));
    const file = (name: string): Scenario['paths'][number] => ({ name, sha256: 'a'.repeat(64), size: 1 });
    expect(tellingNameIn(honest)).toBeNull();
    const named: readonly (readonly [string, Partial<Scenario>])[] = [
      ['expected-x', { scenarioId: 'expected-x' }],
      ['is_validated', { family: 'is_validated' }],
      ['UNKNOWN', { variant: 'UNKNOWN' }],
      ['expected/a.json', { paths: [file('expected/a.json')] }],
      ['evidence/conditional.json', { evidence: { files: [file('evidence/conditional.json')], config: file('c.json') } }],
      ['answer.json', { evidence: { files: [file('evidence/a.json')], config: file('answer.json') } }],
      ['groups/label-1.json', { groups: { files: [file('groups/label-1.json')], config: file('g.json') } }],
      ['rejected.json', { groups: { files: [file('groups/a.json')], config: file('rejected.json') } }],
    ];
    for (const [name, over] of named) expect(tellingNameIn({ ...honest, ...over })).toBe(name);
    expect(tellingNameIn({ ...honest, variant: 'unexpectedly-labelled' })).toBeNull();
  });

  it('is a place where nothing is yet', async () => {
    expect(refused(await benched({ ...at, sealed: SCRATCH.fresh('sealed.json') }, never))).toEqual(['results-directory']);
    expect(refused(await benched({ ...at, results: SCRATCH.fresh('results') }, never))).toEqual(['exists']);
    expect(refused(await gateOf(at, path.join(at.results, 'gate.json')))).toEqual(['refused-place']);
    expect(refused(await gateOf(at, at.sealed))).toEqual(['exists']);
  });

  it('is a confinement that holds: without it nothing is left to seal', async () => {
    const b = fresh();
    const runtime = new FakeRuntime();
    runtime.alter = (c) => { (c['HostConfig'] as Json)['NetworkMode'] = 'bridge'; };
    expect(refused(await benched(b, never, runtime))).toEqual(['stopped']);
    expect(readdirSync(b.results)).not.toContain('journal.json');
    expect(refused(await seal({ protocol: b.protocol, results: b.results, output: b.sealed }))).toEqual(['no-journal']);
  });

  it('is an operator who lets it end: an interruption is no result of a command', async () => {
    const b = fresh();
    const interrupted = new AbortController();
    const runtime = new FakeRuntime();
    runtime.behaviour = async ({ killed }) => {
      interrupted.abort();
      await killed;
      return { code: 137 };
    };
    expect(refused(await bench(b, { runtime, distribution: DISTRIBUTION, progress: () => undefined, signal: interrupted.signal }))).toEqual(['stopped']);
    expect(readdirSync(b.results)).not.toContain('journal.json');
    expect(readdirSync(path.join(b.results, 'records'))).toHaveLength(1);
  });

  it('is a host that can keep a result: one that could not be written is no abort of a scenario', async () => {
    const b = fresh();
    let commands = 0;
    // Somebody takes the place of the first result while the command runs.
    const taken = async (s: Started): ReturnType<FakeRuntime['behaviour']> => {
      const ended = await product(s);
      if ((commands += 1) === 1) {
        const place = path.join(b.results, 'passes/001/1/ingest');
        mkdirSync(place, { recursive: true });
        writeFileSync(path.join(place, 'theirs'), 'x');
      }
      return ended;
    };
    expect(refused(await benched(b, taken))).toEqual(['stopped']);
    expect(commands).toBe(1);
    const [name = ''] = readdirSync(path.join(b.results, 'records'));
    expect(readJson(path.join(b.results, 'records', name))).toMatchObject({ ending: 'not-written', exitCode: 0 });
    expect(readdirSync(b.results)).not.toContain('journal.json');
  });
});

describe('the commands on the host', () => {
  const call = async (args: readonly string[]): Promise<{ code: number; out: string; error: string }> => {
    const text = { out: '', error: '' };
    const runtime = new FakeRuntime();
    runtime.behaviour = product;
    const code = await runBenchmark(args, { out: (t) => { text.out += t; }, error: (t) => { text.error += t; } }, { runtime, distribution: DISTRIBUTION });
    return { code, ...text };
  };
  it('are three, with exactly their arguments', async () => {
    expect((await call(['--help'])).code).toBe(0);
    const checked = await call(['check', '--scenarios', at.scenarios]);
    const { scenarioSetDigest: set } = JSON.parse(checked.out) as { scenarioSetDigest: string };
    expect([checked.code, set]).toEqual([0, digest(readJson(path.join(at.scenarios, 'set.json')))]);
    expect(JSON.parse(checked.out)).toMatchObject({ notices: [] });
    // A request that no session of the path can make is named, and refuses nothing.
    const [a] = drafts;
    if (a === undefined) throw new Error('no scenario');
    const declared = [{ key: 'sts:SourceIdentity', value: { state: 'present', value: CANARY }, justification: { kind: 'declared-assumption', assumptionId: 'no-endpoint' } }];
    const mistaken = await call(['check', '--scenarios', freeze([{ ...a, paths: { ...a.paths, 'path-app.json': chain(BOB, [FIRST, second(APP, { context: declared })]) } }])]);
    expect([mistaken.code, mistaken.out.includes(CANARY)]).toEqual([0, false]);
    expect(JSON.parse(mistaken.out)).toMatchObject({ notices: [{ code: 'contradicted-source-identity', scenarioId: 'a-two-paths', path: 'path-app.json', stepId: 's2', key: 'sts:SourceIdentity' }] });
    expect((await call(['check', '--scenarios', SCRATCH.fresh('absent')])).code).toBe(65);
    const output = SCRATCH.fresh('protocol.json');
    const args = ['protocol', '--image', imageFile(), '--scenario-set', set, '--id', 'invented', '--repetitions', '3', '--output', output];
    expect((await call(args)).code).toBe(0);
    expect(digest(readJson(output))).toBe(digest(readJson(at.protocol)));
    expect((await call(args)).code).toBe(65);
    for (const wrong of [[], ['gate'], ['check'], ['check', '--scenarios', 'x', '--labels', 'y'], ['protocol'], args.slice(0, -2), [...args, '--labels', 'x'], [...args.slice(0, 8), 'three', ...args.slice(9)], ['bench', ...args.slice(1)]]) expect((await call(wrong)).code).toBe(64);
    // Two repetitions say nothing about how much a time varies.
    expect((await call(['protocol', '--image', imageFile(), '--scenario-set', set, '--id', 'x', '--repetitions', '2', '--output', SCRATCH.fresh('p.json')])).code).toBe(65);
    expect((await call(['protocol', '--image', imageFile(), '--scenario-set', 'x', '--id', 'x', '--repetitions', '3', '--output', SCRATCH.fresh('p.json')])).code).toBe(65);
  });
});
