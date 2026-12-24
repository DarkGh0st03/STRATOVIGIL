// SPDX-License-Identifier: AGPL-3.0-or-later
/** The score of a gated run and its commands (M7b), on documents of runs that never happened. Labels are invented here and say nothing about the product. */
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { classificationBuildIdentity } from '../../src/application/build-info.js';
import { partsOfBuild } from '../../src/application/benchmark/protocol.js';
import { runScoring, SCORING_USAGE } from '../../src/application/scoring/host.js';
import { AnchorProof, LabelSet, PostRunEntry, PreRunEntry, ScoreReport } from '../../src/domain/index.js';
import { canonicalBytes, sha256Hex } from '../../src/foundation/index.js';
import { renderScore } from '../../src/reporting/index.js';
import { scoreOf, type ScoreInputs, type ScoreResult } from '../../src/scoring/index.js';
import { ROOT, Scratch } from '../application/m3-world.js';
import { freeze } from '../benchmark/bench-world.js';
import { chain } from '../benchmark/path-world.js';
import { LABELS, SCENARIOS, anchored, armOf, decided, digest, documents, hex, labelled, postEntry, preEntry, undecided, type Changes, type Documents } from './score-world.js';

const SCRATCH = new Scratch('score');
afterAll(() => { SCRATCH.dispose(); });

const codes = (r: ScoreResult): string[] => (r.ok ? ['ok'] : r.issues.map((i) => i.code));
const development = (d: Documents, over: Partial<ScoreInputs> = {}): ScoreResult => scoreOf({ ...d, anchor: null, ...over });
const reportOf = (r: ScoreResult): ScoreReport => {
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.report;
};
const HUMAN = { author: 'human', reviewer: 'ai-separate-context' };

describe('the report', () => {
  const report = reportOf(development(documents()));

  it('counts what was decided and settled, and lists every scenario', () => {
    expect(report.summary).toMatchObject({ opening: [], total: 4, counted: 2, provisional: 1, notEvaluable: 1 });
    expect(report.scenarios.list.map((s) => [s.scenarioId, s.state, s.label, s.reasons, s.arms?.sv.exposed ?? null, s.arms?.b1.exposed ?? null])).toEqual([
      ['a', 'counted', 'VALIDATED', [], 'VALIDATED', 'VALIDATED'],
      ['b', 'counted', 'REJECTED', [], 'REJECTED', 'VALIDATED'],
      ['c', 'provisional', 'CONDITIONAL', [], 'UNKNOWN', 'CONDITIONAL'],
      ['d', 'not-evaluable', 'UNKNOWN', ['aborted'], null, null],
    ]);
    expect(report.arms.sv.exposed.matrix.REJECTED).toEqual({ VALIDATED: 0, CONDITIONAL: 0, REJECTED: 1, UNKNOWN: 0 });
    expect(report.arms.b1.exposed.rates.overclaim).toEqual({ numerator: 1, denominator: 1, state: 'defined', scenarios: ['b'] });
    expect(report.disagreement.exposed.map((d) => d.scenarioId)).toEqual(['b', 'c']);
    expect(report.disagreement.engine.map((d) => d.scenarioId)).toEqual(['b', 'c']);
  });

  it('names what it was made of', () => {
    const d = documents();
    expect(report.provenance).toMatchObject({ protocolDigest: digest(d.protocol), scenarioSetDigest: hex('5'), labelSetDigest: digest(d.labels), sealedRunDigest: digest(d.sealed), gateRecordDigest: digest(d.gate), runSemanticDigest: hex('a'), author: 'project-member', reviewer: null, repetitions: 3, anchor: null });
  });

  it('says in every group how far run and labels can be relied on', () => {
    const groups = (r: ScoreReport): unknown[] => [r, r.provenance, r.summary, r.arms.sv, r.arms.b1, r.disagreement, r.resources, r.scenarios].map((g) => [g.status, g.labels]);
    expect(new Set(groups(report).map(String))).toEqual(new Set(['UNANCHORED, DEVELOPMENT,development data, not independent']));
    const of = (labels: Changes): ScoreReport => {
      const d = documents({ labels });
      return reportOf(scoreOf({ ...d, anchor: anchored(SCRATCH.fresh('repo'), d).proof }));
    };
    const independent = of(HUMAN);
    expect(new Set(groups(independent).map(String))).toEqual(new Set(['ANCHORED,declared independent, not proven']));
    expect(new Set(groups(of({})).map(String))).toEqual(new Set(['ANCHORED,development data, not independent']));
    expect(new Set(groups(of({ author: 'ai-separate-context' })).map(String))).toEqual(new Set(['ANCHORED,declared independent, not proven']));
    // In the text the standing is below every title.
    for (const r of [report, independent]) {
      const lines = renderScore(r).split('\n');
      const titles = lines.flatMap((l, i) => (/^-{5,}$/u.test(l) ? [i] : []));
      expect(titles).toHaveLength(7);
      for (const i of titles) expect(lines[i + 1]).toBe(`[${r.status}; labels: ${r.labels}]`);
    }
  });

  it('cannot be made with another standing in one group, or with numbers that are not those of the list', () => {
    const wrong = (over: Changes): boolean => ScoreReport.safeParse({ ...report, ...over }).success;
    expect(wrong({})).toBe(true);
    const other = { labels: 'declared independent, not proven' };
    for (const group of ['provenance', 'summary', 'disagreement', 'resources', 'scenarios'] as const) {
      expect([group, wrong({ [group]: { ...report[group], ...other } })]).toEqual([group, false]);
      expect([group, wrong({ [group]: { ...report[group], status: 'ANCHORED' } })]).toEqual([group, false]);
    }
    for (const arm of ['sv', 'b1'] as const) expect(wrong({ arms: { ...report.arms, [arm]: { ...report.arms[arm], ...other } } })).toBe(false);
    for (const field of ['total', 'counted', 'provisional', 'notEvaluable'] as const) expect([field, wrong({ summary: { ...report.summary, [field]: report.summary[field] + 1 } })]).toEqual([field, false]);
    // Every group at once, without what would have to go with it.
    const all = (standing: Changes, provenance: Changes = {}): boolean =>
      wrong({ ...standing, provenance: { ...report.provenance, ...standing, ...provenance }, summary: { ...report.summary, ...standing }, arms: { sv: { ...report.arms.sv, ...standing }, b1: { ...report.arms.b1, ...standing } }, disagreement: { ...report.disagreement, ...standing }, resources: { ...report.resources, ...standing }, scenarios: { ...report.scenarios, ...standing } });
    expect(all({})).toBe(true);
    expect(all({ status: 'ANCHORED' })).toBe(false);
    expect(all(other)).toBe(false);
    expect(all(other, { author: 'human' })).toBe(false);
    expect(all({}, { author: 'human' })).toBe(false);
    const list = report.scenarios.list.map((s) => (s.scenarioId === 'd' ? { ...s, arms: { sv: armOf('REJECTED'), b1: armOf('REJECTED') } } : s));
    expect(wrong({ scenarios: { ...report.scenarios, list } })).toBe(false);
  });

  it('opens with what has to be known before a number', () => {
    const textOf = (scenarios: readonly Changes[], labels: LabelSet['labels']): string[] => renderScore(reportOf(development(documents({ gate: { scenarios }, labels: { labels } })))).split('\n');
    const nothing = textOf([undecided('a')], [labelled('a', 'VALIDATED')]);
    expect(nothing[7]).toBe('No scenario is counted: nothing below measures anything.');
    expect(nothing.filter((l) => l.startsWith('- ') && l.endsWith(': not defined'))).toHaveLength(32);
    const unknown = textOf([decided('a', armOf('UNKNOWN', { engine: 'VALIDATED' }), 'VALIDATED')], [labelled('a', 'VALIDATED')]);
    expect(unknown[7]).toBe('Every outcome that the product exposes is UNKNOWN: it decided no scenario.');
    expect(unknown).toContain('  product: UNKNOWN (because of context-gap; the engine claimed VALIDATED)');
  });

  it('is written as counts, without a percentage, a single score or a ranking', () => {
    const text = renderScore(report);
    expect(text).toContain('- Overclaim: 1 of 1 (b)');
    expect(text).toContain('- Overclaim: 0 of 1\n');
    expect(text).toContain('- False reassurance: 0 of 1\n');
    expect(text).toContain('- Unjustified refusal: not defined');
    expect(text).toContain('- b: product REJECTED, baseline VALIDATED');
    expect(text).toContain('- d: not-evaluable, aborted\n  label: UNKNOWN\n');
    expect(text).toContain('labels written by: project-member; read by: nobody else (as declared)');
    expect(text).toContain('  baseline: CONDITIONAL (depends on aws:x)');
    expect(text).not.toMatch(/%|\bper cent\b|\baccura|\bprecision\b|\brecall\b|\bbetter\b|\bworse\b|\bbest\b|\bsuperior|\bwins?\b|\boutperform|\baverage\b|\bmean\b/iu);
    const names = (v: unknown): string[] => (typeof v === 'object' && v !== null ? Object.entries(v).flatMap(([k, x]) => [k, ...names(x)]) : []);
    expect(names(report).filter((n) => /score$|accuracy|average|rank|total.*rate/iu.test(n))).toEqual([]);
    // The baseline calls one refuted scenario valid: rows and columns cannot be exchanged.
    const lines = text.slice(text.indexOf('Results of the baseline')).split('\n').map((l) => l.trim().replace(/ +/gu, ' '));
    const at = lines.indexOf('label VALIDATED CONDITIONAL REJECTED UNKNOWN');
    expect(lines.slice(at + 1, at + 5)).toEqual(['VALIDATED 1 0 0 0', 'CONDITIONAL 0 0 0 0', 'REJECTED 1 0 0 0', 'UNKNOWN 0 0 0 0']);
  });

  it('has every repetition of what the run took, and says when a value is missing', () => {
    const used = (userMicros: number, maxRssBytes: number): Changes => ({ source: 'reported by the process', userMicros, systemMicros: 500_000, maxRssBytes });
    const of = (scenarioId: string, repetition: number, command: string, wallMs: number | null, resources: Changes | null, outputBytes: number | null): Changes => ({ scenarioId, repetition, command, path: command === 'ingest' ? null : 'p', ending: 'exited', exitCode: 0, wallMs, resources, outputBytes });
    const MiB = 2 ** 20;
    const measurements = [
      of('a', 1, 'ingest', 1000, used(500_000, 100 * MiB), 2048),
      of('a', 1, 'classify-path', 2000, used(1_500_000, 300 * MiB), 1024),
      of('a', 1, 'verify', 1500, used(500_000, 200 * MiB), 1024),
      of('a', 1, 'baseline', 1200, used(700_000, 150 * MiB), 512),
      of('a', 2, 'baseline', 1300, null, 512),
      of('a', 2, 'classify-path', 2000, used(1_500_000, 300 * MiB), 1024),
      of('a', 2, 'verify', 1500, null, 1024),
    ];
    const environment = { platform: 'linux', cpu: 'a processor', cpus: 4, memoryBytes: 2 ** 34, engine: '29', operatingSystem: 'an os', kernel: '6', cgroupVersion: '2' };
    const r = reportOf(development(documents({ gate: { measurements, environments: [environment] } })));
    expect(r.resources.list).toEqual([
      { scenarioId: 'a', part: 'shared', repetition: 1, commands: 1, wallMs: 1000, processorMicros: 1_000_000, peakMemoryBytes: 100 * MiB, outputBytes: 2048 },
      { scenarioId: 'a', part: 'sv', repetition: 1, commands: 2, wallMs: 3500, processorMicros: 3_000_000, peakMemoryBytes: 300 * MiB, outputBytes: 2048 },
      { scenarioId: 'a', part: 'b1', repetition: 1, commands: 1, wallMs: 1200, processorMicros: 1_200_000, peakMemoryBytes: 150 * MiB, outputBytes: 512 },
      { scenarioId: 'a', part: 'b1', repetition: 2, commands: 1, wallMs: 1300, processorMicros: null, peakMemoryBytes: null, outputBytes: 512 },
      { scenarioId: 'a', part: 'sv', repetition: 2, commands: 2, wallMs: 3500, processorMicros: null, peakMemoryBytes: null, outputBytes: 2048 },
    ]);
    const text = renderScore(r);
    expect(text).toContain('- a, product: wall 3.5, 3.5 s; processor 3.0, not measured s; peak 300.0, not measured MiB; output 2.0, 2.0 KiB');
    expect(text).toContain('environment: a processor, 4 processors, 16.0 GiB, linux; engine 29 on an os, kernel 6, cgroup 2');
    expect(text).not.toContain('more than one environment');
    expect(renderScore(reportOf(development(documents({ gate: { measurements, environments: [environment, { ...environment, cpus: 8 }] } }))))).toContain('more than one environment');
  });

  it('says which command gave no result, and how it ended', () => {
    const step = (scenarioId: string, command: string, over: Changes): Changes => ({ scenarioId, repetition: 2, command, path: 'p.json', ending: 'exited', exitCode: 0, wallMs: 1, resources: null, outputBytes: 1, ...over });
    const measurements = [step('a', 'verify', { exitCode: 76 }), step('d', 'classify-path', {}), step('d', 'baseline', { exitCode: 70 }), step('d', 'ingest', { path: null, ending: 'time-limit', exitCode: null }), step('d', 'verify', { ending: 'unusable-output' })];
    const r = reportOf(development(documents({ gate: { measurements } })));
    expect(r.scenarios.list.map((s) => s.stopped)).toEqual([[], [], [], [
      { repetition: 2, command: 'baseline', path: 'p.json', ending: 'exited', exitCode: 70 },
      { repetition: 2, command: 'ingest', path: null, ending: 'time-limit', exitCode: null },
      // It ended well, and what it left could not be used.
      { repetition: 2, command: 'verify', path: 'p.json', ending: 'unusable-output', exitCode: 0 },
    ]]);
    const text = renderScore(r);
    expect(text).toContain('- d: not-evaluable, aborted\n  label: UNKNOWN\n  no result: baseline of p.json, repetition 2, exited with exit code 70\n  no result: ingest, repetition 2, time-limit\n');
    expect(text.match(/no result: /gu)).toHaveLength(3);
  });

  it('repeats nothing of the labels beyond the label and its key', () => {
    const canary = 'canary-51c0';
    const labels = LABELS.map((l) => ({ ...l, assumptions: [canary], sources: [{ url: `https://example.org/${canary}`, readAt: '2026-01-01T00:00:00Z' }], rationaleSha256: hex('c') }));
    const d = documents({ labels: { labels, nonce: hex('d') } });
    const r = reportOf(development(d));
    for (const text of [JSON.stringify(r), renderScore(r)]) for (const secret of [canary, hex('c'), hex('d')]) expect(text).not.toContain(secret);
  });
});

describe('a score is refused, without a number', () => {
  it('when labels of an independent author come without an anchor', () => {
    for (const author of ['human', 'ai-separate-context']) expect(codes(development(documents({ labels: { author } })))).toEqual(['not-development-data']);
  });

  it('when the documents do not belong together', () => {
    const cases: readonly (readonly [Parameters<typeof documents>[0], string])[] = [
      [{ gate: { protocolDigest: hex('f') } }, 'other-protocol'],
      [{ sealed: { protocolDigest: hex('f') } }, 'other-protocol'],
      [{ gate: { sealedRunDigest: hex('f') } }, 'other-sealed-run'],
      [{ gate: { scenarioSetDigest: hex('f') } }, 'other-scenario-set'],
      [{ labels: { scenarioSetDigest: hex('f') } }, 'other-scenario-set'],
      [{ protocol: { metricsVersion: '9' } }, 'other-metrics-version'],
      [{ gate: { build: { product: 'q', verifierVersion: '1', lockfileSha256: hex('1'), evaluatorIntegrity: 'i', distributionSha256: hex('2') } } }, 'other-build'],
    ];
    for (const [over, code] of cases) expect([over, codes(development(documents(over)))]).toEqual([over, [code]]);
  });

  it('when the gate found the run invalid, also with an anchor', () => {
    const run = { status: 'INVALID', reasons: [{ code: 'other-image', scenarioId: null, repetition: null, command: null }], moreReasons: 0 };
    const d = documents({ gate: { run, semanticDigest: null, scenarios: [] }, labels: HUMAN });
    const r = scoreOf({ ...d, anchor: anchored(SCRATCH.fresh('invalid'), d).proof });
    expect(r).toEqual({ ok: false, issues: [{ code: 'run-invalid', message: 'the gate found the run invalid: other-image' }] });
  });

  it('when scenarios and labels do not go together one to one, also for one that is not evaluable', () => {
    const labels = (list: LabelSet['labels']): string[] => codes(development(documents({ labels: { labels: list } })));
    expect(labels(LABELS.slice(1))).toEqual(['label-missing']);
    expect(labels(LABELS.slice(0, 3))).toEqual(['label-missing']);
    expect(labels([...LABELS, labelled('e', 'VALIDATED')])).toEqual(['label-without-scenario']);
    expect(labels([...LABELS, ...LABELS.slice(0, 1)])).toEqual(['label-twice']);
  });

  it('when the anchor is not about these documents', () => {
    const d = documents({ labels: HUMAN });
    const { proof } = anchored(SCRATCH.fresh('about'), d);
    expect(codes(scoreOf({ ...d, anchor: proof }))).toEqual(['ok']);
    const changed = LabelSet.parse({ ...d.labels, labels: LABELS.map((l, i) => (i === 0 ? labelled('a', 'REJECTED') : l)) });
    expect(codes(scoreOf({ ...d, labels: changed, anchor: proof }))).toEqual(['other-label-set']);
    // An anchor is checked for development data too.
    expect(codes(scoreOf({ ...documents(), anchor: proof }))).toEqual(['other-label-set']);
    const other = documents({ labels: HUMAN, gate: { scenarios: SCENARIOS.map((s, i) => (i === 0 ? decided('a', 'REJECTED', 'REJECTED') : s)) } });
    expect(codes(scoreOf({ ...other, anchor: proof }))).toEqual(['other-gate-record']);
  });
});

describe('the commands of the custodian', () => {
  const call = async (args: readonly string[]): Promise<{ readonly code: number; readonly out: string; readonly error: string }> => {
    const text = { out: '', error: '' };
    const code = await runScoring(args, { out: (t) => { text.out += t; }, error: (t) => { text.error += t; } });
    return { code, ...text };
  };
  const saved = (name: string, value: unknown): string => {
    const file = SCRATCH.fresh(name);
    writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value));
    return file;
  };
  const ROLE = 'arn:aws:iam::111111111111:role/invented';
  const refusals = (error: string): string[] => (JSON.parse(error) as { issues: { code: string }[] }).issues.map((i) => i.code);
  /** Documents of a run of the build that is here. */
  const ofThisBuild = async (labels: Changes = {}): Promise<Documents> => documents({ protocol: await partsOfBuild(), gate: { build: await classificationBuildIdentity() }, labels });
  const files = (d: Documents): Record<'protocol' | 'sealed' | 'gate' | 'labels', string> => ({ protocol: saved('p.json', d.protocol), sealed: saved('s.json', d.sealed), gate: saved('g.json', d.gate), labels: saved('l.json', d.labels) });
  const scoreArgs = (f: ReturnType<typeof files>, output: string, last: readonly string[] = ['--development']): string[] => ['score', '--protocol', f.protocol, '--sealed', f.sealed, '--gate', f.gate, '--labels', f.labels, '--output', output, ...last];

  it('make the two entries, and score the run with the proof of their commits', async () => {
    const d = await ofThisBuild(HUMAN);
    const f = files(d);
    const [pre, post] = [SCRATCH.fresh('pre.json'), SCRATCH.fresh('post.json')];
    expect((await call(['pre-run', '--protocol', f.protocol, '--label-set', digest(d.labels), '--output', pre])).code).toBe(0);
    expect(PreRunEntry.parse(JSON.parse(readFileSync(pre, 'utf8')))).toEqual(preEntry(d));
    const { proof, pre: commit } = anchored(SCRATCH.fresh('repo'), d);
    expect((await call(['post-run', '--pre-run-commit', commit, '--sealed', f.sealed, '--gate', f.gate, '--output', post])).code).toBe(0);
    expect(PostRunEntry.parse(JSON.parse(readFileSync(post, 'utf8')))).toEqual(postEntry(d, commit));

    const output = SCRATCH.fresh('report.json');
    const done = await call(scoreArgs(f, output, ['--anchor', saved('anchor.json', proof)]));
    expect([done.code, done.error]).toEqual([0, '']);
    const bytes = readFileSync(output);
    const report = ScoreReport.parse(JSON.parse(bytes.toString('utf8')));
    const canonical = canonicalBytes(report);
    expect(canonical.ok && sha256Hex(canonical.value)).toBe(sha256Hex(bytes));
    expect(report.status).toBe('ANCHORED');
    expect(done.out).toBe(renderScore(report));
    expect(done.out).toContain(`before the run ${commit}`);
    expect(done.out).toContain("also in the ledger's history, not read: README.md\n");
    // The file is new, or nothing is written.
    const again = await call(scoreArgs(f, output));
    expect([again.code, again.out]).toEqual([65, '']);
  });

  it('refuse a score without a report and without a number', async () => {
    const d = await ofThisBuild(HUMAN);
    const f = files(d);
    const output = SCRATCH.fresh('none.json');
    const tried = async (args: readonly string[]): Promise<string[]> => {
      const r = await call(args);
      expect([r.code, r.out, existsSync(output)]).toEqual([65, '', false]);
      return refusals(r.error);
    };
    expect(await tried(scoreArgs(f, output))).toEqual(['not-development-data']);
    expect(await tried(scoreArgs(f, output, ['--anchor', saved('a.json', '{}')]))).toEqual(['malformed']);
    expect(await tried(scoreArgs({ ...f, sealed: SCRATCH.fresh('absent') }, output))).toHaveLength(1);
    const canary = 'canary-93ab';
    const bad = await call(scoreArgs({ ...f, labels: saved('l.json', { ...d.labels, [canary]: canary }) }, output));
    expect([bad.code, bad.error.includes(canary), refusals(bad.error)]).toEqual([65, false, ['malformed']]);
    // A protocol of another build, with documents that agree with it.
    const old = documents();
    expect(await tried(scoreArgs(files(old), output))).toContain('other-protocol');
  });

  it('refuse an entry for documents that do not belong together', async () => {
    const f = files(await ofThisBuild());
    const output = SCRATCH.fresh('entry.json');
    const others = files(documents({ sealed: { files: [{ name: 'x', size: 1, sha256: hex('1') }] } }));
    const pre = await call(['pre-run', '--protocol', f.protocol, '--label-set', 'x', '--output', output]);
    expect([pre.code, refusals(pre.error)]).toEqual([65, ['malformed']]);
    const post = async (commit: string, sealed: string): Promise<string[]> => refusals((await call(['post-run', '--pre-run-commit', commit, '--sealed', sealed, '--gate', f.gate, '--output', output])).error);
    expect(await post('a'.repeat(40), others.sealed)).toEqual(['other-sealed-run']);
    expect(await post('a'.repeat(39), f.sealed)).toEqual(['malformed']);
    expect(existsSync(output)).toBe(false);
  });

  it('check labels before they are closed, and tell only their digest', async () => {
    // Files that no command could ingest: a set is checked for its form only.
    const fixture = SCRATCH.fresh('fixture');
    mkdirSync(fixture);
    for (const name of ['bundle.json', 'ingest-config.json']) writeFileSync(path.join(fixture, name), '{}');
    const scenarios = freeze(['a', 'b'].map((id) => ({ id, fixture, groups: null, paths: { 'path.json': chain(ROLE, [{ id: 's1', from: ROLE, to: ROLE }]) }, profile: { acquisition: [], deliberate: [] } })));
    const scenarioSetDigest = digest(JSON.parse(readFileSync(path.join(scenarios, 'set.json'), 'utf8')));
    const checked = async (labels: Changes): Promise<Awaited<ReturnType<typeof call>>> => call(['check-labels', '--labels', saved('l.json', { ...documents().labels, scenarioSetDigest, ...labels }), '--scenarios', scenarios]);
    const both = [labelled('a', 'VALIDATED'), labelled('b', 'REJECTED')];
    const good = await checked({ labels: both });
    expect([good.code, good.error]).toEqual([0, '']);
    expect(JSON.parse(good.out)).toEqual({ result: 'label-set-usable', command: 'check-labels', scenarioSetDigest, labelSetDigest: digest({ ...documents().labels, scenarioSetDigest, labels: both }) });
    for (const [labels, code] of [[{ labels: both.slice(1) }, 'label-missing'], [{ labels: [...both, labelled('c', 'UNKNOWN')] }, 'label-without-scenario'], [{ labels: [...both, ...both] }, 'label-twice'], [{ labels: both, scenarioSetDigest: hex('f') }, 'other-scenario-set'], [{}, 'label-without-scenario']] as const) {
      const r = await checked(labels);
      expect([r.code, r.out]).toEqual([65, '']);
      expect(refusals(r.error)).toContain(code);
      expect(r.error).not.toMatch(/VALIDATED|REJECTED|UNKNOWN/u);
    }
  });

  it('record an invalid run too', async () => {
    const run = { status: 'INVALID', reasons: [{ code: 'other-image', scenarioId: null, repetition: null, command: null }], moreReasons: 0 };
    const f = files(documents({ gate: { run, semanticDigest: null, scenarios: [] } }));
    const r = await call(['post-run', '--pre-run-commit', 'a'.repeat(40), '--sealed', f.sealed, '--gate', f.gate, '--output', SCRATCH.fresh('e.json')]);
    expect([r.code, (JSON.parse(r.out) as Changes)['run']]).toEqual([0, 'INVALID']);
  });

  it('take exactly their arguments', async () => {
    const f = { protocol: 'p', sealed: 's', gate: 'g', labels: 'l' };
    const wrong: readonly (readonly string[])[] = [
      [],
      ['gate'],
      ['score'],
      scoreArgs(f, 'o', []),
      scoreArgs(f, 'o', ['--development', '--development']),
      scoreArgs(f, 'o', ['--development', '--development', '--anchor', 'a']),
      scoreArgs(f, 'o', ['--development', '--anchor', 'a']),
      scoreArgs(f, 'o', ['--anchor']),
      scoreArgs(f, 'o').slice(0, -3),
      ['check-labels', '--labels', 'l'],
      ['pre-run', '--protocol', 'p', '--label-set', 'l'],
      ['pre-run', '--protocol', 'p', '--labels', 'l', '--output', 'o'],
      ['pre-run', '--protocol', 'p', '--label-set', 'l', '--output', 'o', '--development'],
      ['post-run', '--sealed', 's', '--gate', 'g', '--output', 'o'],
    ];
    for (const args of wrong) expect([args, (await call(args)).code]).toEqual([args, 64]);
    expect(await call(['--help'])).toEqual({ code: 0, out: `${SCORING_USAGE.join('\n')}\n`, error: '' });
  });
});

describe('labels', () => {
  /** Every module below an entry of `src`, by its imports. */
  const reached = (entry: string): Set<string> => {
    const seen = new Set<string>();
    const pending = [path.join(ROOT, 'src', entry)];
    for (let file = pending.pop(); file !== undefined; file = pending.pop()) {
      if (seen.has(file)) continue;
      seen.add(file);
      for (const [, target = ''] of readFileSync(file, 'utf8').matchAll(/(?:from|import\()\s*'(\.[^']+)\.js'/gu)) pending.push(path.join(path.dirname(file), `${target}.ts`));
    }
    return new Set([...seen].map((f) => path.relative(path.join(ROOT, 'src'), f).split(path.sep).join('/')));
  };

  it('are read by one directory of the application, which no other program reaches', () => {
    const directory = 'application/scoring/';
    expect([...reached('application/scoring/main.ts')]).toContain(`${directory}score.ts`);
    for (const entry of ['application/main.ts', 'application/benchmark/main.ts', 'application/confinement/main.ts']) {
      const files = reached(entry);
      expect(files.size).toBeGreaterThan(50);
      expect([...files].filter((f) => f.startsWith(directory))).toEqual([]);
    }
    const naming = (readdirSync(path.join(ROOT, 'src'), { recursive: true }) as string[]).map((f) => f.split(path.sep).join('/')).filter((f) => f.endsWith('.ts') && /\bLabelSet\b/u.test(readFileSync(path.join(ROOT, 'src', f), 'utf8')));
    expect(naming.sort()).toEqual(['application/scoring/score.ts', 'domain/label-set.ts', 'scoring/metrics.ts', 'scoring/score.ts']);
  });

  it('have a proof whose contract has no place for them', () => {
    const d = documents();
    const { proof } = anchored(SCRATCH.fresh('place'), d);
    expect(AnchorProof.safeParse({ ...proof, labels: [] }).success).toBe(false);
  });
});
