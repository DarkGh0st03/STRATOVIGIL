// SPDX-License-Identifier: AGPL-3.0-or-later
/** The plan of a benchmark run, and the steps of a run against it and against the records of their confinement (M7b). */
import { describe, expect, it } from 'vitest';
import { confinementProblems, endOf, followsPlan, placeOfStep, planOf, stepBefore, type FoundStep } from '../../src/benchmark/index.js';
import { BENCHMARK_COMMANDS, BENCHMARK_JOURNAL_SCHEMA, BenchmarkJournal, ConfinedStepRecord, type BenchmarkProtocol } from '../../src/domain/index.js';

const hex = (c: string): string => c.repeat(64);
const build = { product: 'p', verifierVersion: '1', lockfileSha256: hex('1'), evaluatorIntegrity: 'i', distributionSha256: hex('2') };
const image = { id: 'sha256:x', distribution: hex('3'), contentSha256: hex('4') };
const protocol = { image, builds: { wrapper: build, classification: { ...build, distributionSha256: hex('5') } }, confinement: BENCHMARK_COMMANDS.map((command, i) => ({ command, profileSha256: hex(String(i + 6)) })) } as unknown as BenchmarkProtocol;

const SET = [{ scenarioId: 'a', paths: ['one', 'two'] }, { scenarioId: 'b', paths: ['one'] }];
const PLAN = planOf(SET, 3);
type Changes = Readonly<Record<string, unknown>>;
const recordFor = (command: string, over: Changes = {}): ConfinedStepRecord =>
  ConfinedStepRecord.parse({
    schema: 'stratovigil.confinement-record/v0.2',
    profile: { version: 'v', command, limits: {} },
    profileSha256: protocol.confinement.find((c) => c.command === command)?.profileSha256,
    inputs: [{ role: 'workspace', sha256: hex('a') }, { role: 'path', sha256: hex('b') }],
    image,
    build,
    comparison: 'conforms',
    outputs: { file: hex('c'), bytes: 1 },
    ending: 'exited',
    exitCode: 0,
    ...over,
  });
const good = (command: string): FoundStep => ({ record: recordFor(command), inputs: [{ role: 'path', sha256: hex('b') }, { role: 'workspace', sha256: hex('a') }], left: { file: hex('c'), bytes: 1 } });
const NONE: FoundStep = { record: null, inputs: [], left: null };
const FAILED = { outputs: null, exitCode: 65 };
/** The steps of the whole plan as they should be, with some replaced: `pass/step`. */
const found = (over: Readonly<Record<string, FoundStep>> = {}): FoundStep[][] => PLAN.map((p, i) => p.steps.map((s, j) => over[`${String(i)}/${String(j)}`] ?? good(s.command)));
const codes = (over: Readonly<Record<string, FoundStep>>): string[] => confinementProblems(PLAN, found(over), protocol).map((r) => `${r.code} ${r.scenarioId ?? ''} ${String(r.repetition)} ${r.command ?? ''}`);
const withRecord = (command: string, over: Changes, left: FoundStep['left'] = good(command).left): FoundStep => ({ ...good(command), record: recordFor(command, over), left });

describe('the plan', () => {
  it('runs every scenario once before any again, and changes the arm that goes first', () => {
    expect(PLAN.map((p) => [p.scenarioId, p.scenario, p.repetition])).toEqual([['a', 0, 1], ['b', 1, 1], ['a', 0, 2], ['b', 1, 2], ['a', 0, 3], ['b', 1, 3]]);
    const steps = (i: number): string[] => PLAN[i]?.steps.map((s) => `${s.command}${s.path === null ? '' : ` ${s.path.name}`}`) ?? [];
    const sv = ['ingest', 'classify-path one', 'verify one', 'baseline one'];
    expect([steps(1), steps(3), steps(5)]).toEqual([sv, ['ingest', 'baseline one', 'classify-path one', 'verify one'], sv]);
    expect(steps(0)).toEqual([...sv, 'classify-path two', 'verify two', 'baseline two']);
  });

  it('gives every step a place of its own, and the step it needs', () => {
    const places = PLAN.flatMap((p) => p.steps.map((s) => placeOfStep(p, s)));
    expect(new Set(places).size).toBe(places.length);
    expect(places.slice(0, 5)).toEqual(['passes/001/1/ingest', 'passes/001/1/01-classify-path', 'passes/001/1/01-verify', 'passes/001/1/01-baseline', 'passes/001/1/02-classify-path']);
    const needs = (i: number): number[] => PLAN[i]?.steps.map((s) => stepBefore(PLAN[i]?.steps ?? [], s)) ?? [];
    expect([needs(0), needs(2)]).toEqual([[-1, 0, 1, 0, 0, 4, 0], [-1, 0, 0, 2, 0, 0, 5]]);
  });

  it('is followed by a journal with the same passes and steps in the same order, and by no other', () => {
    type Pass = BenchmarkJournal['passes'][number];
    const journal = (change: (p: Pass[]) => Pass[] = (p) => p): BenchmarkJournal => BenchmarkJournal.parse({ schema: BENCHMARK_JOURNAL_SCHEMA, protocolDigest: hex('0'), passes: change(PLAN.map((p) => ({ scenarioId: p.scenarioId, repetition: p.repetition, steps: p.steps.map((s) => ({ command: s.command, path: s.path?.name ?? null, record: null })) }))) });
    expect(followsPlan(journal(), PLAN)).toBe(true);
    const inFirst = (change: (s: Pass['steps']) => Pass['steps']) => (p: Pass[]): Pass[] => p.map((x, i) => (i === 0 ? { ...x, steps: change(x.steps) } : x));
    const changes: readonly ((p: Pass[]) => Pass[])[] = [
      (p) => p.slice(1),
      (p) => p.slice(0, -1),
      (p) => [...p, ...p.slice(0, 1)],
      (p) => [...p].reverse(),
      (p) => p.map((x) => ({ ...x, scenarioId: 'z' })),
      (p) => p.map((x) => ({ ...x, repetition: 1 })),
      inFirst((s) => s.slice(0, -1)),
      inFirst((s) => [...s].reverse()),
      inFirst((s) => s.map((x) => ({ ...x, path: x.path === null ? null : 'one' }))),
      inFirst((s) => s.map((x) => ({ ...x, command: 'ingest' as const }))),
    ];
    for (const [i, change] of changes.entries()) expect([i, followsPlan(journal(change), PLAN)]).toEqual([i, false]);
  });
});

describe('how a step ended', () => {
  it('is a result, a refused input, a stop, or nothing', () => {
    expect(endOf(null)).toBe('not-run');
    expect(endOf(recordFor('verify'))).toBe('result');
    // A completed verification with status FAILED has a result.
    expect(endOf(recordFor('verify', { exitCode: 76 }))).toBe('result');
    expect(endOf(recordFor('ingest', FAILED))).toBe('protocol-defect');
    for (const over of [{ outputs: null, exitCode: 70 }, { outputs: null, exitCode: 74 }, { outputs: null, ending: 'timeout', exitCode: 65 }, { outputs: null, ending: 'something-new', exitCode: 137 }]) expect(endOf(recordFor('ingest', over))).toBe('aborted');
  });
});

describe('the records of a run', () => {
  it('cover it when each names what its step was given and left', () => {
    expect(codes({})).toEqual([]);
    // With nothing at all, every pass lacks its first step, and what needs it is not run.
    expect(confinementProblems(PLAN, [], protocol).map((r) => r.command)).toEqual(PLAN.map(() => 'ingest'));
  });

  it.each<readonly [string, string, FoundStep]>([
    ['there is none', 'no-record', NONE],
    ['there is an output and no record', 'no-record', { ...good('verify'), record: null }],
    ['it is of another command', 'other-profile', withRecord('verify', { profile: { command: 'classify-path' } })],
    ['it is of other limits', 'other-profile', withRecord('verify', { profileSha256: hex('0') })],
    ['it has no digest of its profile', 'other-profile', withRecord('verify', { profileSha256: undefined })],
    ['the image is another', 'other-image', withRecord('verify', { image: { ...image, contentSha256: hex('0') } })],
    ['the wrapper is another', 'other-build', withRecord('verify', { build: protocol.builds.classification })],
    ['it has no build', 'other-build', withRecord('verify', { build: undefined })],
    ['an input is another', 'other-input', withRecord('verify', { inputs: [{ role: 'workspace', sha256: hex('0') }, { role: 'path', sha256: hex('b') }] })],
    ['an input is missing', 'other-input', withRecord('verify', { inputs: [{ role: 'workspace', sha256: hex('a') }] })],
    ['there is one input more', 'other-input', withRecord('verify', { inputs: [...recordFor('verify').inputs, { role: 'x', sha256: hex('0') }] })],
    ['two inputs are exchanged', 'other-input', withRecord('verify', { inputs: [{ role: 'workspace', sha256: hex('b') }, { role: 'path', sha256: hex('a') }] })],
    ['the output is another', 'other-output', withRecord('verify', { outputs: { file: hex('0'), bytes: 1 } })],
    ['the output is gone', 'other-output', { ...good('verify'), left: null }],
    ['the command failed and left something', 'other-output', withRecord('verify', { outputs: null, exitCode: 70 })],
  ])('do not cover a step when %s', (_name, code, step) => {
    expect(codes({ '0/2': step })).toEqual([`${code} a 1 verify`]);
  });

  it('are not needed for what follows a failure, which leaves nothing', () => {
    const failed = withRecord('ingest', FAILED, null);
    const after = (n: number, step: FoundStep = NONE): Record<string, FoundStep> => Object.fromEntries(Array.from({ length: n }, (_, i) => [`1/${String(i + 1)}`, step]));
    expect(codes({ '1/0': failed, ...after(3) })).toEqual([]);
    expect(codes({ '1/0': failed, ...after(3, { ...NONE, left: { file: hex('c'), bytes: 1 } }) })).toEqual(['classify-path', 'verify', 'baseline'].map((c) => `other-plan b 1 ${c}`));
    expect(codes({ '1/0': failed, ...after(3, good('verify')) })).toEqual(['other-plan b 1 classify-path', 'other-plan b 1 baseline']);
    // A failure of one path or arm excuses nothing else.
    expect(codes({ '0/1': withRecord('classify-path', FAILED, null), '0/2': NONE })).toEqual([]);
    expect(codes({ '0/1': withRecord('classify-path', FAILED, null), '0/2': NONE, '0/3': NONE, '0/5': NONE })).toEqual(['no-record a 1 baseline', 'no-record a 1 verify']);
  });

  it('say little of a run whose engine was lost, and then there is no result', () => {
    const lost = { ending: 'lost', outputs: null, profileSha256: undefined, build: undefined, exitCode: undefined };
    expect(codes({ '0/2': withRecord('verify', lost, null) })).toEqual([]);
    expect(endOf(recordFor('verify', lost))).toBe('aborted');
    expect(codes({ '0/2': withRecord('verify', { ...lost, outputs: { file: hex('c'), bytes: 1 } }) })).toEqual(['other-profile a 1 verify', 'other-build a 1 verify']);
    expect(codes({ '0/2': withRecord('verify', { ...lost, profile: { command: 'ingest' } }, null) })).toEqual(['other-profile a 1 verify']);
  });
});
