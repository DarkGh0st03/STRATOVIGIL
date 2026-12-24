// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `bench` on the host (M7b; FR29, FR34, FR35, SEC06): runs the plan of a
 * protocol as a sequence of confined commands, each in a container of its
 * own, and has the results sealed by the last one. It reads no result and
 * concludes nothing. A command that fails is part of the results and does not
 * stop the others. A command that could not be confined stops everything, and
 * then there is nothing to seal.
 */
import { mkdir, readFile, readdir, stat } from 'node:fs/promises';
import path from 'node:path';
import { contradictedIdentities, endOf, placeOfPass, placeOfStep, planOf, stepBefore, type PlannedPass, type PlannedStep } from '../../benchmark/index.js';
import { ARTEFACT_JSON_LIMITS, BENCHMARK_JOURNAL_SCHEMA, BenchmarkJournal, ConfinedStepRecord, JOURNAL_FILE, type BenchmarkProtocol } from '../../domain/index.js';
import { decodeJson } from '../../foundation/index.js';
import type { ContainerRuntime } from '../../ports/container-runtime.js';
import { runConfined } from '../confinement/command.js';
import { fail } from '../path-common.js';
import type { CommandOutcome } from '../validate.js';
import { partsOfBuild, protocolOf, readImage, readProtocol, requireSame } from './protocol.js';
import { RECORDS, commandOutcome, writeDocument } from './results.js';
import { digestOrFail, loadScenarios, type LoadedScenario } from './scenarios.js';

export interface BenchOptions {
  readonly image: string;
  readonly protocol: string;
  readonly scenarios: string;
  /** A directory that does not exist yet. */
  readonly results: string;
  /** A file that does not exist yet, outside the results. */
  readonly sealed: string;
  /** Directory for the confinement record of the seal, which cannot be in what it seals. */
  readonly records: string;
}
export interface BenchDependencies {
  readonly runtime: ContainerRuntime;
  /** What the person at the host is told while it runs. */
  readonly progress: (line: string) => void;
  readonly signal?: AbortSignal;
  /** Test seam: the product build of the wrapper. */
  readonly distribution?: string;
}

/** Endings that say something about the host or its user, and nothing about the command. */
const STOPS = ['interrupted', 'not-written'];

type Confine = (records: string, args: readonly string[]) => Promise<{ readonly sha256: string; readonly record: ConfinedStepRecord }>;

/** Runs one confined command and returns the one record it left. */
function confinedBy({ image }: BenchOptions, dependencies: BenchDependencies): Confine {
  return async (records, args) => {
    const names = async (): Promise<string[]> => readdir(records).catch(() => []);
    const before = new Set(await names());
    const said: string[] = [];
    const code = await runConfined(['--image', image, '--records', records, ...args], {
      runtime: dependencies.runtime,
      io: { out: () => undefined, error: (text) => { said.push(text); } },
      ...(dependencies.signal === undefined ? {} : { signal: dependencies.signal }),
      ...(dependencies.distribution === undefined ? {} : { distribution: dependencies.distribution }),
    });
    const [name, ...others] = (await names()).filter((n) => !before.has(n));
    const decoded = name === undefined || others.length > 0 ? null : decodeJson(await readFile(path.join(records, name)), ARTEFACT_JSON_LIMITS);
    const record = ConfinedStepRecord.safeParse(decoded?.ok === true ? decoded.value : null);
    if (name === undefined || !record.success || STOPS.includes(record.data.ending)) return fail('store-error', 'confinement', { code: 'stopped', message: `a command was not run to an end of its own (exit code ${String(code)}): ${said.join('').slice(-2048)}` });
    return { sha256: path.basename(name, '.json'), record: record.data };
  };
}

/** The arguments of a step, on the outputs of the steps before it. */
function argumentsOf(step: PlannedStep, place: string, { files }: LoadedScenario, before: { readonly place: string; readonly run: string } | null): string[] {
  const over = before === null ? [] : ['--workspace', before.place, '--run', before.run];
  const declared = step.path === null ? [] : ['--path', files.path(step.path.name), ...(files.groups === null ? [] : ['--group-fixture', files.groups.fixture, '--group-config', files.groups.config])];
  switch (step.command) {
    case 'ingest':
      return ['--new-workspace', place, step.command, '--fixture', files.evidence, '--config', files.config];
    case 'classify-path':
      return ['--new-workspace', place, step.command, ...over, ...declared];
    case 'verify':
      return ['--new-workspace', place, step.command, ...over];
    case 'baseline':
      return [step.command, ...over, ...declared, '--output', place];
  }
}

async function runPass(pass: PlannedPass, scenario: LoadedScenario, results: string, confine: Confine): Promise<BenchmarkJournal['passes'][number]> {
  await mkdir(path.join(results, placeOfPass(pass)), { recursive: true });
  const ran: (ConfinedStepRecord | null)[] = [];
  const steps = [];
  for (const step of pass.steps) {
    const at = stepBefore(pass.steps, step);
    const needed = at < 0 ? undefined : pass.steps[at];
    const given = ran[at] ?? null;
    const run = given?.outputs !== null && given !== null && 'run' in given.outputs ? given.outputs.run : null;
    const before = needed === undefined || run === null || endOf(given) !== 'result' ? null : { place: path.join(results, placeOfStep(pass, needed)), run };
    const blocked = needed !== undefined && before === null;
    const left = blocked ? null : await confine(path.join(results, RECORDS), argumentsOf(step, path.join(results, placeOfStep(pass, step)), scenario, before));
    ran.push(left?.record ?? null);
    steps.push({ command: step.command, path: step.path?.name ?? null, record: left?.sha256 ?? null });
  }
  return { scenarioId: pass.scenarioId, repetition: pass.repetition, steps };
}

/** `bench`: the plan of the protocol, and then the seal. */
export function bench(options: BenchOptions, dependencies: BenchDependencies): Promise<CommandOutcome> {
  return commandOutcome(async () => {
    const { results, scenarios: directory } = options;
    const protocol = await readProtocol(options.protocol);
    const { set, setDigest, scenarios } = await loadScenarios(directory);
    requireSame(protocol, { scenarioSetDigest: setDigest, image: await readImage(options.image), ...(await partsOfBuild()) });
    const protocolDigest = digestOrFail(protocol, 'protocol');
    if (await stat(options.sealed).then(() => true, () => false)) return fail('input-error', 'output', { code: 'exists', message: 'the file for the seal exists already' });
    try {
      await mkdir(results);
      await mkdir(path.join(results, RECORDS));
    } catch (error) {
      return fail('input-error', 'results', { code: 'results-directory', message: error instanceof Error ? error.message : String(error) });
    }

    const confine = confinedBy(options, dependencies);
    const plan = planOf(scenarios.map((s) => ({ scenarioId: s.scenario.scenarioId, paths: s.paths.map((p) => p.name) })), protocol.repetitions);
    const passes = [];
    for (const pass of plan) {
      const scenario = scenarios[pass.scenario];
      if (scenario === undefined) throw new Error('internal: the plan names a scenario that is not there');
      passes.push(await runPass(pass, scenario, results, confine));
      dependencies.progress(`${String(passes.length)}/${String(plan.length)}`);
    }
    await writeDocument(path.join(results, JOURNAL_FILE), BenchmarkJournal.parse({ schema: BENCHMARK_JOURNAL_SCHEMA, protocolDigest, passes }), []);
    const { sha256, record } = await confine(options.records, ['seal', '--protocol', options.protocol, '--results', results, '--output', options.sealed]);
    if (record.outputs === null || !('file' in record.outputs)) return fail('store-error', 'seal', { code: 'not-sealed', message: `the run was not sealed: ${record.ending}, exit code ${String(record.exitCode)}` });
    return { result: 'run-sealed', command: 'bench', protocolDigest, scenarios: set.scenarios.length, passes: passes.length, sealedRunDigest: record.outputs.file, confinementRecord: sha256 };
  });
}

/**
 * `check`: whether a scenario set can be used, and its digest, for whoever
 * wrote it and is about to close it. A notice refuses nothing: it is about
 * what may be there by mistake.
 */
export function check({ scenarios: directory }: { readonly scenarios: string }): Promise<CommandOutcome> {
  return commandOutcome(async () => {
    const { set, setDigest, scenarios } = await loadScenarios(directory);
    const notices = scenarios.flatMap(({ scenario: { scenarioId }, paths }) => paths.flatMap(({ name, spec }) => contradictedIdentities(spec).map((n) => ({ code: /sourceidentity$/iu.test(n.key) ? 'contradicted-source-identity' : 'contradicted-credentials', scenarioId, path: name, ...n }))));
    return { result: 'scenario-set-usable', command: 'check', setId: set.setId, scenarios: set.scenarios.length, scenarioSetDigest: setDigest, notices };
  });
}

/** `protocol`: writes the protocol of what is there, for a scenario set that is still closed. */
export function protocol(options: { readonly image: string; readonly scenarioSetDigest: string; readonly id: string; readonly repetitions: number; readonly output: string }): Promise<CommandOutcome> {
  return commandOutcome(async () => {
    const made: BenchmarkProtocol = await protocolOf({ protocolId: options.id, scenarioSetDigest: options.scenarioSetDigest, image: await readImage(options.image), repetitions: options.repetitions });
    return { result: 'protocol-written', command: 'protocol', protocolDigest: await writeDocument(options.output, made, []) };
  });
}
