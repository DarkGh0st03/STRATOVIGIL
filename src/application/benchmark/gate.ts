// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `gate` command (M7b; FR34, MC7, MC8b): whether a sealed run can be used,
 * and which of its scenarios can be evaluated. It reads no label and changes
 * no outcome: the outcome of the product is the one that the view of the
 * stored run exposes, and the one of the baseline is that of its file.
 *
 * What is not the sealed run, or was made for another build than this one, is
 * refused, and no record is written. A run whose confinement, plan or
 * repetitions do not hold is INVALID, and none of its scenarios is decided.
 */
import path from 'node:path';
import { FsInputReader } from '../../adapters/index.js';
import {
  confinementProblems,
  decideEvidence,
  endOf,
  followsPlan,
  observedEvidence,
  placeOfPass,
  placeOfStep,
  planOf,
  relevantEvidence,
  sameValue,
  stepBefore,
  type FoundStep,
  type PlannedPass,
  type PlannedStep,
  type RunReason,
} from '../../benchmark/index.js';
import {
  ARTEFACT_JSON_LIMITS,
  BENCHMARK_RUN_LIMITS,
  BaselineResult,
  BenchmarkJournal,
  ConfinedStepRecord,
  EVIDENCE_PROFILE_LIMITS,
  GATE_RECORD_SCHEMA,
  GateRecord,
  JOURNAL_FILE,
  MAX_STORED_OBJECT_BYTES,
  PathBinding,
  PathBindingVerification,
  outcomeOverPaths,
  uncertaintyClass,
  type ArmResults,
  type BenchmarkProtocol,
  type ExposedOutcome,
  type GatedScenario,
  type ResultView,
  type SealedRun,
  type ViewOutcome,
} from '../../domain/index.js';
import { canonicalDigest, decodeJson, sha256Hex } from '../../foundation/index.js';
import type { ArtifactStore } from '../../ports/index.js';
import { classifyOutputs, readAnalysisRun } from '../analysis-run.js';
import { classificationBuildIdentity } from '../build-info.js';
import { OPERATION_FILE, digestOfList, type StagedInput } from '../confinement/staging.js';
import { readGroupInput, readOrFail } from '../group-input.js';
import { verifyPublishedRun } from '../integrity.js';
import { fail, readJson, readSnapshot } from '../path-common.js';
import { resultView } from '../result-view.js';
import type { CommandOutcome } from '../validate.js';
import { openWorkspace } from '../workspace.js';
import { partsOfBuild, readProtocol, requireSame } from './protocol.js';
import { RECORDS, commandOutcome, listResults, readSealedRun, writeDocument } from './results.js';
import { digestOrFail, documentOf, ingestInputs, loadScenarios, pathInputs, type LoadedScenario } from './scenarios.js';

export interface GateOptions {
  readonly protocol: string;
  readonly scenarios: string;
  readonly results: string;
  readonly sealed: string;
  /** A file that does not exist yet, outside what is read. */
  readonly output: string;
}

type Files = SealedRun['files'];
type ArmResult = ArmResults['sv'];
const OUTCOMES: Readonly<Record<ViewOutcome['engineLabel'], ExposedOutcome>> = Object.freeze({
  'allowed-in-every-region': 'VALIDATED',
  'allowed-at-every-position': 'VALIDATED',
  'denied-in-every-region': 'REJECTED',
  'denied-at-a-position': 'REJECTED',
  'constraint-violated': 'REJECTED',
  'depends-on-context': 'CONDITIONAL',
  unknown: 'UNKNOWN',
  VALIDATED: 'VALIDATED',
  REJECTED: 'REJECTED',
  CONDITIONAL: 'CONDITIONAL',
  UNKNOWN: 'UNKNOWN',
  INPUT_ERROR: 'UNKNOWN',
});

/** The files below a directory of the results, by their names in it. */
const below = (files: Files, directory: string): Files => files.filter((f) => f.name.startsWith(`${directory}/`)).map((f) => ({ ...f, name: f.name.slice(directory.length + 1) }));
/** What a command is given of a workspace: neither the records of earlier commands nor what was temporary. */
const given = (files: Files): Files => files.filter((f) => !OPERATION_FILE.test(f.name) && !f.name.startsWith('tmp/'));

/** What a step left, in the words of a confinement record. */
function leftBy(files: Files, pass: PlannedPass, step: PlannedStep, before: Files): FoundStep['left'] {
  const place = placeOfStep(pass, step);
  if (step.command === 'baseline') {
    const file = files.find((f) => f.name === place);
    return file === undefined ? null : { file: file.sha256, bytes: file.size };
  }
  const known = new Set(before.map((f) => f.name));
  const added = below(files, place).filter((f) => !known.has(f.name));
  const runs = added.flatMap((f) => /^runs\/([0-9a-f]{64})\.json$/u.exec(f.name)?.[1] ?? []);
  const [run] = runs;
  // Without exactly one new run no record can agree.
  if (run === undefined || runs.length > 1) return below(files, place).length === 0 ? null : { file: digestOfList(added), bytes: 0 };
  return { run, files: added.length, bytes: added.reduce((sum, f) => sum + f.size, 0), sha256: digestOfList(added) };
}

async function recordOf(reader: FsInputReader, sha256: string | null): Promise<ConfinedStepRecord | null> {
  if (sha256 === null) return null;
  const read = await reader.read(`${RECORDS}/${sha256}.json`, MAX_STORED_OBJECT_BYTES);
  if (read.state !== 'read' || sha256Hex(read.bytes) !== sha256) return null;
  const decoded = decodeJson(read.bytes, ARTEFACT_JSON_LIMITS);
  const record = ConfinedStepRecord.safeParse(decoded.ok ? decoded.value : null);
  return record.success ? record.data : null;
}

/** Every step of the plan as it is found: its record, what it had to be given and what is left of it. */
async function findSteps(reader: FsInputReader, files: Files, plan: readonly PlannedPass[], journal: BenchmarkJournal, scenarios: readonly LoadedScenario[]): Promise<FoundStep[][]> {
  const found: FoundStep[][] = [];
  for (const [i, pass] of plan.entries()) {
    const scenario = scenarios[pass.scenario];
    if (scenario === undefined) throw new Error('internal: the plan names a scenario that is not there');
    const steps: FoundStep[] = [];
    for (const [j, step] of pass.steps.entries()) {
      const needed = pass.steps[stepBefore(pass.steps, step)];
      const before = needed === undefined ? [] : given(below(files, placeOfStep(pass, needed)));
      const workspace: StagedInput[] = needed === undefined ? [] : [{ role: 'workspace', sha256: digestOfList(before) }];
      const own = step.command === 'ingest' ? ingestInputs(scenario.scenario) : step.command === 'verify' ? [] : pathInputs(scenario.scenario, step.path?.name ?? '');
      steps.push({ record: await recordOf(reader, journal.passes[i]?.steps[j]?.record ?? null), inputs: [...workspace, ...own], left: leftBy(files, pass, step, before) });
    }
    found.push(steps);
  }
  return found;
}

/** Whether there is anything in the results that no step of the plan accounts for, for example a second run of a step. */
function hasStray(files: Files, plan: readonly PlannedPass[], journal: BenchmarkJournal): boolean {
  const records = journal.passes.flatMap((p) => p.steps.flatMap((s) => (s.record === null ? [] : [`${RECORDS}/${s.record}.json`])));
  const known = new Set([JOURNAL_FILE, ...records]);
  const places = new Set(plan.flatMap((p) => p.steps.map((s) => placeOfStep(p, s))));
  const placed = (name: string): boolean => places.has(name) || places.has(name.split('/').slice(0, placeOfPass({ scenario: 0, repetition: 1 }).split('/').length + 1).join('/'));
  return known.size !== records.length + 1 || files.some((f) => !known.has(f.name) && !placed(f.name));
}

interface Concluded {
  readonly path: string;
  readonly arms: ArmResults;
  /** What was concluded, without times and run ids. */
  readonly semantic: unknown;
}
const classesOf = (codes: readonly ArmResult['unknown'][number][]): ArmResult['unknown'] => [...new Set(codes)].sort();
const oneKey = (keys: readonly (string | null)[]): string | null => {
  const [key, ...others] = [...new Set(keys)];
  return key === undefined || others.length > 0 ? null : (key?.toLowerCase() ?? null);
};
const runOf = (step: FoundStep | undefined): string => (step?.left !== null && step !== undefined && 'run' in step.left ? step.left.run : '');

/**
 * A view without what another run of the same scenario has otherwise. The
 * digests of a stored path are among it: below them is the id of its ingest
 * run, which hashes times.
 */
function conclusionOf({ provenance, ...concluded }: ResultView): unknown {
  const { ingestRunSemanticDigest, versions, build } = provenance;
  return { ...concluded, provenance: { ingestRunSemanticDigest, versions, build } };
}

/** The outcome that the view of a stored path gives, bound to the verification that was made of it, with the claim of the engine beside it. */
async function productOf(store: ArtifactStore, runs: { readonly ingest: string; readonly classify: string; readonly verify: string }): Promise<{ readonly arm: ArmResult; readonly semantic: unknown } | null> {
  const view = await resultView({ store, run: runs.classify, verification: runs.verify });
  if (view.outcome.notBound.length > 0 || view.provenance.ingestRunId !== runs.ingest) return null;
  const { path: declared } = classifyOutputs((await readAnalysisRun(store, runs.classify, 'classify')).semantic);
  if (declared === null) return null;
  const binding = PathBinding.parse(await readJson(store, declared.binding, 'path-binding'));
  const verified = PathBindingVerification.parse(await readJson(store, declared.verification, 'path-verification'));
  const { label } = view.outcome.exposed;
  const exposed = label === 'INPUT_ERROR' ? 'UNKNOWN' : label;
  return {
    arm: {
      exposed,
      engine: binding.bound ? OUTCOMES[view.outcome.engineLabel] : 'UNKNOWN',
      dependsOn: exposed === 'CONDITIONAL' ? oneKey([verified.dependsOn]) : null,
      unknown: exposed === 'UNKNOWN' ? classesOf([...view.uncertainty.filter((u) => u.bearing === 'blocks').map((u) => u.class), ...(view.outcome.verificationStatus === 'VERIFIED' ? [] : (['verification-failure'] as const))]) : [],
    },
    semantic: conclusionOf(view),
  };
}

function baselineArm(value: unknown, ingestRun: string, protocol: BenchmarkProtocol): { readonly arm: ArmResult; readonly semantic: unknown } | null {
  const parsed = BaselineResult.safeParse(value);
  if (!parsed.success) return null;
  const { ingestRun: from, ...semantic } = parsed.data;
  if (from !== ingestRun || !sameValue(semantic.build, protocol.builds.classification)) return null;
  const { outcome, engineOutcome, steps } = semantic;
  return {
    arm: {
      exposed: outcome,
      engine: engineOutcome,
      dependsOn: outcome === 'CONDITIONAL' ? oneKey(steps.filter((s) => s.outcome === 'CONDITIONAL').map((s) => s.dependsOn)) : null,
      unknown: outcome === 'UNKNOWN' ? classesOf(steps.filter((s) => s.outcome === 'UNKNOWN').flatMap((s) => s.reasons.map((r) => uncertaintyClass(r.code)))) : [],
    },
    semantic,
  };
}

interface PassRead {
  readonly pass: PlannedPass;
  /** Why the pass has no complete result; empty when it has. */
  readonly ends: readonly ('protocol-defect' | 'aborted')[];
  /** Null when a result is not one that belongs to the pass. */
  readonly concluded: readonly Concluded[] | null;
}

async function withStore<T>(directory: string, work: (store: ArtifactStore) => Promise<T>): Promise<T> {
  const opened = await openWorkspace(directory, 'read');
  if (!opened.ok) return fail('input-error', 'results', ...opened.outcome.issues);
  try {
    return await work(opened.store);
  } finally {
    await opened.store.dispose();
  }
}

async function readPass(results: string, reader: FsInputReader, pass: PlannedPass, found: readonly FoundStep[], protocol: BenchmarkProtocol): Promise<PassRead> {
  const ends = [...new Set(found.map((f) => endOf(f.record)).filter((e) => e === 'protocol-defect' || e === 'aborted'))].sort();
  if (ends.length > 0) return { pass, ends, concluded: [] };
  const ingest = runOf(found[0]);
  const concluded: Concluded[] = [];
  const names = pass.steps.flatMap((s) => (s.command === 'verify' && s.path !== null ? [s.path] : []));
  for (const { name, index } of names) {
    const at = (command: PlannedStep['command']): { readonly step: PlannedStep; readonly found: FoundStep | undefined } => {
      const i = pass.steps.findIndex((s) => s.command === command && s.path?.index === index);
      return { step: { command, path: { name, index } }, found: found[i] };
    };
    const verify = at('verify');
    const sv = await withStore(path.join(results, placeOfStep(pass, verify.step)), (store) => productOf(store, { ingest, classify: runOf(at('classify-path').found), verify: runOf(verify.found) }));
    const decoded = decodeJson(await readOrFail('results', reader.read(placeOfStep(pass, at('baseline').step), MAX_STORED_OBJECT_BYTES)), ARTEFACT_JSON_LIMITS);
    const b1 = baselineArm(decoded.ok ? decoded.value : null, ingest, protocol);
    if (sv === null || b1 === null) return { pass, ends, concluded: null };
    concluded.push({ path: name, arms: { sv: sv.arm, b1: b1.arm }, semantic: { path: name, sv: sv.semantic, b1: b1.semantic } });
  }
  return { pass, ends, concluded };
}

/** The evidence of a scenario as the first pass that has it ingested it, against its profile and what its paths may need. */
async function evidenceOf(results: string, loaded: LoadedScenario, place: { readonly directory: string; readonly run: string }): Promise<ReturnType<typeof decideEvidence>> {
  const snapshot = await withStore(path.join(results, place.directory), async (store) => {
    const verified = await verifyPublishedRun(store, place.run);
    const ref = verified.ok ? verified.value.manifest.semantic.outputs.find((o) => o.role === 'snapshot')?.ref : undefined;
    return ref === undefined ? fail('input-error', 'results', { code: 'no-snapshot', message: 'an ingest run is not intact' }) : readSnapshot(store, ref);
  });
  const groups = loaded.files.groups === null ? null : (await readGroupInput(loaded.files.groups)).evidence;
  const computed = [...new Set(loaded.paths.flatMap((p) => relevantEvidence(p.spec.candidate)))].sort();
  return decideEvidence(loaded.profile, computed, observedEvidence(snapshot, groups, loaded.paths.map((p) => p.spec.candidate)));
}

const overPaths = (paths: readonly Concluded[], arm: 'sv' | 'b1'): ArmResult => {
  const all = paths.map((p) => p.arms[arm]);
  const exposed = outcomeOverPaths(all.map((a) => a.exposed));
  return {
    exposed,
    engine: outcomeOverPaths(all.map((a) => a.engine)),
    dependsOn: exposed === 'CONDITIONAL' ? oneKey(all.filter((a) => a.exposed === 'CONDITIONAL').map((a) => a.dependsOn)) : null,
    unknown: exposed === 'UNKNOWN' ? classesOf(all.flatMap((a) => a.unknown)) : [],
  };
};

async function decideScenario(results: string, loaded: LoadedScenario, passes: readonly PassRead[], found: readonly (readonly FoundStep[])[]): Promise<GatedScenario> {
  const ends = [...new Set(passes.flatMap((p) => p.ends))].sort();
  const first = found.findIndex((f) => endOf(f[0]?.record ?? null) === 'result');
  const pass = passes[first]?.pass;
  const evidence = pass === undefined ? null : await evidenceOf(results, loaded, { directory: placeOfStep(pass, { command: 'ingest', path: null }), run: runOf(found[first]?.[0]) });
  const reasons: GatedScenario['reasons'] = [...ends.map((code) => ({ code, kind: null, gap: null })), ...(evidence?.reasons.map(({ code, kind, gap }) => ({ code, kind, gap })) ?? [])];
  const kept = reasons.slice(0, 4 * EVIDENCE_PROFILE_LIMITS.maxGaps);
  const concluded = ends.length > 0 ? [] : (passes[0]?.concluded ?? []);
  const list = (kinds: readonly string[]): string[] => [...kinds];
  return {
    scenarioId: loaded.scenario.scenarioId,
    evaluable: reasons.length === 0,
    reasons: kept,
    moreReasons: reasons.length - kept.length,
    evidence: evidence === null ? null : { declared: list(evidence.declared), computed: list(evidence.computed), onlyDeclared: list(evidence.onlyDeclared), onlyComputed: list(evidence.onlyComputed), outside: evidence.outside.length },
    arms: concluded.length === 0 ? null : { sv: overPaths(concluded, 'sv'), b1: overPaths(concluded, 'b1') },
    paths: concluded.map((c) => ({ path: c.path, arms: c.arms })),
  };
}

const digest = (value: unknown): string => {
  const d = canonicalDigest(value);
  if (!d.ok) throw new Error(d.error);
  return d.value;
};
/** What a pass concluded: its paths, or how it failed. */
const semanticOf = (p: PassRead): string => digest(p.ends.length > 0 ? { ends: p.ends } : { paths: (p.concluded ?? []).map((c) => c.semantic) });

/** Every environment that the records of a run name, each once. */
function environmentsOf(found: readonly FoundStep[]): GateRecord['environments'] {
  const named = new Map<string, GateRecord['environments'][number]>();
  for (const { record } of found) {
    if (record?.host === undefined || record.engine === undefined) continue;
    const { serverVersion: engine, operatingSystem, kernelVersion: kernel, cgroupVersion } = record.engine;
    const environment = { ...record.host, engine, operatingSystem, kernel, cgroupVersion };
    named.set(digest(environment), environment);
  }
  return [...named.values()].slice(0, BENCHMARK_RUN_LIMITS.maxReasons);
}

async function judge(results: string, files: Files, protocol: BenchmarkProtocol, sealed: SealedRun, scenarios: readonly LoadedScenario[]): Promise<Pick<GateRecord, 'semanticDigest' | 'scenarios' | 'measurements' | 'environments'> & { readonly reasons: readonly RunReason[] }> {
  const whole = (code: RunReason['code']): RunReason => ({ code, scenarioId: null, repetition: null, command: null });
  const invalid = (reasons: readonly RunReason[], measured: Pick<GateRecord, 'measurements' | 'environments'> = { measurements: [], environments: [] }) => ({ reasons, semanticDigest: null, scenarios: [], ...measured });
  const reader = await FsInputReader.open(results);
  const journal = documentOf(await readOrFail('journal', reader.read(JOURNAL_FILE, MAX_STORED_OBJECT_BYTES)), BenchmarkJournal, 'journal');
  const plan = planOf(scenarios.map((s) => ({ scenarioId: s.scenario.scenarioId, paths: s.paths.map((p) => p.name) })), protocol.repetitions);
  const protocolDigest = digest(protocol);
  const early = [...(journal.protocolDigest === protocolDigest && sealed.protocolDigest === protocolDigest ? [] : [whole('other-protocol')]), ...(followsPlan(journal, plan) && !hasStray(files, plan, journal) ? [] : [whole('other-plan')])];
  if (early.length > 0) return invalid(early);

  const found = await findSteps(reader, files, plan, journal, scenarios);
  const measurements = plan.flatMap(({ scenarioId, repetition, steps }, i) =>
    steps.flatMap(({ command, path: p }, j) => {
      const record = found[i]?.[j]?.record ?? null;
      return record === null ? [] : [{ scenarioId, repetition, command, path: p?.name ?? null, ending: record.ending, exitCode: record.exitCode ?? null, wallMs: record.wallMs ?? null, resources: record.resources ?? null, outputBytes: record.outputs?.bytes ?? null }];
    }),
  );
  const measured = { measurements, environments: environmentsOf(found.flat()) };
  const unconfined = confinementProblems(plan, found, protocol);
  if (unconfined.length > 0) return invalid(unconfined, measured);

  const passes: PassRead[] = [];
  for (const [i, pass] of plan.entries()) passes.push(await readPass(results, reader, pass, found[i] ?? [], protocol));
  const reasons: RunReason[] = passes.flatMap(({ pass, concluded }) => (concluded === null ? [{ code: 'verification-not-bound' as const, scenarioId: pass.scenarioId, repetition: pass.repetition, command: null }] : []));
  const of = (i: number): PassRead[] => passes.filter((p) => p.pass.scenario === i);
  for (const [i, { scenario }] of scenarios.entries()) {
    // A pass that was stopped, or whose results are not its own, concludes nothing that could be compared.
    const compared = of(i).filter((p) => p.concluded !== null && !p.ends.includes('aborted'));
    if (new Set(compared.map(semanticOf)).size > 1) reasons.push({ code: 'repetitions-differ', scenarioId: scenario.scenarioId, repetition: null, command: null });
  }
  if (reasons.length > 0) return invalid(reasons, measured);

  const decided: GatedScenario[] = [];
  for (const [i, loaded] of scenarios.entries()) decided.push(await decideScenario(results, loaded, of(i), found.filter((_, j) => plan[j]?.scenario === i)));
  const semanticDigest = digest(decided.map((s, i) => ({ ...s, passes: [...new Set(of(i).map(semanticOf))].sort() })));
  return { reasons, semanticDigest, scenarios: decided, ...measured };
}

export function gate(options: GateOptions): Promise<CommandOutcome> {
  return commandOutcome(async () => {
    const { results } = options;
    const protocol = await readProtocol(options.protocol);
    requireSame(protocol, await partsOfBuild());
    const { setDigest, scenarios } = await loadScenarios(options.scenarios);
    requireSame(protocol, { scenarioSetDigest: setDigest });
    const sealed = await readSealedRun(options.sealed);
    const files = await listResults(results);
    if (!sameValue(files, sealed.files)) return fail('input-error', 'results', { code: 'not-sealed', message: 'the results are not those that were sealed' });

    const { reasons, ...judged } = await judge(results, files, protocol, sealed, scenarios);
    const kept = reasons.slice(0, BENCHMARK_RUN_LIMITS.maxReasons);
    const status = reasons.length === 0 ? ('VALID' as const) : ('INVALID' as const);
    const record = GateRecord.parse({
      schema: GATE_RECORD_SCHEMA,
      protocolDigest: digestOrFail(protocol, 'protocol'),
      sealedRunDigest: digestOrFail(sealed, 'sealed-run'),
      scenarioSetDigest: setDigest,
      build: await classificationBuildIdentity(),
      run: { status, reasons: kept, moreReasons: reasons.length - kept.length },
      ...judged,
    });
    const sha256 = await writeDocument(options.output, record, [results, options.scenarios]);
    return {
      result: 'gate-record-written',
      command: 'gate',
      sha256,
      run: record.run,
      semanticDigest: record.semanticDigest,
      scenarios: record.scenarios.map(({ scenarioId, evaluable, reasons: why }) => ({ scenarioId, evaluable, reasons: [...new Set(why.map((r) => r.code))] })),
    };
  });
}
