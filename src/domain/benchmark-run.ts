// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What fixes a benchmark run before it starts, and what is left of it (M7b;
 * FR29, FR34, MC7, MC8b): the protocol, the journal of the run, the seal over
 * everything it left, and the record of the gate. None of them has a place
 * for a label. See docs/phase-08/m7b/BENCHMARK_RUN.md.
 */
import { z } from 'zod';
import { SCENARIO_LIMITS } from './benchmark-scenario.js';
import { EVIDENCE_PROFILE_LIMITS, EvidenceGap, EvidenceKind } from './evidence-profile.js';
import { BuildIdentity } from './path.js';
import { LocalId, NameValue, Sha256Hex } from './primitives.js';
import { ExposedOutcome } from './request-classification.js';
import { UncertaintyClass } from './uncertainty.js';

export const BENCHMARK_PROTOCOL_SCHEMA = 'stratovigil.benchmark-protocol/v0.1';
export const BENCHMARK_JOURNAL_SCHEMA = 'stratovigil.benchmark-journal/v0.1';
export const SEALED_RUN_SCHEMA = 'stratovigil.sealed-run/v0.1';
export const GATE_RECORD_SCHEMA = 'stratovigil.gate-record/v0.2';
/** The file at the top of the results of a run, written last. */
export const JOURNAL_FILE = 'journal.json';
export const BENCHMARK_RUN_LIMITS = Object.freeze({
  /** Fewer say nothing about how much a measurement varies. */
  minRepetitions: 3,
  maxRepetitions: 10,
  maxFiles: 100_000,
  maxReasons: 1024,
});
const L = BENCHMARK_RUN_LIMITS;

/** The confined commands a benchmark runs, in alphabetical order. */
export const BENCHMARK_COMMANDS = ['baseline', 'classify-path', 'ingest', 'verify'] as const;
export const BenchmarkCommand = z.enum(BENCHMARK_COMMANDS);

const ascending = (list: readonly string[]): boolean => list.every((x, i) => i === 0 || (list[i - 1] ?? '') < x);
const Count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);

export const BenchmarkImage = z.strictObject({ id: z.string().min(1).max(256), distribution: Sha256Hex, contentSha256: Sha256Hex });

/** Everything a run may not change once it is known. A run starts only when what is there gives the same document again. */
export const BenchmarkProtocol = z.strictObject({
  schema: z.literal(BENCHMARK_PROTOCOL_SCHEMA),
  protocolId: LocalId,
  /** RFC 8785 digest of the scenario set, which names every scenario and evidence profile by digest. */
  scenarioSetDigest: Sha256Hex,
  image: BenchmarkImage,
  /** The build that confines the commands, and the one that verifies a classification. */
  builds: z.strictObject({ wrapper: BuildIdentity, classification: BuildIdentity }),
  fragmentProfileDigest: Sha256Hex,
  versions: z.array(NameValue).min(1).max(64),
  metricsVersion: z.string().min(1).max(32),
  /** The confinement profile of each command, limits included. */
  confinement: z.array(z.strictObject({ command: BenchmarkCommand, profileSha256: Sha256Hex })).refine((c) => c.length === BENCHMARK_COMMANDS.length && c.every((x, i) => x.command === BENCHMARK_COMMANDS[i]), 'every command once, in order'),
  arms: z.tuple([z.literal('sv'), z.literal('b1')]),
  repetitions: z.number().int().min(L.minRepetitions).max(L.maxRepetitions),
  provisionalLabels: z.literal('listed-not-counted'),
  /** What is measured: the wall time the wrapper took for a command, the processor time and the peak memory that its process reported, and the bytes it left. */
  measurements: z.literal('wall-time-processor-time-peak-memory-output-bytes'),
});

/** One command of the plan. Its place in the results follows from its place in the plan. */
export const JournalStep = z.strictObject({
  command: BenchmarkCommand,
  /** The name of the path file; null for the step that all paths share. */
  path: z.union([z.string().min(1).max(1024), z.null()]),
  /** The confinement record of the command: the SHA-256 of its bytes. Null when the command was not run, because one before it failed. */
  record: z.union([Sha256Hex, z.null()]),
});
export const BenchmarkJournal = z.strictObject({
  schema: z.literal(BENCHMARK_JOURNAL_SCHEMA),
  protocolDigest: Sha256Hex,
  /** In the order in which they were run. */
  passes: z
    .array(z.strictObject({ scenarioId: LocalId, repetition: z.number().int().min(1).max(L.maxRepetitions), steps: z.array(JournalStep).min(1).max(1 + 3 * SCENARIO_LIMITS.maxPaths) }))
    .max(SCENARIO_LIMITS.maxScenarios * L.maxRepetitions),
});

/** Every file a run left, by name, size and SHA-256. The digest of this document is that of the run. */
export const SealedRun = z.strictObject({
  schema: z.literal(SEALED_RUN_SCHEMA),
  protocolDigest: Sha256Hex,
  files: z
    .array(z.strictObject({ name: z.string().min(1).max(1024), size: Count, sha256: Sha256Hex }))
    .min(1)
    .max(L.maxFiles)
    .refine((f) => ascending(f.map((x) => x.name)), 'the files are sorted by name, each once'),
});

/** Processor time and largest resident set, as the measured process told them just before its end. */
export const ReportedResources = z.strictObject({ source: z.literal('reported by the process'), userMicros: Count, systemMicros: Count, maxRssBytes: Count });

/** Where a run was measured. */
export const BenchmarkEnvironment = z.strictObject({
  platform: z.string().max(64),
  cpu: z.string().max(256),
  cpus: Count,
  memoryBytes: Count,
  engine: z.string().max(256),
  operatingSystem: z.string().max(256),
  kernel: z.string().max(256),
  cgroupVersion: z.string().max(16),
});

/** What the gate reads of the record of a confined run. The other fields of the record are not its concern. */
export const ConfinedStepRecord = z.looseObject({
  schema: z.literal('stratovigil.confinement-record/v0.2'),
  profile: z.looseObject({ command: z.string() }),
  /** Absent when the engine failed during the run: such a run has no result either. */
  profileSha256: Sha256Hex.optional(),
  inputs: z.array(z.strictObject({ role: z.string(), sha256: Sha256Hex })).max(16),
  image: BenchmarkImage,
  build: BuildIdentity.optional(),
  comparison: z.literal('conforms'),
  outputs: z.union([z.strictObject({ run: Sha256Hex, files: Count, bytes: Count, sha256: Sha256Hex }), z.strictObject({ file: Sha256Hex, bytes: Count }), z.null()]),
  ending: z.string().min(1).max(64),
  exitCode: z.number().int().optional(),
  wallMs: z.number().min(0).optional(),
  resources: z.union([ReportedResources, z.null()]).optional(),
  engine: z.looseObject({ serverVersion: z.string(), operatingSystem: z.string(), kernelVersion: z.string(), cgroupVersion: z.string() }).optional(),
  host: z.strictObject({ platform: z.string(), cpu: z.string(), cpus: Count, memoryBytes: Count }).optional(),
});

/** Why a run cannot be used. The list is closed. */
export const RUN_REASONS = [
  'other-protocol',
  /** The passes or their steps are not those of the plan, or not in its order. */
  'other-plan',
  /** A command without a record, although nothing before it failed; or a record that is not in the results or not what its name says. */
  'no-record',
  /** A record of another command, or of the same with other limits. */
  'other-profile',
  'other-image',
  'other-build',
  /** The command was given something else than the scenario and the output of the step before it. */
  'other-input',
  /** What the record says was left is not what is in the results. */
  'other-output',
  /** The verification is not one of this classification by this build. */
  'verification-not-bound',
  'repetitions-differ',
] as const;
/** Why a scenario cannot be evaluated. The first three are about its evidence. */
export const SCENARIO_REASONS = ['unexpected-gap', 'omission-not-applied', 'coverage-mismatch', 'protocol-defect', 'aborted'] as const;

const ArmResult = z
  .strictObject({
    exposed: ExposedOutcome,
    engine: ExposedOutcome,
    /** In lower case; null too when the conditional paths of a scenario name several keys. */
    dependsOn: z.union([z.string().min(1).max(1024), z.null()]),
    unknown: z.array(UncertaintyClass).refine(ascending, 'the classes are sorted, each once'),
  })
  .refine((a) => a.exposed === 'CONDITIONAL' || a.dependsOn === null, { error: 'only a conditional outcome depends on a key', path: ['dependsOn'] });
export const ArmResults = z.strictObject({ sv: ArmResult, b1: ArmResult });

const Kinds = z.array(EvidenceKind).max(64);
export const GatedScenario = z
  .strictObject({
    scenarioId: LocalId,
    evaluable: z.boolean(),
    reasons: z.array(z.strictObject({ code: z.enum(SCENARIO_REASONS), kind: z.union([z.string().min(1).max(128), z.null()]), gap: z.union([EvidenceGap.pick({ code: true, subject: true }), z.null()]) })).max(4 * EVIDENCE_PROFILE_LIMITS.maxGaps),
    /** Reasons beyond the bound of the list. */
    moreReasons: Count,
    /** Null when the evidence was never read. */
    evidence: z.union([z.strictObject({ declared: Kinds, computed: Kinds, onlyDeclared: Kinds, onlyComputed: Kinds, outside: Count }), z.null()]),
    /** Null when a command of the scenario did not end with a result. */
    arms: z.union([ArmResults, z.null()]),
    paths: z.array(z.strictObject({ path: z.string().min(1).max(1024), arms: ArmResults })).max(SCENARIO_LIMITS.maxPaths),
  })
  .superRefine((s, ctx) => {
    if (s.evaluable !== (s.reasons.length === 0)) ctx.addIssue({ code: 'custom', message: 'a scenario is evaluable when no reason speaks against it', path: ['evaluable'] });
    if (s.evaluable && s.arms === null) ctx.addIssue({ code: 'custom', message: 'an evaluable scenario has its outcomes', path: ['arms'] });
  });

export const GateRecord = z
  .strictObject({
    schema: z.literal(GATE_RECORD_SCHEMA),
    protocolDigest: Sha256Hex,
    sealedRunDigest: Sha256Hex,
    scenarioSetDigest: Sha256Hex,
    /** The build of the gate. */
    build: BuildIdentity,
    run: z.strictObject({
      status: z.enum(['VALID', 'INVALID']),
      reasons: z.array(z.strictObject({ code: z.enum(RUN_REASONS), scenarioId: z.union([LocalId, z.null()]), repetition: z.union([z.number().int().min(1), z.null()]), command: z.union([BenchmarkCommand, z.null()]) })).max(L.maxReasons),
      moreReasons: Count,
    }),
    /** What the run concluded, without times and run ids: two runs of one protocol have the same. Null for an invalid run. */
    semanticDigest: z.union([Sha256Hex, z.null()]),
    scenarios: z.array(GatedScenario).max(SCENARIO_LIMITS.maxScenarios),
    /** Every command that ran, every repetition. Outside the semantic digest. */
    measurements: z.array(z.strictObject({ scenarioId: LocalId, repetition: z.number().int().min(1), command: BenchmarkCommand, path: z.union([z.string().min(1).max(1024), z.null()]), ending: z.string().min(1).max(64), exitCode: z.union([z.number().int(), z.null()]), wallMs: z.union([z.number().min(0), z.null()]), resources: z.union([ReportedResources, z.null()]), outputBytes: z.union([Count, z.null()]) })),
    /** Every environment the records name: more than one makes times not comparable. */
    environments: z.array(BenchmarkEnvironment).max(L.maxReasons),
  })
  .superRefine((g, ctx) => {
    const issue = (message: string, field: string): void => {
      ctx.addIssue({ code: 'custom', message, path: [field] });
    };
    const valid = g.run.status === 'VALID';
    if (valid !== (g.run.reasons.length === 0)) issue('a run is valid when no reason speaks against it', 'run');
    if (valid !== (g.semanticDigest !== null)) issue('a valid run, and only one, has a semantic digest', 'semanticDigest');
    if (valid !== g.scenarios.length > 0) issue('the scenarios of a valid run, and only of one, are decided', 'scenarios');
    if (!ascending(g.scenarios.map((s) => s.scenarioId))) issue('the scenarios are sorted by id, each once', 'scenarios');
  });

export type BenchmarkImage = z.infer<typeof BenchmarkImage>;
export type BenchmarkCommand = z.infer<typeof BenchmarkCommand>;
export type BenchmarkProtocol = z.infer<typeof BenchmarkProtocol>;
export type BenchmarkJournal = z.infer<typeof BenchmarkJournal>;
export type SealedRun = z.infer<typeof SealedRun>;
export type ReportedResources = z.infer<typeof ReportedResources>;
export type BenchmarkEnvironment = z.infer<typeof BenchmarkEnvironment>;
export type ConfinedStepRecord = z.infer<typeof ConfinedStepRecord>;
export type ArmResults = z.infer<typeof ArmResults>;
export type GatedScenario = z.infer<typeof GatedScenario>;
export type GateRecord = z.infer<typeof GateRecord>;
