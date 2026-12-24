// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * CLI shell. M0: identity and usage. M1: `ingest` (offline synthetic
 * ingestion). M3: `validate`, `verify`, `inspect` (single-step path
 * validation, independent verification, MC8a exposure). IAM group evidence
 * extension: `access-review` (read-only evidence summary). M4c: `classify`
 * and `verify-classification` (one supplied request). M5: `classify --output
 * run` publishes a run and `verify` takes it as well; `report` and `explain`
 * show a stored run. M6: a command that publishes records its start and its
 * end, and may read from workspaces that it does not write. Every other
 * analysis command still fails explicitly instead of pretending to run (no
 * placeholder semantics).
 */
import path from 'node:path';
import { PRODUCT_LICENSE, PRODUCT_NAME, PRODUCT_VERSION, visibleJson } from '../foundation/index.js';
import { accessReview } from './access-review.js';
import type { ClassificationInputOptions } from './classification-inputs.js';
import { baseline } from './benchmark/baseline.js';
import { gate } from './benchmark/gate.js';
import { seal } from './benchmark/results.js';
import { classify } from './classify.js';
import { classifyPath } from './classify-path.js';
import { GROUP_BUNDLE_FILE } from './group-input.js';
import { BUNDLE_FILE, ingest, type IngestOptions, type IngestOutcome } from './ingest.js';
import { importExposure } from './import-exposure.js';
import { inspect } from './inspect.js';
import { recorded, type Operation } from './operation-record.js';
import { REPORT_FORMATS, explain, report as writeReport } from './report.js';
import { validate, type CommandOutcome } from './validate.js';
import { verifyClassification } from './verify-classification.js';
import { verifyRun } from './verify-run.js';
import type { WorkspaceLocation } from './workspace.js';

export interface CliIo {
  readonly out: (line: string) => void;
  readonly error: (line: string) => void;
}

/** Exit codes. None of them encodes security risk (5.4). */
export const EXIT_OK = 0;
export const EXIT_USAGE = 64;
/** Input data rejected (malformed, out of bound, inconsistent); no run published. */
export const EXIT_DATAERR = 65;
/** Internal failure: a defect, or a state this build does not foresee. Nothing is concluded from it. */
export const EXIT_INTERNAL = 70;
/** Artefact store failure (integrity, confinement, I/O); no run published. */
export const EXIT_IOERR = 74;
/** The verification was carried out and its status is FAILED. It says nothing about risk. */
export const EXIT_VERIFICATION_FAILED = 76;

const USAGE = [
  `Usage: ${PRODUCT_NAME} <command>`,
  '',
  'Available:',
  '  --version   print product name and version',
  '  --help      print this help',
  '  ingest --fixture <dir> --config <file> --workspace <dir> [--candidates <file>]',
  '              offline ingestion of a synthetic fixture into a content-addressed',
  '              workspace: snapshot, coverage, structural graph, candidate records,',
  '              run manifest. Produces no authorisation verdict.',
  '  validate --workspace <dir> --run <ingest-run-id> --spec <file>',
  '              single-step AssumeRole path validation of one candidate against a',
  '              validation specification (M3 scope). Publishes an engine label and',
  '              a certificate; the label is provisional until `verify` runs.',
  '  verify --workspace <dir> --run <validate-run-id or classify-run-id>',
  '              independent verification of a published run: VERIFIED, FAILED or',
  '              INCONCLUSIVE, published as a run of its own.',
  '  inspect --workspace <dir> --run <validate-run-id> [--verification <verify-run-id>]',
  '              exposed label of a validate run (MC8a); a verification record',
  '              counts only when bound to this result and this build.',
  '  report --workspace <dir> --run <validate-run-id or classify-run-id>',
  '           [--verification <verify-run-id>] [--exposure <import-run-id>]',
  '           --format json|html --output <new file>',
  '              report of a stored run in one new file outside the workspace. A',
  '              verification counts only when its record is named and bound to',
  '              this result and this build. Evaluates and verifies nothing.',
  '  explain --workspace <dir> --run <validate-run-id or classify-run-id>',
  '           [--verification <verify-run-id>] [--exposure <import-run-id>] [--step <n>]',
  '              the same report as text: what was concluded, step by step why,',
  '              what is assumed and what is missing.',
  '  import-exposure --workspace <dir> --run <ingest-run-id> --exposure <file>',
  '              stores internet exposure as another tool reported it, with its',
  '              source and time. Checks nothing and contacts nothing; no outcome',
  '              depends on it. `report` and `explain` can repeat it.',
  '  access-review --fixture <dir> --config <file> [--output summary|evidence]',
  '              read-only IAM group evidence review of a synthetic group bundle:',
  '              groups, members, policy attachments, documents, gaps and',
  '              conflicts. Evidence coverage only; writes nothing, no verdict.',
  '  classify --workspace <dir> --run <ingest-run-id> --request <file> [--domains <file>]',
  '           [--group-fixture <dir> --group-config <file>] [--output summary|claim|run]',
  '              classification of one supplied request in the model, given only as',
  '              far as it was independently verified. Not an authorization; looks',
  '              for no request; writes nothing. `claim` prints the unverified claim',
  '              for `verify-classification`; `run` publishes a run for `verify`.',
  '  classify-path --workspace <dir> --run <ingest-run-id> --path <file>',
  '           [--group-fixture <dir> --group-config <file>]',
  '              classification of one declared path of several steps: the file has',
  '              the candidate, every step and the request of each. Looks for no',
  '              path and completes none; publishes a run for `verify`.',
  '  baseline --workspace <dir> --run <ingest-run-id> --path <file> --output <new file>',
  '           [--group-fixture <dir> --group-config <file>]',
  '              the requests of the same file, each asked on its own on the initial',
  '              state, in one new file outside the workspace. For the benchmark: what',
  '              the steps give without composition, and no result about the path.',
  '  seal --protocol <file> --results <dir> --output <new file>',
  '              the list of every file a benchmark run left, with its digest.',
  '  gate --protocol <file> --scenarios <dir> --results <dir> --sealed <file>',
  '           --output <new file>',
  '              whether a sealed run can be used and which scenarios can be',
  '              evaluated. Reads no label and changes no outcome.',
  '  verify-classification --workspace <dir> --run <ingest-run-id> --request <file>',
  '           --classification <file> [--domains <file>]',
  '           [--group-fixture <dir> --group-config <file>]',
  '              read-only independent verification of a saved claim over the same',
  '              inputs; the outcome is the one obtained now. Writes nothing.',
  '',
  'In place of --workspace, a command over a workspace takes --base <dir>, up to 8',
  'times, for existing workspaces that it only reads, and a command that publishes',
  'takes --into <dir> for what it writes. What it publishes is complete only',
  'together with the bases. `classify` takes --into only with --output run.',
  '',
  'A command that publishes leaves two small records in `operations/` of the',
  'directory it writes in: that it started, and how it ended.',
  '',
  'Exit codes: 0 completed, whatever the outcome; 64 wrong arguments; 65 input',
  'refused; 70 internal failure; 74 store failure; 76 a verification completed',
  'with status FAILED. No exit code says anything about risk.',
  '',
  'Three programs are apart, each a main.js in a directory of dist/application',
  'with its own --help: `confinement` runs a command in the confined profile,',
  '`benchmark` runs the benchmark, `scoring` scores it.',
  'See docs/README.md for the current scope.',
];

const INGEST_FLAGS = new Set(['--fixture', '--config', '--workspace', '--candidates']);

function parseIngest(args: readonly string[]): IngestOptions | null {
  const values = new Map<string, string>();
  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i];
    const value = args[i + 1];
    if (flag === undefined || !INGEST_FLAGS.has(flag) || values.has(flag) || value === undefined || value.length === 0 || value.startsWith('--')) {
      return null;
    }
    values.set(flag, value);
  }
  const fixture = values.get('--fixture');
  const config = values.get('--config');
  const workspace = values.get('--workspace');
  if (fixture === undefined || config === undefined || workspace === undefined) return null;
  return { fixture, config, workspace, candidates: values.get('--candidates') ?? null };
}

/** Parses `--flag value` pairs: every flag known, none repeated but `--base`, every required flag present. */
function parsePairs(args: readonly string[], known: readonly string[], required: readonly string[]): { readonly values: Map<string, string>; readonly bases: readonly string[] } | null {
  const values = new Map<string, string>();
  const bases: string[] = [];
  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i];
    const value = args[i + 1];
    if (flag === undefined || !known.includes(flag) || values.has(flag) || value === undefined || value.length === 0 || value.startsWith('--')) return null;
    if (flag === '--base') bases.push(value);
    else values.set(flag, value);
  }
  return required.every((f) => values.has(f)) ? { values, bases } : null;
}
const parseFlags = (args: readonly string[], known: readonly string[], required: readonly string[]): Map<string, string> | null => parsePairs(args, known, required)?.values ?? null;

interface Located {
  readonly flags: ReadonlyMap<string, string>;
  readonly workspace: WorkspaceLocation;
}
/** The flags of a command over a workspace: `--workspace`, or `--base` as often as needed with, for a command that writes, `--into`. */
function parseLocated(args: readonly string[], mode: 'read' | 'write', known: readonly string[], required: readonly string[]): Located | null {
  const parsed = parsePairs(args, ['--workspace', '--base', ...(mode === 'write' ? ['--into'] : []), ...known], required);
  if (parsed === null) return null;
  const { values: flags, bases } = parsed;
  const [workspace, into] = [flags.get('--workspace'), flags.get('--into') ?? null];
  if (workspace !== undefined) return bases.length > 0 || into !== null ? null : { flags, workspace };
  return bases.length === 0 || bases.length > MAX_BASES ? null : { flags, workspace: { bases, output: into } };
}
const MAX_BASES = 8;

const CLASSIFICATION_FLAGS = ['--run', '--request', '--domains', '--group-fixture', '--group-config'];
const SEAL_FLAGS = ['--protocol', '--results', '--output'];
const GATE_FLAGS = [...SEAL_FLAGS, '--scenarios', '--sealed'];
const CLASSIFICATION_REQUIRED = ['--run', '--request'];

/** The inputs both classification commands take; null when only one of the two group options is given. */
function classificationInputs({ flags, workspace }: Located): ClassificationInputOptions | null {
  const [fixture, config] = [flags.get('--group-fixture'), flags.get('--group-config')];
  if ((fixture === undefined) !== (config === undefined)) return null;
  return {
    workspace,
    run: flags.get('--run') ?? '',
    request: flags.get('--request') ?? '',
    domains: flags.get('--domains') ?? null,
    groups: fixture === undefined || config === undefined ? null : { fixture, config },
  };
}

const groupFiles = (groups: ClassificationInputOptions['groups']): Operation['files'] => ({ 'group-config': groups?.config ?? null, 'group-bundle': groups === null ? null : path.join(groups.fixture, GROUP_BUNDLE_FILE) });

const printedJson = (value: unknown): string => visibleJson(JSON.stringify(value, null, 2));

function report(outcome: CommandOutcome | IngestOutcome, io: CliIo): number {
  switch (outcome.kind) {
    case 'published':
      io.out(printedJson(outcome.summary));
      return EXIT_OK;
    case 'input-error':
      io.error(printedJson({ result: 'input-error', stage: outcome.stage, issues: outcome.issues, published: false }));
      return EXIT_DATAERR;
    case 'store-error':
      io.error(printedJson({ result: 'store-error', stage: outcome.stage, ...('issues' in outcome ? { issues: outcome.issues } : { message: outcome.message }), published: false }));
      return EXIT_IOERR;
  }
}

/** The exit code of a command that verifies: a completed verification with status FAILED has one of its own. */
function reportVerification(outcome: CommandOutcome | IngestOutcome, io: CliIo): number {
  const code = report(outcome, io);
  return code === EXIT_OK && outcome.kind === 'published' && outcome.summary['verificationStatus'] === 'FAILED' ? EXIT_VERIFICATION_FAILED : code;
}

const COMMANDS = ['ingest', 'validate', 'verify', 'inspect', 'access-review', 'classify', 'classify-path', 'baseline', 'seal', 'gate', 'verify-classification', 'report', 'explain', 'import-exposure'];

/** Names a known command only: arguments may hold paths, or a secret pasted by mistake. */
function unsupported(args: readonly string[], io: CliIo): number {
  const known = COMMANDS.find((c) => c === args[0]);
  io.error(`${PRODUCT_NAME}: unsupported command or arguments${known === undefined ? '' : ` for ${known}`}`);
  io.error(`Run "${PRODUCT_NAME} --help" for the commands available in this build.`);
  return EXIT_USAGE;
}

/** Runs one command. An unforeseen failure is reported without its text, which may hold data of the input. */
export async function runCli(args: readonly string[], io: CliIo): Promise<number> {
  try {
    return await dispatch(args, io);
  } catch {
    io.error(printedJson({ result: 'internal-failure', message: 'the command stopped on an unforeseen condition; nothing is concluded from it' }));
    return EXIT_INTERNAL;
  }
}

async function dispatch(args: readonly string[], io: CliIo): Promise<number> {
  const [command, ...rest] = args;
  if (command === '--version' && rest.length === 0) {
    io.out(`${PRODUCT_NAME} ${PRODUCT_VERSION} (${PRODUCT_LICENSE})`);
    return EXIT_OK;
  }
  if ((command === '--help' || command === undefined) && rest.length === 0) {
    for (const line of USAGE) {
      io.out(line);
    }
    return EXIT_OK;
  }
  /** A command that publishes, between the records of its start and its end. */
  const run = async <T extends CommandOutcome | IngestOutcome>(operation: Operation, work: () => Promise<T>): Promise<T | CommandOutcome> => {
    const outcome = await recorded(operation, work, (message) => {
      io.error(`${PRODUCT_NAME}: ${message}`);
    });
    return outcome.kind === 'published' && typeof operation.workspace !== 'string' ? { ...outcome, summary: { ...outcome.summary, completeWith: 'the bases it was made over' } } : outcome;
  };
  if (command === 'ingest') {
    const options = parseIngest(rest);
    if (options === null) return unsupported(args, io);
    const { workspace, config, candidates, fixture } = options;
    return report(await run({ command, workspace, run: null, files: { config, candidates, bundle: path.join(fixture, BUNDLE_FILE) } }, () => ingest(options)), io);
  }
  if (command === 'validate') {
    const at = parseLocated(rest, 'write', ['--run', '--spec'], ['--run', '--spec']);
    if (at === null) return unsupported(args, io);
    const options = { workspace: at.workspace, run: at.flags.get('--run') ?? '', spec: at.flags.get('--spec') ?? '' };
    return report(await run({ command, workspace: at.workspace, run: options.run, files: { spec: options.spec } }, () => validate(options)), io);
  }
  if (command === 'verify') {
    const at = parseLocated(rest, 'write', ['--run'], ['--run']);
    if (at === null) return unsupported(args, io);
    const options = { workspace: at.workspace, run: at.flags.get('--run') ?? '' };
    return reportVerification(await run({ command, ...options, files: {} }, () => verifyRun(options)), io);
  }
  if (command === 'import-exposure') {
    const at = parseLocated(rest, 'write', ['--run', '--exposure'], ['--run', '--exposure']);
    if (at === null) return unsupported(args, io);
    const options = { workspace: at.workspace, run: at.flags.get('--run') ?? '', exposure: at.flags.get('--exposure') ?? '' };
    return report(await run({ command, workspace: at.workspace, run: options.run, files: { exposure: options.exposure } }, () => importExposure(options)), io);
  }
  if (command === 'access-review') {
    const flags = parseFlags(rest, ['--fixture', '--config', '--output'], ['--fixture', '--config']);
    const output = flags?.get('--output') ?? 'summary';
    if (flags === null || (output !== 'summary' && output !== 'evidence')) return unsupported(args, io);
    return report(await accessReview({ fixture: flags.get('--fixture') ?? '', config: flags.get('--config') ?? '', output }), io);
  }
  if (command === 'classify') {
    const at = parseLocated(rest, 'write', [...CLASSIFICATION_FLAGS, '--output'], CLASSIFICATION_REQUIRED);
    const inputs = at === null ? null : classificationInputs(at);
    const output = at?.flags.get('--output') ?? 'summary';
    if (at === null || inputs === null || (output !== 'summary' && output !== 'claim' && output !== 'run')) return unsupported(args, io);
    if (output !== 'run') return at.flags.has('--into') ? unsupported(args, io) : report(await classify({ ...inputs, output }), io);
    const { workspace, request, domains, groups } = inputs;
    return report(await run({ command, workspace, run: inputs.run, files: { request, domains, ...groupFiles(groups) } }, () => classify({ ...inputs, output })), io);
  }
  if (command === 'classify-path') {
    const at = parseLocated(rest, 'write', ['--run', '--path', '--group-fixture', '--group-config'], ['--run', '--path']);
    const inputs = at === null ? null : classificationInputs(at);
    if (at === null || inputs === null) return unsupported(args, io);
    const { workspace, groups } = inputs;
    const options = { workspace, run: inputs.run, path: at.flags.get('--path') ?? '', groups };
    return report(await run({ command, workspace, run: options.run, files: { path: options.path, ...groupFiles(groups) } }, () => classifyPath(options)), io);
  }
  if (command === 'baseline') {
    const at = parseLocated(rest, 'read', ['--run', '--path', '--group-fixture', '--group-config', '--output'], ['--run', '--path', '--output']);
    const inputs = at === null ? null : classificationInputs(at);
    if (at === null || inputs === null) return unsupported(args, io);
    const { workspace, run: from, groups } = inputs;
    return report(await baseline({ workspace, run: from, groups, path: at.flags.get('--path') ?? '', output: at.flags.get('--output') ?? '' }), io);
  }
  if (command === 'seal') {
    const at = parseFlags(rest, SEAL_FLAGS, SEAL_FLAGS);
    if (at === null) return unsupported(args, io);
    return report(await seal({ protocol: at.get('--protocol') ?? '', results: at.get('--results') ?? '', output: at.get('--output') ?? '' }), io);
  }
  if (command === 'gate') {
    const at = parseFlags(rest, GATE_FLAGS, GATE_FLAGS);
    if (at === null) return unsupported(args, io);
    return report(await gate({ protocol: at.get('--protocol') ?? '', scenarios: at.get('--scenarios') ?? '', results: at.get('--results') ?? '', sealed: at.get('--sealed') ?? '', output: at.get('--output') ?? '' }), io);
  }
  if (command === 'verify-classification') {
    const at = parseLocated(rest, 'read', [...CLASSIFICATION_FLAGS, '--classification'], [...CLASSIFICATION_REQUIRED, '--classification']);
    const inputs = at === null ? null : classificationInputs(at);
    if (at === null || inputs === null) return unsupported(args, io);
    return reportVerification(await verifyClassification({ ...inputs, classification: at.flags.get('--classification') ?? '' }), io);
  }
  if (command === 'inspect') {
    const at = parseLocated(rest, 'read', ['--run', '--verification'], ['--run']);
    if (at === null) return unsupported(args, io);
    return report(await inspect({ workspace: at.workspace, run: at.flags.get('--run') ?? '', verification: at.flags.get('--verification') ?? null }), io);
  }
  if (command === 'report') {
    const at = parseLocated(rest, 'read', ['--run', '--verification', '--exposure', '--format', '--output'], ['--run', '--format', '--output']);
    const format = REPORT_FORMATS.find((f) => f === at?.flags.get('--format'));
    if (at === null || format === undefined) return unsupported(args, io);
    return report(await writeReport({ workspace: at.workspace, run: at.flags.get('--run') ?? '', verification: at.flags.get('--verification') ?? null, exposure: at.flags.get('--exposure') ?? null, format, output: at.flags.get('--output') ?? '' }), io);
  }
  if (command === 'explain') {
    const at = parseLocated(rest, 'read', ['--run', '--verification', '--exposure', '--step'], ['--run']);
    const step = at?.flags.get('--step') ?? null;
    if (at === null || (step !== null && !/^[1-9][0-9]{0,2}$/u.test(step))) return unsupported(args, io);
    const outcome = await explain({ workspace: at.workspace, run: at.flags.get('--run') ?? '', verification: at.flags.get('--verification') ?? null, exposure: at.flags.get('--exposure') ?? null, step: step === null ? null : Number(step) });
    if (outcome.kind !== 'text') return report(outcome, io);
    io.out(outcome.text.trimEnd());
    return EXIT_OK;
  }
  return unsupported(args, io);
}
