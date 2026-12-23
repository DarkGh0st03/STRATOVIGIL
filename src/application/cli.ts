// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * CLI shell. M0: identity and usage. M1: `ingest` (offline synthetic
 * ingestion). M3: `validate`, `verify`, `inspect` (single-step path
 * validation, independent verification, MC8a exposure). IAM group evidence
 * extension: `access-review` (read-only evidence summary). M4c: `classify`
 * and `verify-classification` (one supplied request). M5: `classify --output
 * run` publishes a run and `verify` takes it as well; `report` and `explain`
 * show a stored run. Every other
 * analysis command still fails explicitly instead of pretending to run (no
 * placeholder semantics).
 */
import { PRODUCT_LICENSE, PRODUCT_NAME, PRODUCT_VERSION } from '../foundation/index.js';
import { accessReview } from './access-review.js';
import type { ClassificationInputOptions } from './classification-inputs.js';
import { classify } from './classify.js';
import { ingest, type IngestOptions } from './ingest.js';
import { inspect } from './inspect.js';
import { REPORT_FORMATS, explain, report as writeReport } from './report.js';
import { validate, type CommandOutcome } from './validate.js';
import { verifyClassification } from './verify-classification.js';
import { verifyRun } from './verify-run.js';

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
  '           [--verification <verify-run-id>] --format json|html --output <new file>',
  '              report of a stored run in one new file outside the workspace. A',
  '              verification counts only when its record is named and bound to',
  '              this result and this build. Evaluates and verifies nothing.',
  '  explain --workspace <dir> --run <validate-run-id or classify-run-id>',
  '           [--verification <verify-run-id>] [--step <n>]',
  '              the same report as text: what was concluded, step by step why,',
  '              what is assumed and what is missing.',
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
  '  verify-classification --workspace <dir> --run <ingest-run-id> --request <file>',
  '           --classification <file> [--domains <file>]',
  '           [--group-fixture <dir> --group-config <file>]',
  '              read-only independent verification of a saved claim over the same',
  '              inputs; the outcome is the one obtained now. Writes nothing.',
  '',
  'Exit codes: 0 completed, whatever the outcome; 64 wrong arguments; 65 input',
  'refused; 70 internal failure; 74 store failure; 76 a verification completed',
  'with status FAILED. No exit code says anything about risk.',
  '',
  'Other analysis commands (gate, bench, score) are not implemented yet;',
  'see docs/README.md for the current scope.',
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

/** Parses `--flag value` pairs: every flag known, none repeated, every required flag present. */
function parseFlags(args: readonly string[], known: readonly string[], required: readonly string[]): Map<string, string> | null {
  const values = new Map<string, string>();
  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i];
    const value = args[i + 1];
    if (flag === undefined || !known.includes(flag) || values.has(flag) || value === undefined || value.length === 0 || value.startsWith('--')) return null;
    values.set(flag, value);
  }
  return required.every((f) => values.has(f)) ? values : null;
}

const CLASSIFICATION_FLAGS = ['--workspace', '--run', '--request', '--domains', '--group-fixture', '--group-config'];
const CLASSIFICATION_REQUIRED = ['--workspace', '--run', '--request'];

/** The inputs both classification commands take; null when only one of the two group options is given. */
function classificationInputs(flags: ReadonlyMap<string, string>): ClassificationInputOptions | null {
  const [fixture, config] = [flags.get('--group-fixture'), flags.get('--group-config')];
  if ((fixture === undefined) !== (config === undefined)) return null;
  return {
    workspace: flags.get('--workspace') ?? '',
    run: flags.get('--run') ?? '',
    request: flags.get('--request') ?? '',
    domains: flags.get('--domains') ?? null,
    groups: fixture === undefined || config === undefined ? null : { fixture, config },
  };
}

function report(outcome: CommandOutcome, io: CliIo): number {
  switch (outcome.kind) {
    case 'published':
      io.out(JSON.stringify(outcome.summary, null, 2));
      return EXIT_OK;
    case 'input-error':
      io.error(JSON.stringify({ result: 'input-error', stage: outcome.stage, issues: outcome.issues, published: false }, null, 2));
      return EXIT_DATAERR;
    case 'store-error':
      io.error(JSON.stringify({ result: 'store-error', stage: outcome.stage, issues: outcome.issues, published: false }, null, 2));
      return EXIT_IOERR;
  }
}

/** The exit code of a command that verifies: a completed verification with status FAILED has one of its own. */
function reportVerification(outcome: CommandOutcome, io: CliIo): number {
  const code = report(outcome, io);
  return code === EXIT_OK && outcome.kind === 'published' && outcome.summary['verificationStatus'] === 'FAILED' ? EXIT_VERIFICATION_FAILED : code;
}

const COMMANDS = ['ingest', 'validate', 'verify', 'inspect', 'access-review', 'classify', 'verify-classification', 'report', 'explain'];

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
    io.error(JSON.stringify({ result: 'internal-failure', message: 'the command stopped on an unforeseen condition; nothing is concluded from it' }, null, 2));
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
  if (command === 'ingest') {
    const options = parseIngest(rest);
    if (options === null) return unsupported(args, io);
    const outcome = await ingest(options);
    switch (outcome.kind) {
      case 'published':
        io.out(JSON.stringify(outcome.summary, null, 2));
        return EXIT_OK;
      case 'input-error':
        io.error(JSON.stringify({ result: 'input-error', stage: outcome.stage, issues: outcome.issues, published: false }, null, 2));
        return EXIT_DATAERR;
      case 'store-error':
        io.error(JSON.stringify({ result: 'store-error', stage: outcome.stage, message: outcome.message, published: false }, null, 2));
        return EXIT_IOERR;
    }
  }
  if (command === 'validate') {
    const flags = parseFlags(rest, ['--workspace', '--run', '--spec'], ['--workspace', '--run', '--spec']);
    if (flags === null) return unsupported(args, io);
    return report(await validate({ workspace: flags.get('--workspace') ?? '', run: flags.get('--run') ?? '', spec: flags.get('--spec') ?? '' }), io);
  }
  if (command === 'verify') {
    const flags = parseFlags(rest, ['--workspace', '--run'], ['--workspace', '--run']);
    if (flags === null) return unsupported(args, io);
    return reportVerification(await verifyRun({ workspace: flags.get('--workspace') ?? '', run: flags.get('--run') ?? '' }), io);
  }
  if (command === 'access-review') {
    const flags = parseFlags(rest, ['--fixture', '--config', '--output'], ['--fixture', '--config']);
    const output = flags?.get('--output') ?? 'summary';
    if (flags === null || (output !== 'summary' && output !== 'evidence')) return unsupported(args, io);
    return report(await accessReview({ fixture: flags.get('--fixture') ?? '', config: flags.get('--config') ?? '', output }), io);
  }
  if (command === 'classify') {
    const flags = parseFlags(rest, [...CLASSIFICATION_FLAGS, '--output'], CLASSIFICATION_REQUIRED);
    const inputs = flags === null ? null : classificationInputs(flags);
    const output = flags?.get('--output') ?? 'summary';
    if (inputs === null || (output !== 'summary' && output !== 'claim' && output !== 'run')) return unsupported(args, io);
    return report(await classify({ ...inputs, output }), io);
  }
  if (command === 'verify-classification') {
    const flags = parseFlags(rest, [...CLASSIFICATION_FLAGS, '--classification'], [...CLASSIFICATION_REQUIRED, '--classification']);
    const inputs = flags === null ? null : classificationInputs(flags);
    if (flags === null || inputs === null) return unsupported(args, io);
    return reportVerification(await verifyClassification({ ...inputs, classification: flags.get('--classification') ?? '' }), io);
  }
  if (command === 'inspect') {
    const flags = parseFlags(rest, ['--workspace', '--run', '--verification'], ['--workspace', '--run']);
    if (flags === null) return unsupported(args, io);
    return report(await inspect({ workspace: flags.get('--workspace') ?? '', run: flags.get('--run') ?? '', verification: flags.get('--verification') ?? null }), io);
  }
  if (command === 'report') {
    const flags = parseFlags(rest, ['--workspace', '--run', '--verification', '--format', '--output'], ['--workspace', '--run', '--format', '--output']);
    const format = REPORT_FORMATS.find((f) => f === flags?.get('--format'));
    if (flags === null || format === undefined) return unsupported(args, io);
    return report(await writeReport({ workspace: flags.get('--workspace') ?? '', run: flags.get('--run') ?? '', verification: flags.get('--verification') ?? null, format, output: flags.get('--output') ?? '' }), io);
  }
  if (command === 'explain') {
    const flags = parseFlags(rest, ['--workspace', '--run', '--verification', '--step'], ['--workspace', '--run']);
    const step = flags?.get('--step') ?? null;
    if (flags === null || (step !== null && !/^[1-9][0-9]{0,2}$/u.test(step))) return unsupported(args, io);
    const outcome = await explain({ workspace: flags.get('--workspace') ?? '', run: flags.get('--run') ?? '', verification: flags.get('--verification') ?? null, step: step === null ? null : Number(step) });
    if (outcome.kind !== 'text') return report(outcome, io);
    io.out(outcome.text.trimEnd());
    return EXIT_OK;
  }
  return unsupported(args, io);
}
