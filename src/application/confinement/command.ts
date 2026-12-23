// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Product commands under the confined profile (M6). The command, its flags
 * and their meaning are those of the native command line, with two
 * differences: what a command publishes goes to a new workspace, and the
 * workspace it reads is never changed.
 *
 * The record of a run is written here, outside the container and in a
 * directory no container sees. It says what the engine reported, not what the
 * confined process says about itself. It is not signed: whoever can write to
 * the host can forge it.
 */
import { mkdir, mkdtemp, readFile, realpath, rename, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { FsArtifactStore } from '../../adapters/index.js';
import { canonicalBytes, isSha256Hex, sha256Hex } from '../../foundation/index.js';
import type { ContainerRuntime } from '../../ports/container-runtime.js';
import { buildIdentity } from '../build-info.js';
import { workspaceProblem } from '../workspace.js';
import { ConfinementRefused, executeConfined, type ConfinedRun } from './execute.js';
import { APPLICATION_DIRECTORY, DEFAULT_LIMITS, INPUT_DIRECTORY, PROFILE_VERSION, WORKSPACE_DIRECTORY, confinedUser, digestOf, type ConfinementLimits } from './profile.js';
import { StagingError, collectWorkspace, distributionDigest, giveTo, liesIn, makeWorkspace, stageDirectory, stageFile, stageWorkspace, watchWorkspace, writeNew, type StagedInput } from './staging.js';

export const RECORD_SCHEMA = 'stratovigil.confinement-record/v0.1';
export const REFUSAL_SCHEMA = 'stratovigil.confinement-refusal/v0.1';

const EXIT_USAGE = 64;
/** An input cannot be given to a run. */
const EXIT_DATAERR = 65;
/** The profile could not be applied; nothing was started. */
export const EXIT_NOT_CONFINED = 69;
/** The record or the new workspace could not be written. */
const EXIT_IOERR = 74;
/** Stopped by a bound, or ended in a way that says nothing: no result of the run may be used. */
export const EXIT_STOPPED = 75;
/** A verification was completed and its status is FAILED: the command published a run, as with 0. */
const EXIT_VERIFICATION_FAILED = 76;

type FlagKind = 'directory' | 'file' | 'workspace' | 'run' | 'text';

interface CommandProfile {
  readonly flags: Readonly<Record<string, { readonly kind: FlagKind; readonly required: boolean }>>;
  /** The command publishes exactly one run, in a new workspace. */
  readonly publishes: boolean;
}

/** The closed set of confined commands. A command that is not here cannot run confined. */
const COMMANDS: Readonly<Record<string, CommandProfile>> = Object.freeze({
  ingest: { flags: { '--fixture': { kind: 'directory', required: true }, '--config': { kind: 'file', required: true }, '--candidates': { kind: 'file', required: false } }, publishes: true },
  validate: { flags: { '--workspace': { kind: 'workspace', required: true }, '--run': { kind: 'run', required: true }, '--spec': { kind: 'file', required: true } }, publishes: true },
  verify: { flags: { '--workspace': { kind: 'workspace', required: true }, '--run': { kind: 'run', required: true } }, publishes: true },
  inspect: { flags: { '--workspace': { kind: 'workspace', required: true }, '--run': { kind: 'run', required: true }, '--verification': { kind: 'run', required: false } }, publishes: false },
  'access-review': { flags: { '--fixture': { kind: 'directory', required: true }, '--config': { kind: 'file', required: true }, '--output': { kind: 'text', required: false } }, publishes: false },
});

export const USAGE = [
  'Usage: node dist/application/confinement/main.js --image <file> --records <dir> [--new-workspace <dir>] <command> <arguments>',
  '',
  'Runs one command in a container without network, credentials or write access to',
  'its inputs. The container starts only if the engine reports exactly the required',
  'settings. There is no fallback to a run without confinement.',
  '',
  '  --image          image.json of the image build, which read the image back',
  '  --records        directory for the record of the run; created when missing;',
  '                   not inside an input or the new workspace',
  '  --new-workspace  where a command that publishes leaves its workspace; must not exist',
  '',
  'Commands and arguments, as without confinement and without a workspace to write:',
  '  ingest --fixture <dir> --config <file> [--candidates <file>]',
  '  validate --workspace <dir> --run <ingest-run-id> --spec <file>',
  '  verify --workspace <dir> --run <validate-run-id>',
  '  inspect --workspace <dir> --run <validate-run-id> [--verification <verify-run-id>]',
  '  access-review --fixture <dir> --config <file> [--output summary|evidence]',
  '',
  'Exit code: the one of the command when it ended by itself; 64 usage; 65 an input',
  'cannot be given to a run; 69 the profile could not be applied and nothing was',
  'started; 74 the results could not be written; 75 stopped by a bound or ended',
  'abnormally. After 65, 69, 74 or 75 there is no result.',
];

export interface ConfinedIo {
  /** Text of the command, passed on as it is. */
  readonly out: (text: string) => void;
  readonly error: (text: string) => void;
}

export interface ConfinedDependencies {
  readonly runtime: ContainerRuntime;
  readonly io: ConfinedIo;
  readonly limits?: ConfinementLimits;
  readonly signal?: AbortSignal;
  /** Product build of this wrapper; read from the package when absent. */
  readonly distribution?: string;
}

interface Request {
  readonly image: string;
  readonly records: string;
  readonly newWorkspace: string | null;
  readonly command: string;
  readonly profile: CommandProfile;
  readonly values: ReadonlyMap<string, string>;
}

function parse(args: readonly string[]): Request | null {
  const own = new Map<string, string>();
  let position = 0;
  while (['--image', '--records', '--new-workspace'].includes(args[position] ?? '')) {
    const [flag = '', value = ''] = args.slice(position, position + 2);
    if (own.has(flag) || value === '' || value.startsWith('--')) return null;
    own.set(flag, value);
    position += 2;
  }
  const command = args[position] ?? '';
  const profile = Object.hasOwn(COMMANDS, command) ? COMMANDS[command] : undefined;
  if (profile === undefined) return null;
  const values = new Map<string, string>();
  for (let i = position + 1; i < args.length; i += 2) {
    const [flag = '', value = ''] = args.slice(i, i + 2);
    const known = Object.hasOwn(profile.flags, flag) ? profile.flags[flag] : undefined;
    if (known === undefined || values.has(flag) || value === '' || value.startsWith('--')) return null;
    if (known.kind === 'run' && !isSha256Hex(value)) return null;
    if (known.kind === 'text' && !/^[a-z]+$/.test(value)) return null;
    values.set(flag, value);
  }
  const image = own.get('--image');
  const records = own.get('--records');
  const newWorkspace = own.get('--new-workspace') ?? null;
  const complete = Object.entries(profile.flags).every(([flag, { required }]) => !required || values.has(flag));
  if (image === undefined || records === undefined || !complete || (newWorkspace !== null) !== profile.publishes) return null;
  return { image, records, newWorkspace, command, profile, values };
}

const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));

interface BuiltImage {
  readonly id: string;
  readonly distribution: string;
  /** Digest of the list of files the image build read back from the image. */
  readonly contentSha256: string;
}

/**
 * The image as its build described it. The label of an image is inherited by
 * every image made from it, so a run takes only the id whose files were read.
 */
async function builtImage(file: string): Promise<BuiltImage> {
  let value: unknown;
  try {
    value = JSON.parse(await readFile(file, 'utf8'));
  } catch (error) {
    throw new StagingError(`the description of the image cannot be read: ${messageOf(error)}`);
  }
  const { image, distribution, contentSha256 } = (typeof value === 'object' && value !== null ? value : {}) as Record<string, unknown>;
  if (typeof image !== 'string' || typeof distribution !== 'string' || typeof contentSha256 !== 'string' || !isSha256Hex(contentSha256)) throw new StagingError(`${file} is not the description of an image`);
  return { id: image, distribution, contentSha256 };
}

/** Refuses places for records and results that would change an input or one another. */
async function checkPlaces(request: Request): Promise<void> {
  const inputs = [...request.values].filter(([flag]) => ['directory', 'workspace'].includes(request.profile.flags[flag]?.kind ?? '')).map(([, value]) => value);
  const outputs = [request.records, ...(request.newWorkspace === null ? [] : [request.newWorkspace])];
  for (const input of inputs) {
    for (const output of outputs) if (await liesIn(input, output)) throw new StagingError(`${output} is inside an input`);
  }
  if (request.newWorkspace !== null && (await liesIn(request.newWorkspace, request.records))) throw new StagingError('the records are inside the new workspace');
}

async function writeRecord(directory: string, value: unknown): Promise<string> {
  const bytes = canonicalBytes(value);
  if (!bytes.ok) throw new Error(`the record cannot be written: ${bytes.error}`);
  const file = path.join(directory, `${sha256Hex(bytes.value)}.json`);
  await writeNew(file, bytes.value);
  return file;
}

interface Staged {
  readonly argv: string[];
  readonly inputs: StagedInput[];
  /** Names of the workspace files the run was given, and their size. */
  readonly given: ReadonlySet<string>;
  readonly givenBytes: number;
}

/** Copies every input into the directories of the run and translates the arguments to what the container sees. */
async function stage(request: Request, input: string, workspace: string): Promise<Staged> {
  const argv = [`${APPLICATION_DIRECTORY}/dist/application/main.js`, request.command];
  const inputs: StagedInput[] = [];
  let given: ReadonlySet<string> = new Set();
  let givenBytes = 0;
  await mkdir(input);
  for (const [flag, value] of request.values) {
    const role = flag.slice(2);
    switch (request.profile.flags[flag]?.kind) {
      case 'directory':
        inputs.push(await stageDirectory(role, value, path.join(input, role)));
        argv.push(flag, `${INPUT_DIRECTORY}/${role}`);
        break;
      case 'file': {
        // The name of the file is part of what a command records, so it is kept.
        const staged = await stageFile(role, value, path.join(input, role));
        inputs.push(staged.input);
        argv.push(flag, `${INPUT_DIRECTORY}/${role}/${staged.name}`);
        break;
      }
      case 'workspace': {
        const staged = await stageWorkspace(value, request.profile.publishes ? workspace : path.join(input, role));
        inputs.push(staged.input);
        given = staged.names;
        givenBytes = staged.bytes;
        argv.push(flag, request.profile.publishes ? WORKSPACE_DIRECTORY : `${INPUT_DIRECTORY}/${role}`);
        break;
      }
      default:
        argv.push(flag, value);
    }
  }
  if (request.profile.publishes && !request.values.has('--workspace')) {
    await makeWorkspace(workspace);
    argv.push('--workspace', WORKSPACE_DIRECTORY);
  }
  return { argv, inputs, given, givenBytes };
}

/** The one run the command had to publish, read back with every object it refers to. */
async function publishedRun(command: string, workspace: string, runs: readonly string[]): Promise<string> {
  const [runId, ...others] = runs;
  if (runId === undefined || others.length > 0) throw new StagingError(`the run published ${String(runs.length)} manifests instead of one`);
  const store = await FsArtifactStore.open(workspace);
  try {
    const run = await store.readRun(runId);
    if (!run.ok) throw new StagingError(`the published run is not intact: ${run.error.message}`);
    if (run.value.manifest.semantic.command !== command) throw new StagingError(`the run did not publish a manifest of ${command}`);
  } finally {
    await store.dispose();
  }
  return runId;
}

export async function runConfined(args: readonly string[], dependencies: ConfinedDependencies): Promise<number> {
  const { io, runtime } = dependencies;
  const limits = dependencies.limits ?? DEFAULT_LIMITS;
  const say = (value: Record<string, unknown>): void => { io.error(`${JSON.stringify(value, null, 2)}\n`); };
  if (args.length === 1 && args[0] === '--help') {
    io.out(`${USAGE.join('\n')}\n`);
    return 0;
  }
  const request = parse(args);
  if (request === null) {
    io.error('stratovigil confined: unsupported command or arguments; --help lists them\n');
    return EXIT_USAGE;
  }
  const { command, newWorkspace } = request;

  // Everything a run touches is below this directory, and nothing below it survives the run.
  const scratch = await realpath(await mkdtemp(path.join(os.tmpdir(), 'stratovigil-confined-')));
  const input = path.join(scratch, 'in');
  const workspace = path.join(scratch, 'workspace');
  let pending: string | null = null;
  try {
    if (/[,"\r\n]/.test(scratch)) throw new StagingError('the path of the temporary directory cannot be mounted');
    if (newWorkspace !== null) {
      const problem = await workspaceProblem(newWorkspace);
      if (problem !== null) throw new StagingError(problem.message);
      if (await stat(newWorkspace).then(() => true, () => false)) throw new StagingError('the new workspace exists already');
    }
    await checkPlaces(request);
    const image = await builtImage(request.image);
    const staged = await stage(request, input, workspace);
    const user = confinedUser();
    // Readable for the user of the run also where the caller's files are private; the mount keeps the inputs unchanged.
    await giveTo(user, input);
    if (request.profile.publishes) await giveTo(user, workspace);
    await mkdir(request.records, { recursive: true });

    const bounds = { files: staged.given.size + limits.outputFiles, bytes: staged.givenBytes + limits.outputBytes };
    const startedAt = new Date().toISOString();
    const profile = { version: PROFILE_VERSION, command, limits: { ...limits } };
    const distribution = dependencies.distribution ?? (await distributionDigest());
    const common = { profile, inputs: staged.inputs };
    const withinBounds = request.profile.publishes ? await watchWorkspace(workspace, bounds, limits.outputBytes) : () => Promise.resolve(true);
    let run: ConfinedRun;
    try {
      if (image.distribution !== distribution) throw new ConfinementRefused(['the image was built from another build than this wrapper']);
      run = await executeConfined(runtime, {
        image: image.id,
        distribution,
        argv: staged.argv,
        input,
        workspace: request.profile.publishes ? workspace : null,
        user,
        limits,
        withinBounds,
        ...(dependencies.signal === undefined ? {} : { signal: dependencies.signal }),
      });
    } catch (error) {
      if (!(error instanceof ConfinementRefused)) {
        // The engine failed after the profile was applied: how the run ended is not known.
        const record = await writeRecord(request.records, { schema: RECORD_SCHEMA, ...common, image, comparison: 'conforms', effective: null, outputs: null, ending: 'lost', startedAt, finishedAt: new Date().toISOString() });
        say({ result: 'stopped', ending: 'lost', message: messageOf(error), record });
        return EXIT_STOPPED;
      }
      const record = await writeRecord(request.records, { schema: REFUSAL_SCHEMA, ...common, image, reasons: error.reasons, at: startedAt });
      say({ result: 'not-confined', reasons: error.reasons, started: false, record });
      return EXIT_NOT_CONFINED;
    }

    let outputs: Record<string, unknown> | null = null;
    let unusable: string | null = null;
    if (run.ending === 'exited' && (run.exitCode === 0 || run.exitCode === EXIT_VERIFICATION_FAILED) && newWorkspace !== null) {
      await mkdir(path.dirname(path.resolve(newWorkspace)), { recursive: true });
      pending = await mkdtemp(`${path.resolve(newWorkspace)}.incomplete-`);
      try {
        const collected = await collectWorkspace(workspace, staged.given, bounds, pending);
        outputs = { run: await publishedRun(command, pending, collected.runs), files: collected.added.length, bytes: collected.addedBytes, sha256: collected.sha256 };
      } catch (error) {
        unusable = messageOf(error);
      }
    }
    const usable = run.ending === 'exited' && unusable === null;
    const record = await writeRecord(request.records, {
      schema: RECORD_SCHEMA,
      ...common,
      profileSha256: digestOf(profile),
      image,
      comparison: 'conforms',
      effective: run.effective,
      effectiveSha256: digestOf(run.effective),
      engine: run.engine,
      build: await buildIdentity(),
      outputs,
      ending: unusable === null ? run.ending : 'unusable-output',
      exitCode: run.exitCode,
      containerRemoved: run.removed,
      leftovers: run.leftovers,
      startedAt,
      finishedAt: new Date().toISOString(),
      wallMs: run.wallMs,
      peakMemory: 'not-measured',
    });
    if (!run.removed || run.leftovers.length > 0) say({ warning: 'containers left behind', thisRun: !run.removed, earlier: run.leftovers });
    if (!usable) {
      say({ result: 'stopped', ending: unusable === null ? run.ending : 'unusable-output', message: unusable, record });
      return EXIT_STOPPED;
    }
    if (pending !== null && newWorkspace !== null) {
      await rename(pending, newWorkspace);
      pending = null;
    }
    io.out(run.stdout);
    io.error(run.stderr);
    say({ result: 'confined', exitCode: run.exitCode, workspace: outputs === null ? null : newWorkspace, record });
    return run.exitCode;
  } catch (error) {
    const isInput = error instanceof StagingError || (error instanceof Error && 'path' in error && 'code' in error && error.code === 'ENOENT');
    say({ result: isInput ? 'input-error' : 'store-error', message: messageOf(error), published: false });
    return isInput ? EXIT_DATAERR : EXIT_IOERR;
  } finally {
    if (pending !== null) await rm(pending, { recursive: true, force: true });
    await rm(scratch, { recursive: true, force: true, maxRetries: 5 });
  }
}
