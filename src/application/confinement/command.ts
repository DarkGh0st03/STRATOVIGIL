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
import { randomBytes } from 'node:crypto';
import { lstat, mkdir, mkdtemp, readFile, realpath, rename, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { withRetry } from '../../adapters/fs-common.js';
import { FsArtifactStore, writeNewFile } from '../../adapters/index.js';
import { canonicalBytes, isSha256Hex, sha256Hex } from '../../foundation/index.js';
import type { ContainerRuntime } from '../../ports/container-runtime.js';
import { buildIdentity } from '../build-info.js';
import { takeResources } from '../resources.js';
import { workspaceProblem } from '../workspace.js';
import { ConfinementRefused, executeConfined, type ConfinedRun } from './execute.js';
import { anchoredLabels, checkLabelledOutput, stageLabels } from './labels.js';
import { APPLICATION_DIRECTORY, DEFAULT_LIMITS, INPUT_DIRECTORY, PROFILE_VERSION, WORKSPACE_DIRECTORY, confinedUser, digestOf, type ConfinementLimits } from './profile.js';
import { StagingError, collectFile, collectWorkspace, distributionDigest, giveTo, liesIn, makeWorkspace, stageDirectory, stageFile, stageWorkspace, watchWorkspace, writeNew, writing, WriteError, type StagedInput } from './staging.js';

export const RECORD_SCHEMA = 'stratovigil.confinement-record/v0.2';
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

type FlagKind = 'directory' | 'file' | 'labels' | 'workspace' | 'run' | 'text' | 'new-file';
/** What a command leaves besides what it prints: one run in a new workspace, one new file, or nothing. */
type Writes = 'run' | 'file' | 'nothing';

interface CommandProfile {
  readonly flags: Readonly<Record<string, { readonly kind: FlagKind; readonly required: boolean }>>;
  readonly writes: (values: ReadonlyMap<string, string>) => Writes;
  /** The program of the product that has the command; the main one when absent. */
  readonly program?: string;
}

const always = (writes: Writes) => (): Writes => writes;
const OVER_A_RUN = { '--workspace': { kind: 'workspace', required: true }, '--run': { kind: 'run', required: true } } as const;
const VERIFIED = { ...OVER_A_RUN, '--verification': { kind: 'run', required: false } } as const;
const SHOWN = { ...VERIFIED, '--exposure': { kind: 'run', required: false } } as const;
const GROUPS = { '--group-fixture': { kind: 'directory', required: false }, '--group-config': { kind: 'file', required: false } } as const;
const ASKED = { ...OVER_A_RUN, '--request': { kind: 'file', required: true }, '--domains': { kind: 'file', required: false }, ...GROUPS } as const;

/** The closed set of confined commands. A command that is not here cannot run confined. */
const COMMANDS: Readonly<Record<string, CommandProfile>> = Object.freeze({
  ingest: { flags: { '--fixture': { kind: 'directory', required: true }, '--config': { kind: 'file', required: true }, '--candidates': { kind: 'file', required: false } }, writes: always('run') },
  validate: { flags: { ...OVER_A_RUN, '--spec': { kind: 'file', required: true } }, writes: always('run') },
  verify: { flags: OVER_A_RUN, writes: always('run') },
  inspect: { flags: VERIFIED, writes: always('nothing') },
  'import-exposure': { flags: { ...OVER_A_RUN, '--exposure': { kind: 'file', required: true } }, writes: always('run') },
  report: { flags: { ...SHOWN, '--format': { kind: 'text', required: true }, '--output': { kind: 'new-file', required: true } }, writes: always('file') },
  explain: { flags: { ...SHOWN, '--step': { kind: 'text', required: false } }, writes: always('nothing') },
  classify: { flags: { ...ASKED, '--output': { kind: 'text', required: false } }, writes: (values) => (values.get('--output') === 'run' ? 'run' : 'nothing') },
  'classify-path': { flags: { ...OVER_A_RUN, '--path': { kind: 'file', required: true }, ...GROUPS }, writes: always('run') },
  baseline: { flags: { ...OVER_A_RUN, '--path': { kind: 'file', required: true }, ...GROUPS, '--output': { kind: 'new-file', required: true } }, writes: always('file') },
  seal: { flags: { '--protocol': { kind: 'file', required: true }, '--results': { kind: 'directory', required: true }, '--output': { kind: 'new-file', required: true } }, writes: always('file') },
  gate: { flags: { '--protocol': { kind: 'file', required: true }, '--scenarios': { kind: 'directory', required: true }, '--results': { kind: 'directory', required: true }, '--sealed': { kind: 'file', required: true }, '--output': { kind: 'new-file', required: true } }, writes: always('file') },
  'verify-classification': { flags: { ...ASKED, '--classification': { kind: 'file', required: true } }, writes: always('nothing') },
  score: {
    program: 'scoring/main.js',
    flags: { '--protocol': { kind: 'file', required: true }, '--sealed': { kind: 'file', required: true }, '--gate': { kind: 'file', required: true }, '--anchor': { kind: 'file', required: true }, '--labels': { kind: 'labels', required: true }, '--output': { kind: 'new-file', required: true } },
    writes: always('file'),
  },
  'access-review': { flags: { '--fixture': { kind: 'directory', required: true }, '--config': { kind: 'file', required: true }, '--output': { kind: 'text', required: false } }, writes: always('nothing') },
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
  '  --new-workspace  where a command that publishes a run leaves its workspace, complete',
  '                   with what it was given; must not exist',
  '',
  'Commands and arguments, as without confinement and without a workspace to write:',
  '  ingest --fixture <dir> --config <file> [--candidates <file>]',
  '  validate --workspace <dir> --run <ingest-run-id> --spec <file>',
  '  verify --workspace <dir> --run <validate-run-id>',
  '  inspect --workspace <dir> --run <validate-run-id> [--verification <verify-run-id>]',
  '  import-exposure --workspace <dir> --run <ingest-run-id> --exposure <file>',
  '  report --workspace <dir> --run <run-id> [--verification <verify-run-id>] [--exposure <import-run-id>]',
  '           --format json|html --output <new file>',
  '  explain --workspace <dir> --run <run-id> [--verification <verify-run-id>] [--exposure <import-run-id>] [--step <n>]',
  '  classify --workspace <dir> --run <ingest-run-id> --request <file> [--domains <file>]',
  '           [--group-fixture <dir> --group-config <file>] [--output summary|claim|run]',
  '  classify-path --workspace <dir> --run <ingest-run-id> --path <file>',
  '           [--group-fixture <dir> --group-config <file>]',
  '  baseline --workspace <dir> --run <ingest-run-id> --path <file> --output <new file>',
  '           [--group-fixture <dir> --group-config <file>]',
  '  seal --protocol <file> --results <dir> --output <new file>',
  '  gate --protocol <file> --scenarios <dir> --results <dir> --sealed <file> --output <new file>',
  '  score --protocol <file> --sealed <file> --gate <file> --anchor <file> --labels <file>',
  '           --output <new file>',
  '           The labels have to be those of the entry before the run. The files of the',
  '           labels and of the result end with labels.json, which no other command takes.',
  '  verify-classification --workspace <dir> --run <ingest-run-id> --request <file> --classification <file>',
  '           [--domains <file>] [--group-fixture <dir> --group-config <file>]',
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
  readonly writes: Writes;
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
    if (known.kind === 'text' && !/^[a-z0-9]+$/.test(value)) return null;
    values.set(flag, value);
  }
  const image = own.get('--image');
  const records = own.get('--records');
  const newWorkspace = own.get('--new-workspace') ?? null;
  const writes = profile.writes(values);
  const complete = Object.entries(profile.flags).every(([flag, { required }]) => !required || values.has(flag));
  if (image === undefined || records === undefined || !complete || (newWorkspace !== null) !== (writes === 'run')) return null;
  return { image, records, newWorkspace, command, profile, writes, values };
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

/** The file a command is told to write; null when it writes none. */
const newFileOf = ({ profile, values }: Request): string | null => {
  const file = [...values].find(([flag]) => profile.flags[flag]?.kind === 'new-file')?.[1];
  return file === undefined ? null : path.resolve(file);
};
/** The file of the labels; null for a command that takes none. */
const labelsOf = ({ profile, values }: Request): string | null => [...values].find(([flag]) => profile.flags[flag]?.kind === 'labels')?.[1] ?? null;
/** What a command says of an output that lies over bases, last in its summary: the new workspace holds them already. */
const COMPLETED_BY_BASES = /,\n {2}"completeWith": "[^"\n]*"(?=\n\}\n?$)/u;
/** Its name in the output directory of the run. */
const NEW_FILE = 'output';

/** Refuses places for records and results that would change an input or one another. */
async function checkPlaces(request: Request): Promise<void> {
  const inputs = [...request.values].filter(([flag]) => ['directory', 'workspace'].includes(request.profile.flags[flag]?.kind ?? '')).map(([, value]) => value);
  const newFile = newFileOf(request);
  const outputs = [request.records, ...(request.newWorkspace === null ? [] : [request.newWorkspace]), ...(newFile === null ? [] : [newFile])];
  for (const input of inputs) {
    for (const output of outputs) if (await liesIn(input, output)) throw new StagingError(`${output} is inside an input`);
  }
  const labels = labelsOf(request);
  if (labels !== null && newFile !== null) {
    await checkLabelledOutput(newFile);
    for (const [, other] of [...request.values].filter(([flag]) => ['directory', 'workspace', 'file'].includes(request.profile.flags[flag]?.kind ?? ''))) {
      if (await liesIn(other, labels)) throw new StagingError('the labels are inside another input');
    }
  }
  if (request.newWorkspace !== null && (await liesIn(request.newWorkspace, request.records))) throw new StagingError('the records are inside the new workspace');
}

/** Its name is the digest of its content, so each has a random member: two runs may end alike in the same millisecond. */
async function writeRecord(directory: string, value: Readonly<Record<string, unknown>>): Promise<string> {
  const bytes = canonicalBytes({ ...value, recordId: randomBytes(16).toString('hex') });
  if (!bytes.ok) throw new Error(`the record cannot be written: ${bytes.error}`);
  const file = path.join(directory, `${sha256Hex(bytes.value)}.json`);
  await writeNew(file, bytes.value);
  return file;
}

interface Staged {
  readonly argv: string[];
  readonly inputs: StagedInput[];
  /** Copy of the workspace the run is given, which it cannot write; null when it is given none. */
  readonly base: string | null;
}

/** Copies every input into the directories of the run and translates the arguments to what the container sees. */
async function stage(request: Request, input: string): Promise<Staged> {
  const argv = [`${APPLICATION_DIRECTORY}/dist/application/${request.profile.program ?? 'main.js'}`, request.command];
  const inputs: StagedInput[] = [];
  let base: string | null = null;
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
      case 'labels': {
        const staged = await stageLabels(role, value, path.join(input, role), await anchoredLabels(request.values.get('--anchor') ?? ''));
        inputs.push(staged.input);
        argv.push(flag, `${INPUT_DIRECTORY}/${role}/${staged.name}`);
        break;
      }
      case 'workspace': {
        base = path.join(input, role);
        inputs.push(await stageWorkspace(value, base));
        argv.push('--base', `${INPUT_DIRECTORY}/${role}`, ...(request.writes === 'run' ? ['--into', WORKSPACE_DIRECTORY] : []));
        break;
      }
      case 'new-file':
        argv.push(flag, `${WORKSPACE_DIRECTORY}/${NEW_FILE}`);
        break;
      default:
        argv.push(flag, value);
    }
  }
  if (request.writes === 'run' && base === null) argv.push('--workspace', WORKSPACE_DIRECTORY);
  return { argv, inputs, base };
}

/** The commands a manifest may name where they are not only the one that published it. */
const MANIFEST_COMMANDS: Readonly<Record<string, readonly string[]>> = { verify: ['verify', 'verify-classification'], 'classify-path': ['classify'] };

/** The one run the command had to publish, read back with every object it refers to. */
async function publishedRun(command: string, workspace: string, runs: readonly string[]): Promise<string> {
  const [runId, ...others] = runs;
  if (runId === undefined || others.length > 0) throw new StagingError(`the run published ${String(runs.length)} manifests instead of one`);
  const store = await FsArtifactStore.open(workspace);
  try {
    const run = await store.readRun(runId);
    if (!run.ok) throw new StagingError(`the published run is not intact: ${run.error.message}`);
    if (!(MANIFEST_COMMANDS[command] ?? [command]).includes(run.value.manifest.semantic.command)) throw new StagingError(`the run did not publish a manifest of ${command}`);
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
  let placed: string | null = null;
  try {
    if (/[,"\r\n]/.test(scratch)) throw new StagingError('the path of the temporary directory cannot be mounted');
    if (newWorkspace !== null) {
      const problem = await workspaceProblem(newWorkspace);
      if (problem !== null) throw new StagingError(problem.message);
      if (await stat(newWorkspace).then(() => true, () => false)) throw new StagingError('the new workspace exists already');
    }
    await checkPlaces(request);
    const image = await builtImage(request.image);
    const newFile = newFileOf(request);
    if (newFile !== null) {
      if (await lstat(newFile).then(() => true, () => false)) throw new StagingError('the file to write exists already');
      if (!(await stat(path.dirname(newFile))).isDirectory()) throw new StagingError('the file to write is not in a directory');
    }
    const staged = await stage(request, input);
    const writable = request.writes !== 'nothing';
    if (request.writes === 'run') await makeWorkspace(workspace);
    else if (writable) await mkdir(workspace);
    const user = confinedUser();
    // Readable for the user of the run also where the caller's files are private; the mount keeps the inputs unchanged.
    await giveTo(user, input);
    if (writable) await giveTo(user, workspace);
    await mkdir(request.records, { recursive: true });

    const bounds = { files: limits.outputFiles, bytes: limits.outputBytes };
    const startedAt = new Date().toISOString();
    const profile = { version: PROFILE_VERSION, command, limits: { ...limits } };
    const distribution = dependencies.distribution ?? (await distributionDigest());
    const common = { profile, inputs: staged.inputs };
    const excess = writable ? await watchWorkspace(workspace, bounds, limits.outputBytes) : () => Promise.resolve(null);
    let run: ConfinedRun;
    try {
      if (image.distribution !== distribution) throw new ConfinementRefused(['the image was built from another build than this wrapper']);
      run = await executeConfined(runtime, {
        image: image.id,
        distribution,
        argv: staged.argv,
        input,
        workspace: writable ? workspace : null,
        user,
        limits,
        excess,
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

    // Of a run that was stopped the line may be missing: that says nothing else about it.
    const { text: stderr, resources } = takeResources(run.stderr);
    let outputs: Record<string, unknown> | null = null;
    let fault: { readonly ending: 'unusable-output' | 'not-written'; readonly message: string } | null = null;
    // The result is in its place before the record says so, and goes again when the record cannot be written.
    try {
      if (run.ending === 'exited' && (run.exitCode === 0 || run.exitCode === EXIT_VERIFICATION_FAILED) && newWorkspace !== null) {
        await writing(mkdir(path.dirname(path.resolve(newWorkspace)), { recursive: true }));
        pending = await writing(mkdtemp(`${path.resolve(newWorkspace)}.incomplete-`));
        const collected = await collectWorkspace(workspace, staged.base, bounds, pending);
        const published = await publishedRun(command, pending, collected.runs);
        const [made, wanted] = [pending, newWorkspace];
        // On Windows another program may hold a file that was just written.
        await writing(withRetry(() => rename(made, wanted)));
        [pending, placed] = [null, newWorkspace];
        outputs = { run: published, files: collected.added.length, bytes: collected.addedBytes, sha256: collected.sha256 };
      } else if (run.ending === 'exited' && run.exitCode === 0 && newFile !== null) {
        const bytes = await collectFile(workspace, NEW_FILE, bounds);
        const written = await writeNewFile(newFile, bytes, []);
        if (!written.ok) throw new WriteError(written.message);
        placed = newFile;
        outputs = { file: sha256Hex(bytes), bytes: bytes.byteLength };
      }
    } catch (error) {
      fault = { ending: error instanceof WriteError ? 'not-written' : 'unusable-output', message: messageOf(error) };
    }
    const record = await writeRecord(request.records, {
      schema: RECORD_SCHEMA,
      ...common,
      profileSha256: digestOf(profile),
      image,
      comparison: 'conforms',
      effective: run.effective,
      effectiveSha256: digestOf(run.effective),
      changedSettings: run.changed,
      engine: run.engine,
      host: { platform: os.platform(), cpu: os.cpus()[0]?.model ?? '', cpus: os.cpus().length, memoryBytes: os.totalmem() },
      build: await buildIdentity(),
      outputs,
      ending: fault?.ending ?? run.ending,
      exitCode: run.exitCode,
      containerRemoved: run.removed,
      leftovers: run.leftovers,
      startedAt,
      finishedAt: new Date().toISOString(),
      wallMs: run.wallMs,
      resources,
    });
    placed = null;
    if (!run.removed || run.leftovers.length > 0) say({ warning: 'containers left behind', thisRun: !run.removed, earlier: run.leftovers });
    if (run.ending !== 'exited' || fault !== null) {
      say({ result: 'stopped', ending: fault?.ending ?? run.ending, message: fault?.message ?? (run.changed.length > 0 ? `the engine reports other settings after the run: ${run.changed.join(', ')}` : null), record });
      return fault?.ending === 'not-written' ? EXIT_IOERR : EXIT_STOPPED;
    }
    io.out(newWorkspace === null ? run.stdout : run.stdout.replace(COMPLETED_BY_BASES, ''));
    io.error(stderr);
    say({ result: 'confined', exitCode: run.exitCode, workspace: outputs === null ? null : newWorkspace, ...(outputs === null || newFile === null ? {} : { file: newFile }), record });
    return run.exitCode;
  } catch (error) {
    const isInput = error instanceof StagingError || (error instanceof Error && 'path' in error && 'code' in error && error.code === 'ENOENT');
    say({ result: isInput ? 'input-error' : 'store-error', message: messageOf(error), published: false });
    return isInput ? EXIT_DATAERR : EXIT_IOERR;
  } finally {
    for (const left of [pending, placed]) if (left !== null) await rm(left, { recursive: true, force: true });
    await rm(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}
