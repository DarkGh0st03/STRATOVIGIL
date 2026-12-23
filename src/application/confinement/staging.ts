// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Directories of a confined run (M6). A run never sees a directory of the
 * host: its inputs are copied into directories made for it, and what it wrote
 * is read back, checked and copied out only after its container has ended.
 */
import { chmod, chown, copyFile, lstat, mkdir, open, opendir, realpath, statfs } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { boundedRead, errorCode } from '../../adapters/fs-common.js';
import { OPERATION_LIMITS } from '../../adapters/fs-operation-log.js';
import { ARTEFACT_JSON_LIMITS, MAX_STORED_OBJECT_BYTES, OperationRecord } from '../../domain/index.js';
import { decodeJson, sha256Hex } from '../../foundation/index.js';
import { packageRoot } from '../workspace.js';

/** An input or an output that may not cross the border of the run. */
export class StagingError extends Error {
  override readonly name = 'StagingError';
}

const MAX_INPUT_FILES = 100_000;
const MAX_INPUT_BYTES = 1024 * 1024 * 1024;
/**
 * Repositories and label material have no place in a run, whatever the command.
 * The directory of the holdout is named `holdout`; every name in which a word
 * begins with it is refused too.
 */
const REFUSED_NAMES = /^\.git$|(?:^|\.)labels\.json$|(?:^|[^a-z0-9])holdout/i;
/** A name refused anywhere in a path is refused for all that lies below it. */
const refusedPart = (file: string): string | undefined => path.resolve(file).split(path.sep).find((part) => REFUSED_NAMES.test(part));
/** The only files of a workspace: objects and manifests, each named by the digest of its bytes. */
const STORE_FILE = /^(?:objects\/(?:raw|canonical)\/sha256\/([0-9a-f]{2})\/(\1[0-9a-f]{62})|runs\/([0-9a-f]{64})\.json)$/;
/** A record of a command that ran, in the output directory of a store. It is no input of any run and has no digest in its name. */
const OPERATION_FILE = /^operations\/\d{17}-([0-9a-f]{32})\.(started|ended)\.json$/;
const STORE_DIRECTORIES = ['objects/raw/sha256', 'objects/canonical/sha256', 'runs', 'tmp'];

/** Directories a full workspace has whatever the number of its files. */
const LAYOUT_DIRECTORIES = 1_000;

interface Entry {
  /** Path below the root, with `/`. */
  readonly name: string;
  readonly size: number;
}

interface Bounds {
  readonly files: number;
  readonly bytes: number;
}

interface Walk {
  readonly refuse?: (name: string) => boolean;
  /** The tree is in use and only measured: what disappears is passed over, and a link or a special file counts as a file. */
  readonly moving?: boolean;
}

/** Every regular file below `root`. A link or a special file, or passing a bound, is an error. */
async function filesBelow(root: string, bounds: Bounds, walk: Walk = {}): Promise<Entry[]> {
  const gone = (error: unknown): null => {
    if (walk.moving === true && errorCode(error) === 'ENOENT') return null;
    throw error;
  };
  const files: Entry[] = [];
  let bytes = 0;
  let directories = 0;
  const checkCount = (): void => {
    if (files.length > bounds.files || directories > bounds.files + LAYOUT_DIRECTORIES) throw new StagingError(`more than ${String(bounds.files)} files`);
  };
  const pending = [''];
  for (let directory = pending.pop(); directory !== undefined; directory = pending.pop()) {
    const entries = await opendir(path.join(root, directory)).catch(gone);
    if (entries === null) continue;
    for await (const entry of entries) {
      const name = directory === '' ? entry.name : `${directory}/${entry.name}`;
      checkCount();
      if (walk.refuse?.(entry.name) === true) throw new StagingError(`${name} may not be given to a run`);
      if (entry.isDirectory()) {
        directories += 1;
        pending.push(name);
        continue;
      }
      if (!entry.isFile() && walk.moving !== true) throw new StagingError(`${name} is a link or a special file`);
      const info = await lstat(path.join(root, name)).catch(gone);
      if (info === null) continue;
      const { size } = info;
      bytes += size;
      files.push({ name, size });
      if (bytes > bounds.bytes) throw new StagingError(`more than ${String(bounds.bytes)} bytes`);
    }
  }
  checkCount();
  return files.sort((a, b) => (a.name < b.name ? -1 : 1));
}

const contains = (parent: string, child: string): boolean => {
  const relative = path.relative(parent, child);
  return relative === '' || (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
};

/** Refuses an input by where it lies, as it was named and as it is without links. */
async function refuseByPlace(source: string): Promise<void> {
  const part = refusedPart(source) ?? refusedPart(await realpath(source));
  if (part !== undefined) throw new StagingError(`${source} may not be given to a run: ${part}`);
}

/** The path without links, also where its end does not exist yet. */
async function placeOf(file: string): Promise<string> {
  const absolute = path.resolve(file);
  const parent = path.dirname(absolute);
  return realpath(absolute).catch(async () => (parent === absolute ? absolute : path.join(await placeOf(parent), path.basename(absolute))));
}

/** Whether `child` is `parent` or lies below it, whatever the links on the way. */
export async function liesIn(parent: string, child: string): Promise<boolean> {
  return contains(await placeOf(parent), await placeOf(child));
}

/** The real path of an input directory. The computer's root, a home directory and the source tree are not inputs. */
async function inputDirectory(directory: string): Promise<string> {
  const info = await lstat(directory);
  if (!info.isDirectory()) throw new StagingError(`${directory} is not a directory`);
  await refuseByPlace(directory);
  const real = await realpath(directory);
  for (const wide of [os.homedir(), packageRoot()]) {
    if (contains(real, await realpath(wide).catch(() => path.resolve(wide)))) throw new StagingError(`${directory} holds more than the input of a run`);
  }
  return real;
}

/** Copies a file for a run, readable by its user. */
async function copyIn(source: string, target: string): Promise<void> {
  await mkdir(path.dirname(target), { recursive: true });
  await copyFile(source, target);
  await chmod(target, 0o644);
}

/** One entry of the record: an input and the digest of what the run was given. */
export interface StagedInput {
  readonly role: string;
  readonly sha256: string;
}

export async function stageFile(role: string, source: string, targetDirectory: string): Promise<{ input: StagedInput; name: string }> {
  const name = path.basename(source);
  await refuseByPlace(source);
  const info = await lstat(source);
  if (!info.isFile() || info.size > MAX_STORED_OBJECT_BYTES) throw new StagingError(`${source} is not a regular file of at most ${String(MAX_STORED_OBJECT_BYTES)} bytes`);
  const target = path.join(targetDirectory, name);
  await copyIn(source, target);
  return { input: { role, sha256: await digestOfFile(target) }, name };
}

async function digestOfFile(file: string, maxBytes = MAX_INPUT_BYTES): Promise<string> {
  const read = await boundedRead(file, maxBytes);
  if (read.state !== 'read') throw new StagingError(`${path.basename(file)} cannot be read: ${read.state}`);
  return sha256Hex(read.bytes);
}

/** Digest of what this wrapper and the image must share: the compiled product, its description and its lockfile. */
export async function distributionDigest(root: string = packageRoot()): Promise<string> {
  const names = (await filesBelow(path.join(root, 'dist'), { files: MAX_INPUT_FILES, bytes: MAX_INPUT_BYTES })).map((f) => `dist/${f.name}`);
  const files = [];
  for (const name of [...names, 'package-lock.json', 'package.json']) files.push({ name, sha256: await digestOfFile(path.join(root, name)) });
  return digestOfList(files);
}

/** Digest of a list of files: their names and digests. */
const digestOfList = (files: readonly { name: string; sha256: string }[]): string => sha256Hex(new TextEncoder().encode(files.map((f) => `${f.name}\u0000${f.sha256}\n`).join('')));

export async function stageDirectory(role: string, source: string, target: string): Promise<StagedInput> {
  const real = await inputDirectory(source);
  await mkdir(target, { recursive: true });
  const files = [];
  for (const { name } of await filesBelow(real, { files: MAX_INPUT_FILES, bytes: MAX_INPUT_BYTES }, { refuse: (n) => REFUSED_NAMES.test(n) })) {
    await copyIn(path.join(real, name), path.join(target, name));
    files.push({ name, sha256: await digestOfFile(path.join(target, name)) });
  }
  return { role, sha256: digestOfList(files) };
}

/** The digest a store file must have, from its name; null when the name is not one of the layout. */
function namedDigest(name: string): string | null {
  const match = STORE_FILE.exec(name);
  return match === null ? null : (match[2] ?? match[3] ?? null);
}

/** Whether the bytes are the record that the name says. */
function isOperationRecord(name: string, bytes: Uint8Array): boolean {
  const [, operationId, state] = OPERATION_FILE.exec(name) ?? [];
  const decoded = bytes.byteLength > OPERATION_LIMITS.maxRecordBytes ? null : decodeJson(bytes, ARTEFACT_JSON_LIMITS);
  const record = OperationRecord.safeParse(decoded?.ok === true ? decoded.value : null);
  return record.success && record.data.operationId === operationId && record.data.state === state;
}

/** Makes an empty workspace. */
export async function makeWorkspace(target: string): Promise<void> {
  for (const directory of STORE_DIRECTORIES) await mkdir(path.join(target, directory), { recursive: true });
}

export interface StagedWorkspace {
  readonly input: StagedInput;
  readonly names: ReadonlySet<string>;
  readonly bytes: number;
}

/** Copies a workspace for a run. Each file must be what its name says. */
export async function stageWorkspace(source: string, target: string): Promise<StagedWorkspace> {
  const real = await inputDirectory(source);
  await makeWorkspace(target);
  const files = [];
  let bytes = 0;
  for (const { name, size } of await filesBelow(real, { files: MAX_INPUT_FILES, bytes: MAX_INPUT_BYTES })) {
    if (name.startsWith('tmp/') || OPERATION_FILE.test(name)) continue; // of earlier commands; never part of a run
    const sha256 = namedDigest(name);
    if (sha256 === null) throw new StagingError(`${name} is not a file of a workspace`);
    await copyIn(path.join(real, name), path.join(target, name));
    if ((await digestOfFile(path.join(target, name), MAX_STORED_OBJECT_BYTES)) !== sha256) throw new StagingError(`${name} does not have the content its name says`);
    files.push({ name, sha256 });
    bytes += size;
  }
  if (files.length === 0) throw new StagingError(`${source} is not a workspace`);
  return { input: { role: 'workspace', sha256: digestOfList(files) }, names: new Set(files.map((f) => f.name)), bytes };
}

/** Gives a directory tree to the user of the run, where the host lets the caller do so. */
export async function giveTo(user: string, directory: string): Promise<void> {
  if (process.getuid?.() !== 0) return; // The user of the run is the caller, or the engine maps ownership.
  const [uid = 0, gid = 0] = user.split(':').map(Number);
  await chown(directory, uid, gid);
  for await (const entry of await opendir(directory, { recursive: true })) {
    await chown(path.join(entry.parentPath, entry.name), uid, gid);
  }
}

/** Whether a workspace in use stays within `bounds`. Files that come and go while it is read are no error. */
export async function withinBounds(directory: string, bounds: Bounds): Promise<boolean> {
  return filesBelow(directory, bounds, { moving: true }).then(() => true, () => false);
}

/** What the disk may lose during a run beyond the bound of the workspace, because other programs use it too. */
const DISK_MARGIN_BYTES = 256 * 1024 * 1024;

/**
 * Measures a workspace during a run: its files against `bounds`, and what its
 * disk lost, because a file that was deleted while open still grows and has no
 * name. Only the losses from one measure to the next are added up, so space
 * that another program frees later or earlier hides nothing.
 */
export async function watchWorkspace(directory: string, bounds: Bounds, addedBytes: number, free = freeSpace): Promise<() => Promise<boolean>> {
  let last = await free(directory);
  let lost = 0;
  return async () => {
    const now = await free(directory);
    lost += Math.max(0, last - now);
    last = now;
    return lost <= addedBytes + DISK_MARGIN_BYTES && (await withinBounds(directory, bounds));
  };
}

async function freeSpace(directory: string): Promise<number> {
  const disk = await statfs(directory);
  return disk.bavail * disk.bsize;
}

export interface CollectedWorkspace {
  /** Names of the files the run added. */
  readonly added: readonly string[];
  readonly addedBytes: number;
  /** Digest of the added files. */
  readonly sha256: string;
  /** Ids of the added manifests. */
  readonly runs: readonly string[];
}

/**
 * Reads what a run left in its workspace, after its container is gone, and
 * copies it to `target`. Every file must belong to the layout and be what its
 * name says, a record of an operation has to follow its contract, and no file that was given may be missing.
 */
export async function collectWorkspace(source: string, given: ReadonlySet<string>, bounds: Bounds, target: string): Promise<CollectedWorkspace> {
  await makeWorkspace(target);
  const added = [];
  const runs = [];
  let addedBytes = 0;
  let known = 0;
  for (const { name, size } of await filesBelow(source, bounds)) {
    const isRecord = OPERATION_FILE.test(name);
    const named = namedDigest(name);
    if (named === null && !isRecord) throw new StagingError(`the run left ${name}, which is not a file of a workspace`);
    const read = await boundedRead(path.join(source, name), MAX_STORED_OBJECT_BYTES);
    const sha256 = read.state === 'read' ? sha256Hex(read.bytes) : null;
    if (read.state !== 'read' || sha256 === null || (isRecord ? !isOperationRecord(name, read.bytes) : sha256 !== named)) throw new StagingError(`the run left ${name} with other content than its name says`);
    await writeNew(path.join(target, name), read.bytes);
    if (given.has(name)) {
      known += 1;
      continue;
    }
    added.push({ name, sha256 });
    addedBytes += size;
    if (name.startsWith('runs/')) runs.push(sha256);
  }
  if (known !== given.size) throw new StagingError('the run removed files it was given');
  return { added: added.map((f) => f.name), addedBytes, sha256: digestOfList(added), runs };
}

/** Writes a file that must not exist, down to the disk. */
export async function writeNew(file: string, bytes: Uint8Array): Promise<void> {
  await mkdir(path.dirname(file), { recursive: true });
  const handle = await open(file, 'wx');
  try {
    await handle.writeFile(bytes);
    await handle.sync();
  } finally {
    await handle.close();
  }
}
