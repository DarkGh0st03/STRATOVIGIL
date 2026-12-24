// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The directory a benchmark run leaves (M7b): the journal, the confinement
 * records and, for every step of the plan, what it left. `seal` lists all of
 * it once and concludes nothing. Whoever reads a run makes the list again.
 */
import { FsInputReader, readOperatorFile, writeNewFile } from '../../adapters/index.js';
import { ARTEFACT_JSON_LIMITS, BENCHMARK_RUN_LIMITS, MAX_STORED_OBJECT_BYTES, SEALED_RUN_SCHEMA, SealedRun } from '../../domain/index.js';
import { canonicalBytes, sha256Hex } from '../../foundation/index.js';
import { MAX_INPUT_BYTES, filesBelow } from '../confinement/staging.js';
import { readOrFail } from '../group-input.js';
import { CommandFailure, fail } from '../path-common.js';
import type { CommandOutcome } from '../validate.js';
import { readProtocol } from './protocol.js';
import { digestOrFail, documentOf } from './scenarios.js';

export const JOURNAL_FILE = 'journal.json';
export const RECORDS = 'records';

/** Every regular file of the results with its size and digest; a link or a special file refuses them. */
export async function listResults(directory: string): Promise<SealedRun['files']> {
  try {
    const reader = await FsInputReader.open(directory);
    const files = [];
    for (const { name } of await filesBelow(directory, { files: BENCHMARK_RUN_LIMITS.maxFiles, bytes: MAX_INPUT_BYTES })) {
      const bytes = await readOrFail('results', reader.read(name, MAX_STORED_OBJECT_BYTES));
      files.push({ name, size: bytes.byteLength, sha256: sha256Hex(bytes) });
    }
    return files;
  } catch (error) {
    if (error instanceof CommandFailure) throw error;
    return fail('input-error', 'results', { code: 'results-directory', message: error instanceof Error ? error.message : String(error) });
  }
}

/** Writes one document in a new file outside the directories that were read, and returns the digest of its bytes. */
export async function writeDocument(output: string, value: unknown, kept: readonly string[]): Promise<string> {
  const bytes = canonicalBytes(value);
  if (!bytes.ok) return fail('input-error', 'output', { code: 'not-canonical', message: bytes.error });
  if (bytes.value.byteLength > ARTEFACT_JSON_LIMITS.maxBytes) return fail('input-error', 'output', { code: 'too-large', message: 'the document is larger than a reader takes' });
  const written = await writeNewFile(output, bytes.value, kept);
  if (!written.ok) return fail(written.code === 'io' ? 'store-error' : 'input-error', 'output', { code: written.code, message: written.message });
  return sha256Hex(bytes.value);
}

export const readSealedRun = async (file: string): Promise<SealedRun> => documentOf(await readOrFail('sealed-run', readOperatorFile(file, ARTEFACT_JSON_LIMITS.maxBytes)), SealedRun, 'sealed-run');

/** The outcome of a command that gives a summary; what it refuses is an outcome too. */
export async function commandOutcome(work: () => Promise<Record<string, unknown>>): Promise<CommandOutcome> {
  try {
    return { kind: 'published', summary: await work() };
  } catch (error) {
    if (error instanceof CommandFailure) return { kind: error.kind, stage: error.stage, issues: error.issues };
    throw error;
  }
}

export interface SealOptions {
  readonly protocol: string;
  readonly results: string;
  readonly output: string;
}

/** `seal` command: the list of everything a run left, in one new file outside it. */
export function seal({ protocol, results, output }: SealOptions): Promise<CommandOutcome> {
  return commandOutcome(async () => {
    const protocolDigest = digestOrFail(await readProtocol(protocol), 'protocol');
    const files = await listResults(results);
    if (!files.some((f) => f.name === JOURNAL_FILE)) return fail('input-error', 'results', { code: 'no-journal', message: 'the run did not come to its end' });
    const sha256 = await writeDocument(output, SealedRun.parse({ schema: SEALED_RUN_SCHEMA, protocolDigest, files }), [results]);
    return { result: 'run-sealed', command: 'seal', protocolDigest, files: files.length, sha256 };
  });
}
