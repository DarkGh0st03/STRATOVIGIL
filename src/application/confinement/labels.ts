// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Labels in a confined run (M7b). One command takes them, by one flag, as one
 * file whose digest the entry before the run has. The wrapper works on that
 * digest only: what a label is, it does not know.
 */
import { chmod, lstat, mkdir, readdir, realpath } from 'node:fs/promises';
import path from 'node:path';
import { readOperatorFile } from '../../adapters/index.js';
import { ARTEFACT_JSON_LIMITS, AnchorProof, JOURNAL_FILE, PreRunEntry, SCENARIO_FILE, SPEC_JSON_LIMITS } from '../../domain/index.js';
import { canonicalDigest, decodeJson, sha256Hex } from '../../foundation/index.js';
import { StagingError, isLabelName, placeOf, refusedPlace, writeNew, type StagedInput } from './staging.js';

/**
 * The digest of the labels in the one entry before the run that the proof
 * holds. Whether the proof holds is for the command to check: a proof made up
 * for other labels passes here and is refused there.
 */
export async function anchoredLabels(proofFile: string): Promise<string> {
  const read = await readOperatorFile(proofFile, ARTEFACT_JSON_LIMITS.maxBytes);
  const decoded = read.state === 'read' ? decodeJson(read.bytes, ARTEFACT_JSON_LIMITS) : null;
  const proof = AnchorProof.safeParse(decoded?.ok === true ? decoded.value : null);
  if (!proof.success) throw new StagingError('the anchor is not the proof of a ledger');
  const entries = proof.data.objects.flatMap(({ type, base64 }) => {
    const value = type === 'blob' ? decodeJson(Buffer.from(base64, 'base64'), SPEC_JSON_LIMITS) : null;
    const entry = PreRunEntry.safeParse(value?.ok === true ? value.value : null);
    return entry.success ? [entry.data.labelSetDigest] : [];
  });
  const [digest, ...others] = entries;
  if (digest === undefined || others.length > 0) throw new StagingError(`the anchor has ${String(entries.length)} entries before the run instead of one`);
  return digest;
}

/** Copies the labels for a run when they are those of `digest`. What was read is what is compared and what is written. */
export async function stageLabels(role: string, source: string, targetDirectory: string, digest: string): Promise<{ input: StagedInput; name: string }> {
  const file = path.resolve(source);
  const name = path.basename(file);
  if (!isLabelName(name)) throw new StagingError('the file of the labels has to be named labels.json, or to end with .labels.json');
  // No link in the whole path, so the name that is checked is the one of the file that is read.
  if ((await realpath(file)) !== file || !(await lstat(file)).isFile()) throw new StagingError('the labels are not a regular file with a path without links');
  const part = refusedPlace(path.dirname(file));
  if (part !== undefined) throw new StagingError(`the labels may not be given to a run: ${part}`);
  const read = await readOperatorFile(file, ARTEFACT_JSON_LIMITS.maxBytes);
  if (read.state !== 'read') throw new StagingError('the labels cannot be read');
  const decoded = decodeJson(read.bytes, ARTEFACT_JSON_LIMITS);
  const found = decoded.ok ? canonicalDigest(decoded.value) : null;
  if (found?.ok !== true || found.value !== digest) throw new StagingError('the labels are not those of the entry before the run');
  const target = path.join(targetDirectory, name);
  await mkdir(targetDirectory, { recursive: true });
  await writeNew(target, read.bytes);
  await chmod(target, 0o644);
  return { input: { role, sha256: sha256Hex(read.bytes) }, name };
}

/** Refuses a place for a result with labels in it where another command would read it, or where it would change an input. */
export async function checkLabelledOutput(file: string): Promise<void> {
  if (!isLabelName(path.basename(file))) throw new StagingError('the result has labels in it: its file has to be named labels.json, or to end with .labels.json');
  const parent = await placeOf(path.dirname(file));
  const names = async (directory: string): Promise<readonly string[]> => readdir(directory).catch(() => []);
  for (let at = parent; ; at = path.dirname(at)) {
    const found = new Set(await names(at));
    const kind = found.has(JOURNAL_FILE) ? 'the results of a run' : found.has(SCENARIO_FILE) ? 'a scenario' : found.has('objects') && found.has('runs') ? 'a workspace' : null;
    if (kind !== null) throw new StagingError(`the result has labels in it and may not go into ${kind}`);
    if (at === path.dirname(at)) break;
  }
  for (const name of await names(parent)) {
    if ((await names(path.join(parent, name))).includes(SCENARIO_FILE)) throw new StagingError('the result has labels in it and may not go into a set of scenarios');
  }
}
