// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Writes one new file for the operator (M5; SEC03): created exclusively, so
 * that nothing is overwritten and no link at the end is followed, and never
 * below a directory that must stay as it is. What was written in part is
 * removed. The limits of `fs-common.ts` about concurrent changes hold here.
 */
import { open, realpath, unlink } from 'node:fs/promises';
import path from 'node:path';
import { describeError, errorCode, isInside } from './fs-common.js';

export type WrittenFile = { readonly ok: true } | { readonly ok: false; readonly code: 'exists' | 'no-directory' | 'refused-place' | 'io'; readonly message: string };

/** `kept`: directories below which nothing may be written, also when the way there goes through a link. */
export async function writeNewFile(file: string, bytes: Uint8Array, kept: readonly string[]): Promise<WrittenFile> {
  let parent: string;
  try {
    parent = await realpath(path.dirname(path.resolve(file)));
  } catch {
    return { ok: false, code: 'no-directory', message: 'the directory of the output file does not exist' };
  }
  try {
    for (const dir of kept) if (isInside(await realpath(dir), parent)) return { ok: false, code: 'refused-place', message: 'the output file has to be outside the workspace' };
    const target = path.join(parent, path.basename(file));
    const handle = await open(target, 'wx', 0o600);
    let written = false;
    try {
      await handle.writeFile(bytes);
      await handle.sync();
      written = true;
    } finally {
      await handle.close();
      if (!written) await unlink(target);
    }
    return { ok: true };
  } catch (error) {
    return errorCode(error) === 'EEXIST' ? { ok: false, code: 'exists', message: 'the output file exists; a report never replaces a file' } : { ok: false, code: 'io', message: `writing the output file: ${describeError(error)}` };
  }
}
