// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The records of operations of one output directory (M6; SEC06): one new file
 * each in `operations/`, next to the objects and the runs and outside both.
 * Nothing is replaced or deleted. At the bound the directory takes no more
 * commands.
 */
import { mkdir, open, readdir, realpath } from 'node:fs/promises';
import { confine } from './fs-common.js';

export const OPERATION_DIRECTORY = 'operations';
export const OPERATION_LIMITS = Object.freeze({ maxRecords: 8192, maxRecordBytes: 16 * 1024 });

export interface OperationLog {
  /** Writes one record; rejects when it cannot. */
  write(name: string, bytes: Uint8Array): Promise<void>;
}

/** Opens the records below an existing or new output directory; rejects when two more would pass the bound. */
export async function openOperationLog(output: string): Promise<OperationLog> {
  await mkdir(output, { recursive: true });
  const root = await realpath(output);
  const place = async (segments: readonly string[]): Promise<string> => {
    const checked = await confine(root, segments, false);
    if (!checked.ok) throw new Error(`records of operations refused: ${checked.message}`);
    return checked.path;
  };
  const dir = await place([OPERATION_DIRECTORY]);
  await mkdir(dir, { recursive: true });
  if ((await readdir(dir)).length + 2 > OPERATION_LIMITS.maxRecords) throw new Error('the output directory holds as many records of operations as it may: use a new one');
  return {
    write: async (name, bytes) => {
      if (!/^[0-9a-z.-]{1,128}$/u.test(name) || bytes.byteLength > OPERATION_LIMITS.maxRecordBytes) throw new Error('not a record of an operation');
      const handle = await open(await place([OPERATION_DIRECTORY, name]), 'wx', 0o600);
      try {
        await handle.writeFile(bytes);
        await handle.sync();
      } finally {
        await handle.close();
      }
    },
  };
}
