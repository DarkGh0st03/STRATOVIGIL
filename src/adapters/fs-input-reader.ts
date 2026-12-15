// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Confined, bounded reader for files inside one input directory (M1b/M1c).
 * Paths come from input documents and are untrusted: they are checked
 * lexically (foundation/relative-path) and then on disk (no symbolic links or
 * junctions, must resolve inside the directory, must be a regular file).
 * Oversized files are reported with their size and are not read.
 */
import { lstat, realpath } from 'node:fs/promises';
import { checkRelativePath } from '../foundation/index.js';
import type { InputReadResult, InputReader } from '../ports/index.js';
import { boundedRead, confine, describeError, errorCode } from './fs-common.js';

export class FsInputReader implements InputReader {
  private readonly root: string;

  private constructor(root: string) {
    this.root = root;
  }

  static async open(directory: string): Promise<FsInputReader> {
    return new FsInputReader(await realpath(directory));
  }

  async read(relativePath: string, maxBytes: number): Promise<InputReadResult> {
    const segments = checkRelativePath(relativePath);
    if (!segments.ok) return { state: 'refused', reason: segments.error };
    try {
      const located = await confine(this.root, segments.value, true);
      if (!located.ok) {
        return located.reason === 'missing' ? { state: 'missing' } : { state: 'refused', reason: located.message };
      }
      const read = await boundedRead(located.path, maxBytes);
      switch (read.state) {
        case 'read':
          return { state: 'read', bytes: read.bytes };
        case 'over-bound':
          return { state: 'over-bound', size: read.size };
        case 'not-regular-file':
          return { state: 'refused', reason: 'not a regular file' };
        case 'changed':
          return { state: 'unreadable', message: read.message };
      }
    } catch (error) {
      return { state: 'unreadable', message: describeError(error) };
    }
  }
}

/**
 * Bounded read of a file named on the command line (configuration,
 * candidates). The operator chose the path, so it is not confined to a
 * directory, but it must be a regular file and not a symbolic link.
 */
export async function readOperatorFile(filePath: string, maxBytes: number): Promise<InputReadResult> {
  try {
    const info = await lstat(filePath);
    if (info.isSymbolicLink() || !info.isFile()) return { state: 'refused', reason: 'not a regular file' };
    const read = await boundedRead(filePath, maxBytes);
    switch (read.state) {
      case 'read':
        return { state: 'read', bytes: read.bytes };
      case 'over-bound':
        return { state: 'over-bound', size: read.size };
      case 'not-regular-file':
        return { state: 'refused', reason: 'not a regular file' };
      case 'changed':
        return { state: 'unreadable', message: read.message };
    }
  } catch (error) {
    return errorCode(error) === 'ENOENT' ? { state: 'missing' } : { state: 'unreadable', message: describeError(error) };
  }
}
