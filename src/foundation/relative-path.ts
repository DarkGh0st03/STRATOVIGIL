// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Validation of relative paths taken from input documents (M1b, M-S1).
 *
 * A fixture may name sibling files, such as a raw policy document. Such a
 * name is accepted only as a confined relative path: forward-slash segments
 * of portable characters, no `.` or `..`, no absolute, drive, UNC or device
 * forms, no Windows reserved names, alternate-stream colons, or trailing dots
 * and spaces. This check is lexical; adapters still confine the resolved path
 * on disk (symbolic links, junctions).
 */
import { err, ok, type Result } from './result.js';

export const MAX_RELATIVE_PATH_LENGTH = 240;
export const MAX_PATH_SEGMENTS = 16;
const SEGMENT = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/;
const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)(\..*)?$/i;

/** Returns the segments of a confined relative path, or why it is refused. */
export function checkRelativePath(path: string): Result<readonly string[]> {
  if (path.length === 0 || path.length > MAX_RELATIVE_PATH_LENGTH) {
    return err('relative path is empty or too long');
  }
  if (path.includes('\\') || path.includes(':') || path.includes('\0')) {
    return err('relative path contains a backslash, colon or NUL');
  }
  if (path.startsWith('/')) {
    return err('relative path is absolute');
  }
  const segments = path.split('/');
  if (segments.length > MAX_PATH_SEGMENTS) {
    return err('relative path has too many segments');
  }
  for (const segment of segments) {
    if (segment === '' || segment === '.' || segment === '..') {
      return err('relative path has an empty, "." or ".." segment');
    }
    if (!SEGMENT.test(segment)) {
      return err(`relative path segment ${JSON.stringify(segment)} has unsupported characters`);
    }
    if (segment.endsWith('.')) {
      return err('relative path segment ends with a dot');
    }
    if (WINDOWS_RESERVED.test(segment)) {
      return err(`relative path segment ${JSON.stringify(segment)} is a reserved device name`);
    }
  }
  return ok(Object.freeze(segments));
}
