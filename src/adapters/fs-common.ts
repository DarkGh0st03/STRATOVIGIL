// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Filesystem helpers shared by adapters (M1b): confinement, bounded reads and
 * a bounded retry for transient Windows sharing errors.
 *
 * Trust and race limits: these checks assume the host and the account running
 * STRATOVIGIL are trusted. They detect symbolic links, junctions and paths that
 * resolve outside the root at the moment of the check; a concurrent local
 * attacker with write access to the workspace could still swap a component
 * between check and use (TOCTOU). Integrity verification on every read limits
 * the effect to a detected error, not to silently accepted content.
 */
import { lstat, open, realpath } from 'node:fs/promises';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

export type ConfineResult =
  | { readonly ok: true; readonly path: string }
  | { readonly ok: false; readonly reason: 'path-escape' | 'missing' | 'not-regular-file'; readonly message: string };

export function isInside(root: string, candidate: string): boolean {
  const relative = path.relative(root, candidate);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

function codeOf(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    const { code } = error;
    return typeof code === 'string' ? code : undefined;
  }
  return undefined;
}

export function errorCode(error: unknown): string {
  return codeOf(error) ?? 'UNKNOWN';
}

export function describeError(error: unknown): string {
  return error instanceof Error ? `${errorCode(error)}: ${error.message}` : String(error);
}

/** The real place a path names, also when its last parts do not exist yet. */
export async function realPlace(file: string): Promise<string> {
  let probe = path.resolve(file);
  let suffix = '';
  for (;;) {
    try {
      return path.join(await realpath(probe), suffix);
    } catch {
      const parent = path.dirname(probe);
      if (parent === probe) return path.join(probe, suffix);
      suffix = path.join(path.basename(probe), suffix);
      probe = parent;
    }
  }
}

/**
 * Resolves `segments` below `rootReal` (an already real, absolute path) and
 * checks that no existing component is a symbolic link or junction and that
 * the resolved location stays inside the root. `mustExist` requires a regular
 * file at the end.
 */
export async function confine(rootReal: string, segments: readonly string[], mustExist: boolean): Promise<ConfineResult> {
  let current = rootReal;
  for (let i = 0; i < segments.length; i++) {
    const segment = segments[i] ?? '';
    current = path.join(current, segment);
    if (!isInside(rootReal, current)) {
      return { ok: false, reason: 'path-escape', message: 'path leaves the root lexically' };
    }
    let info;
    try {
      info = await lstat(current);
    } catch (error) {
      if (errorCode(error) === 'ENOENT') {
        return mustExist
          ? { ok: false, reason: 'missing', message: 'no such file' }
          : { ok: true, path: path.join(rootReal, ...segments) };
      }
      throw error;
    }
    if (info.isSymbolicLink()) {
      return { ok: false, reason: 'path-escape', message: 'a path component is a symbolic link or junction' };
    }
    const last = i === segments.length - 1;
    if (!last && !info.isDirectory()) {
      return { ok: false, reason: 'not-regular-file', message: 'a path component is not a directory' };
    }
    if (last && mustExist && !info.isFile()) {
      return { ok: false, reason: 'not-regular-file', message: 'not a regular file' };
    }
  }
  const real = await realpath(current);
  if (!isInside(rootReal, real)) {
    return { ok: false, reason: 'path-escape', message: 'path resolves outside the root' };
  }
  return { ok: true, path: current };
}

export type BoundedRead =
  | { readonly state: 'read'; readonly bytes: Uint8Array }
  | { readonly state: 'over-bound'; readonly size: number }
  | { readonly state: 'not-regular-file' }
  | { readonly state: 'changed'; readonly message: string };

/** Reads a regular file without reading more than `maxBytes` + 1 bytes. */
export async function boundedRead(file: string, maxBytes: number): Promise<BoundedRead> {
  const handle = await open(file, 'r');
  try {
    const info = await handle.stat();
    if (!info.isFile()) {
      return { state: 'not-regular-file' };
    }
    if (info.size > maxBytes) {
      return { state: 'over-bound', size: info.size };
    }
    const buffer = new Uint8Array(info.size + 1);
    let total = 0;
    for (;;) {
      const { bytesRead } = await handle.read(buffer, total, buffer.length - total, total);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total === buffer.length) break;
    }
    if (total !== info.size) {
      return { state: 'changed', message: `file changed while reading (${String(total)} of ${String(info.size)} bytes)` };
    }
    return { state: 'read', bytes: buffer.subarray(0, total) };
  } finally {
    await handle.close();
  }
}

const TRANSIENT = new Set(['EPERM', 'EBUSY', 'EACCES']);

/** Retries `action` on transient Windows sharing errors, at most `attempts` times. */
export async function withRetry<T>(action: () => Promise<T>, attempts = 5, delayMs = 25): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await action();
    } catch (error) {
      if (attempt >= attempts || !TRANSIENT.has(errorCode(error))) {
        throw error;
      }
      await sleep(delayMs * attempt);
    }
  }
}
