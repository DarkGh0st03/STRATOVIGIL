// SPDX-License-Identifier: AGPL-3.0-or-later
/** The files of the records of operations: whole or not there, new, and for their owner. */
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { open } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { afterAll, afterEach, beforeAll, expect, it, vi } from 'vitest';
import { openOperationLog } from '../../src/adapters/index.js';

const parent = fileURLToPath(new URL('../../.stratovigil/', import.meta.url));
let root: string;
beforeAll(() => {
  mkdirSync(parent, { recursive: true });
  root = mkdtempSync(path.join(parent, 'test-operation-log-'));
});
afterEach(() => {
  vi.restoreAllMocks();
});
afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});
const bytes = new TextEncoder().encode('{}');
const names = (dir: string): string[] => readdirSync(path.join(dir, 'operations'));

it('a record that cannot be written whole leaves no file, and its name can be used again', async () => {
  const dir = path.join(root, 'full');
  const log = await openOperationLog(dir);
  const probe = await open(path.join(root, 'probe'), 'w');
  const handle = Object.getPrototypeOf(probe) as { writeFile: () => Promise<void>; sync: () => Promise<void> };
  await probe.close();
  const full = Object.assign(new Error('no space left on device'), { code: 'ENOSPC' });
  for (const step of ['writeFile', 'sync'] as const) {
    vi.spyOn(handle, step).mockRejectedValueOnce(full);
    await expect(log.write('a.started.json', bytes)).rejects.toBe(full);
    expect(names(dir), step).toEqual([]);
  }
  await log.write('a.started.json', bytes);
  expect(names(dir)).toEqual(['a.started.json']);
  // A failure to close neither hides why the write failed nor undoes a record that is already on the disk.
  let closed = 0;
  const thenNotClosing = (fails: boolean) =>
    function (this: { close: () => Promise<void> }): Promise<void> {
      const close = this.close.bind(this);
      this.close = async () => {
        closed += 1;
        await close();
        throw Object.assign(new Error('input/output error'), { code: 'EIO' });
      };
      return fails ? Promise.reject(full) : Promise.resolve();
    };
  vi.spyOn(handle, 'sync').mockImplementationOnce(thenNotClosing(true)).mockImplementationOnce(thenNotClosing(false));
  await expect(log.write('b.started.json', bytes)).rejects.toBe(full);
  expect(names(dir)).toEqual(['a.started.json']);
  await log.write('b.started.json', bytes);
  expect([closed, names(dir).length]).toEqual([2, 2]);
});

it('a record is not replaced, and the refusal does not remove it', async () => {
  const dir = path.join(root, 'twice');
  const log = await openOperationLog(dir);
  await log.write('a.ended.json', bytes);
  await expect(log.write('a.ended.json', new TextEncoder().encode('[]'))).rejects.toMatchObject({ code: 'EEXIST' });
  expect(readFileSync(path.join(dir, 'operations', 'a.ended.json'), 'utf8')).toBe('{}');
});

it.skipIf(process.platform === 'win32')('only the owner can read a record', async () => {
  const dir = path.join(root, 'mode');
  await (await openOperationLog(dir)).write('a.started.json', bytes);
  expect(statSync(path.join(dir, 'operations', 'a.started.json')).mode & 0o777).toBe(0o600);
});
