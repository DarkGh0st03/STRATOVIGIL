// SPDX-License-Identifier: AGPL-3.0-or-later
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { EXIT_DATAERR, EXIT_IOERR, EXIT_OK, EXIT_USAGE, runCli } from '../../src/application/cli.js';
import { PRODUCT_LICENSE, PRODUCT_VERSION } from '../../src/foundation/index.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

async function run(args: string[]): Promise<{ code: number; out: string[]; error: string[] }> {
  const out: string[] = [];
  const error: string[] = [];
  const code = await runCli(args, { out: (l) => out.push(l), error: (l) => error.push(l) });
  return { code, out, error };
}

describe('product identity', () => {
  it('matches package.json version and licence', () => {
    const manifest = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')) as {
      version: string;
      license: string;
    };
    expect(PRODUCT_VERSION).toBe(manifest.version);
    expect(PRODUCT_LICENSE).toBe(manifest.license);
  });
});

describe('CLI shell', () => {
  it('prints the version', async () => {
    const result = await run(['--version']);
    expect(result.code).toBe(EXIT_OK);
    expect(result.out).toEqual([`stratovigil ${PRODUCT_VERSION} (AGPL-3.0-or-later)`]);
  });

  it('prints help with no arguments', async () => {
    const result = await run([]);
    expect(result.code).toBe(EXIT_OK);
    expect(result.out[0]).toMatch(/^Usage:/);
  });

  it.each([
    ['validate'],
    ['--version', 'extra'],
    ['score', 'x'],
    ['ingest'],
    ['ingest', '--fixture', 'x'],
    ['validate', '--workspace', 'w', '--run', 'r'],
    ['verify'],
    ['verify', '--workspace', 'w'],
    ['verify', '--workspace', 'w', '--run', 'r', '--spec', 's'],
    ['inspect', '--run', 'r'],
    ['inspect', '--workspace', 'w', '--run', 'r', '--verification'],
  ])(
    'fails explicitly for %j instead of pretending to run',
    async (...args) => {
      const result = await run(args);
      expect(result.code).toBe(EXIT_USAGE);
      expect(result.out).toEqual([]);
      expect(result.error[0]).toMatch(/unsupported command/);
    },
  );
});

describe('M3 commands on runs that do not exist', () => {
  it.each([['verify'], ['inspect']])('%s publishes nothing and exits with an error code', async (command) => {
    const workspace = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-cli-'));
    try {
      const result = await run([command, '--workspace', workspace, '--run', 'f'.repeat(64)]);
      expect([EXIT_DATAERR, EXIT_IOERR]).toContain(result.code);
      expect(result.out).toEqual([]);
      expect(result.error.join(' ')).toMatch(/"published": false/);
    } finally {
      rmSync(workspace, { recursive: true, force: true });
    }
  });
});
