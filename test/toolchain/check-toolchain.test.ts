// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  compareToolchain,
  expectedNode,
  expectedNpm,
  npmFromUserAgent,
} from '../../tools/toolchain/check-toolchain.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

describe('toolchain pin (M0-R4)', () => {
  it('reads exact pins from .nvmrc and package.json', () => {
    const node = expectedNode(readFileSync(path.join(root, '.nvmrc'), 'utf8'));
    const npm = expectedNpm(JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')));
    expect(node).toBe('26.14.0');
    expect(npm).toBe('11.21.3');
  });

  it('keeps the exact pins inside the engines ranges', () => {
    const manifest = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')) as {
      engines: { node: string; npm: string };
    };
    expect(manifest.engines.node).toBe('>=26.14.0 <27');
    expect(manifest.engines.npm).toBe('>=11.21.3 <12');
  });

  it('rejects ranges or malformed pins', () => {
    expect(() => expectedNode('26')).toThrow();
    expect(() => expectedNode('lts/*')).toThrow();
    expect(() => expectedNpm({ packageManager: 'npm@^11' })).toThrow();
    expect(() => expectedNpm({ packageManager: 'pnpm@9.0.0' })).toThrow();
    expect(() => expectedNpm({})).toThrow();
  });

  it('extracts the npm version from npm user agents only', () => {
    expect(npmFromUserAgent('npm/11.21.3 node/v26.14.0 linux x64 workspaces/false')).toBe('11.21.3');
    expect(npmFromUserAgent('yarn/1.22.0 npm/? node/v26.14.0')).toBeNull();
    expect(npmFromUserAgent(undefined)).toBeNull();
  });

  it('accepts only the exact versions', () => {
    const pins = { node: '26.14.0', npm: '11.21.3' };
    expect(compareToolchain(pins, { node: 'v26.14.0', npm: '11.21.3' })).toEqual([]);
    expect(compareToolchain(pins, { node: 'v26.15.0', npm: '11.21.3' })).toHaveLength(1);
    expect(compareToolchain(pins, { node: 'v26.14.0', npm: '11.22.0' })).toHaveLength(1);
    expect(compareToolchain(pins, { node: 'v22.15.0', npm: null })).toHaveLength(2);
  });
});
