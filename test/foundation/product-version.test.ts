// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { PRODUCT_NAME, PRODUCT_VERSION } from '../../src/foundation/index.js';

const text = (file: string): string => readFileSync(new URL(`../../${file}`, import.meta.url), 'utf8');

describe('the version of the product', () => {
  it('is the one of the lockfile', () => {
    const lock = JSON.parse(text('package-lock.json')) as { name: string; version: string; packages: Record<string, { version?: string }> };
    expect([lock.name, lock.version, lock.packages['']?.version]).toEqual([PRODUCT_NAME, PRODUCT_VERSION, PRODUCT_VERSION]);
  });

  it.each([
    ['README.md', `(version ${PRODUCT_VERSION})`],
    ['SECURITY.md', `(version ${PRODUCT_VERSION})`],
    ['docs/LIMITATIONS.md', `The version is ${PRODUCT_VERSION}.`],
  ])('is the one that %s names', (file, words) => {
    expect(text(file)).toContain(words);
  });
});
