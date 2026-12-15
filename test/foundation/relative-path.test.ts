// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { checkRelativePath } from '../../src/foundation/index.js';

describe('checkRelativePath (M-S1 path confinement, lexical part)', () => {
  it.each(['policy.json', 'policies/role-a/inline_1.json', 'a/b/c.d.json'])('accepts %s', (p) => {
    expect(checkRelativePath(p).ok).toBe(true);
  });

  it.each([
    '', '/etc/passwd', '../secret.json', 'policies/../../x', './a.json', 'a//b', 'a/./b',
    'C:\\Windows\\x', 'C:/x', 'C:x', '\\\\server\\share\\x', '//server/share/x', 'a\\b',
    'file.json:stream', 'CON', 'con.json', 'policies/NUL.txt', 'COM1', 'lpt9.log', 'trailing.', 'space ',
    '.hidden', 'a\0b', 'x'.repeat(241), Array.from({ length: 17 }, () => 'a').join('/'), '\u00e9.json', '%2e%2e/x',
  ])('refuses %j', (p) => {
    expect(checkRelativePath(p).ok).toBe(false);
  });
});
