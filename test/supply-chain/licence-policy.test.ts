// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  APPROVED_LICENCE_EXCEPTIONS,
  RUNTIME_ALLOWED,
  classify,
  isExpressionAllowed,
  lockEntries,
  transitiveOnlyProblems,
  validateExceptions,
  type LicenceException,
  type LockEntry,
} from '../../tools/supply-chain/licence-policy.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function entry(license: string | null, dev: boolean, name = 'x'): LockEntry {
  return { path: `node_modules/${name}`, name, version: '1.0.0', license, dev, optional: false };
}

const EVALUATOR = '@actsecurity/iam-simulate';
/** Runtime packages locked since M2a, promoted to runtime in M2b (iam-data is MIT; iam-policy and iam-utils are transitive-only exceptions). */
const RUNTIME_LOCKED = ['@actsecurity/iam-data@0.22.202612021', '@actsecurity/iam-policy@0.1.127', '@actsecurity/iam-simulate@0.1.214', '@actsecurity/iam-utils@0.1.105', 'zod@4.6.7'];
const TRANSITIVE = ['@actsecurity/iam-policy', '@actsecurity/iam-utils'];

function exception(overrides: Partial<LicenceException> = {}): LicenceException {
  return {
    package: 'approved-pkg',
    licence: 'AGPL-3.0-or-later',
    scope: 'runtime',
    decision: 'Dxx',
    modules: ['adapters'],
    rationale: 'test',
    conditions: [],
    ...overrides,
  };
}

describe('SPDX expression evaluation', () => {
  it.each([
    ['MIT', true],
    ['(MIT OR GPL-3.0-only)', true],
    ['MIT AND ISC', true],
    ['MIT AND GPL-3.0-only', false],
    ['GPL-2.0-only', false],
    ['(Apache-2.0 AND (MIT OR BSD-3-Clause))', true],
  ])('%s -> %s', (expression, expected) => {
    expect(isExpressionAllowed(expression, RUNTIME_ALLOWED)).toBe(expected);
  });

  it.each(['', 'MIT OR', '(MIT', 'GPL-2.0-only WITH Classpath-exception-2.0', 'MIT )', 'MIT, ISC'])(
    'treats %j as unparseable',
    (expression) => {
      expect(isExpressionAllowed(expression, RUNTIME_ALLOWED)).toBeNull();
    },
  );
});

describe('classification', () => {
  it('blocks a missing licence', () => {
    expect(classify(entry(null, true)).verdict).toBe('blocking');
  });

  it('allows MPL-2.0 only for development dependencies', () => {
    expect(classify(entry('MPL-2.0', true)).verdict).toBe('allowed-dev-only');
    expect(classify(entry('MPL-2.0', false)).verdict).toBe('blocking');
  });

  it('blocks strong copyleft even in development dependencies', () => {
    expect(classify(entry('GPL-3.0-only', true)).verdict).toBe('blocking');
    expect(classify(entry('AGPL-3.0-only', false)).verdict).toBe('blocking');
  });
});

describe('approved licence exceptions (M0-R1)', () => {
  it('allows the approved evaluator only with its exact approved licence', () => {
    expect(classify(entry('AGPL-3.0-or-later', false, EVALUATOR)).verdict).toBe('allowed-by-exception');
    expect(classify(entry('AGPL-3.0-only', false, EVALUATOR)).verdict).toBe('blocking');
    expect(classify(entry('GPL-3.0-or-later', false, EVALUATOR)).verdict).toBe('blocking');
    expect(classify(entry(null, false, EVALUATOR)).verdict).toBe('blocking');
  });

  it('keeps the same licence blocking for every other package (no global copyleft permission)', () => {
    expect(classify(entry('AGPL-3.0-or-later', false, 'other-pkg')).verdict).toBe('blocking');
    expect(classify(entry('AGPL-3.0-or-later', true, 'other-pkg')).verdict).toBe('blocking');
    expect(classify(entry('AGPL-3.0-or-later', false, '@actsecurity/other')).verdict).toBe('blocking');
    expect(classify(entry('AGPL-3.0-or-later', false, 'iam-simulate')).verdict).toBe('blocking');
    // The frozen former npm name is no longer approved (M2a identity gate).
    expect(classify(entry('AGPL-3.0-or-later', false, '@cloud-copilot/iam-simulate')).verdict).toBe('blocking');
    expect(classify(entry('AGPL-3.0-or-later', false, '@cloud-copilot/iam-policy')).verdict).toBe('blocking');
  });

  it('does not change the verdict of permissive packages that happen to share the name', () => {
    expect(classify(entry('MIT', false, EVALUATOR)).verdict).toBe('allowed');
  });

  it('restricts development-scoped exceptions to development dependencies', () => {
    const dev = [exception({ scope: 'development' })];
    expect(classify(entry('AGPL-3.0-or-later', true, 'approved-pkg'), dev).verdict).toBe('allowed-by-exception');
    expect(classify(entry('AGPL-3.0-or-later', false, 'approved-pkg'), dev).verdict).toBe('blocking');
  });

  it('declares only valid, narrow exceptions', () => {
    expect(validateExceptions(APPROVED_LICENCE_EXCEPTIONS)).toEqual([]);
    expect(APPROVED_LICENCE_EXCEPTIONS.map((e) => e.package)).toEqual([EVALUATOR, ...TRANSITIVE]);
    const evaluator = APPROVED_LICENCE_EXCEPTIONS[0];
    expect(evaluator?.modules).toEqual(['adapters']);
    expect(evaluator?.transitiveOf).toBeUndefined();
    expect(evaluator?.decision).toMatch(/IAM evaluator/);
    expect(evaluator?.decision).toMatch(/M2a identity and licence gate/);
    for (const name of TRANSITIVE) {
      const e = APPROVED_LICENCE_EXCEPTIONS.find((x) => x.package === name);
      expect(e?.licence).toBe('AGPL-3.0-or-later');
      expect(e?.modules).toEqual([]);
      expect(e?.transitiveOf).toBe(EVALUATOR);
    }
  });

  it('allows the evaluator\'s transitive AGPL dependencies only with the exact licence', () => {
    for (const name of TRANSITIVE) {
      expect(classify(entry('AGPL-3.0-or-later', true, name)).verdict).toBe('allowed-by-exception');
      expect(classify(entry('AGPL-3.0-only', true, name)).verdict).toBe('blocking');
      expect(classify(entry(null, true, name)).verdict).toBe('blocking');
    }
  });

  it.each([
    ['a parent that is not an exception', exception({ modules: [], transitiveOf: 'unknown-parent' })],
    ['itself as parent', exception({ modules: [], transitiveOf: 'approved-pkg' })],
    ['an importing module', exception({ modules: ['adapters'], transitiveOf: 'parent-pkg' })],
  ])('rejects a transitive-only exception with %s', (_label, bad) => {
    const parent = exception({ package: 'parent-pkg' });
    expect(validateExceptions([parent, bad]).length).toBeGreaterThan(0);
  });

  it('rejects a transitive-only exception whose parent is itself transitive-only', () => {
    const parent = exception({ package: 'parent-pkg' });
    const middle = exception({ package: 'middle-pkg', modules: [], transitiveOf: 'parent-pkg' });
    const leaf = exception({ package: 'leaf-pkg', modules: [], transitiveOf: 'middle-pkg' });
    expect(validateExceptions([parent, middle])).toEqual([]);
    expect(validateExceptions([parent, middle, leaf]).length).toBeGreaterThan(0);
  });
});

describe('transitive-only exceptions in a lockfile', () => {
  const parent = exception({ package: 'parent-pkg' });
  const child = exception({ package: 'child-pkg', modules: [], transitiveOf: 'parent-pkg' });
  function lockWith(rootDeps: Record<string, string>, extra: Record<string, unknown> = {}): unknown {
    return {
      lockfileVersion: 3,
      packages: {
        '': { devDependencies: rootDeps },
        'node_modules/parent-pkg': { version: '1.0.0', license: 'AGPL-3.0-or-later', dependencies: { 'child-pkg': '^1' } },
        'node_modules/child-pkg': { version: '1.0.0', license: 'AGPL-3.0-or-later' },
        ...extra,
      },
    };
  }

  it('accepts a package required only by its parent', () => {
    expect(transitiveOnlyProblems(lockWith({ 'parent-pkg': '1.0.0' }), [parent, child])).toEqual([]);
  });

  it('rejects a direct dependency of the root project', () => {
    const problems = transitiveOnlyProblems(lockWith({ 'parent-pkg': '1.0.0', 'child-pkg': '1.0.0' }), [parent, child]);
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatch(/root project/);
  });

  it('rejects a package required by another package', () => {
    const other = { 'node_modules/other-pkg': { version: '1.0.0', license: 'MIT', dependencies: { 'child-pkg': '^1' } } };
    expect(transitiveOnlyProblems(lockWith({ 'parent-pkg': '1.0.0' }, other), [parent, child])).toHaveLength(1);
  });

  it('accepts the committed lockfile', () => {
    const lock: unknown = JSON.parse(readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
    expect(transitiveOnlyProblems(lock)).toEqual([]);
  });

  it.each([
    ['a wildcard package', exception({ package: '@actsecurity/*' })],
    ['a bare wildcard', exception({ package: '*' })],
    ['a missing decision', exception({ decision: ' ' })],
    ['a missing rationale', exception({ rationale: '' })],
    ['an unparseable licence', exception({ licence: 'AGPL-3.0-or-later WITH' })],
    ['an already permitted licence', exception({ licence: 'MIT' })],
    ['no permitted module', exception({ modules: [] })],
    ['an unknown scope', exception({ scope: 'everywhere' as unknown as 'runtime' })],
  ])('rejects an exception with %s', (_label, bad) => {
    expect(validateExceptions([bad]).length).toBeGreaterThan(0);
  });

  it('rejects duplicate exceptions for the same package', () => {
    expect(validateExceptions([exception(), exception()])).toHaveLength(1);
  });
});

describe('the committed lockfile', () => {
  it('has no blocking licence finding', () => {
    const lock: unknown = JSON.parse(readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
    const blocking = lockEntries(lock)
      .map((e) => classify(e))
      .filter((f) => f.verdict === 'blocking')
      .map((f) => `${f.entry.name}: ${f.reason}`);
    expect(blocking).toEqual([]);
  });

  it('records exactly the reviewed runtime dependencies (M1: zod; M2b: the pinned evaluator and its locked dependencies)', () => {
    // Phase-aware rule: M0 and M2a had no runtime dependency. M1 adds zod
    // (approved stack, granted to domain only). M2b promotes the approved
    // evaluator from a development to a runtime dependency,
    // with exactly the transitive versions already locked in M2a. Any other
    // runtime package, direct or transitive, must fail here until reviewed.
    const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')) as {
      dependencies?: Record<string, string>;
    };
    expect(pkg.dependencies).toEqual({ [EVALUATOR]: '0.1.214', zod: '4.6.7' });
    const lock: unknown = JSON.parse(readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
    expect(lockEntries(lock).filter((e) => !e.dev).map((e) => `${e.name}@${e.version}`).sort()).toEqual(RUNTIME_LOCKED);
  });

  it('pins the evaluator to exactly 0.1.214 as a runtime dependency (M2b), no longer a development dependency', () => {
    const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    expect(pkg.dependencies?.[EVALUATOR]).toBe('0.1.214');
    expect(pkg.devDependencies?.[EVALUATOR]).toBeUndefined();
    const lock: unknown = JSON.parse(readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
    const installed = lockEntries(lock).filter((e) => e.name === EVALUATOR);
    expect(installed.map((e) => e.version)).toEqual(['0.1.214']);
  });
});
