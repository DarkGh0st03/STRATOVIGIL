// SPDX-License-Identifier: AGPL-3.0-or-later
import { readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  analyzeSource,
  checkTree,
  collectModuleReferences,
  readRuntimeDependencies,
} from '../../tools/architecture/check-boundaries.mjs';
import { APPROVED_PACKAGES, MODULE_RULES } from '../../tools/architecture/module-rules.mjs';
import {
  APPROVED_LICENCE_EXCEPTIONS,
  RUNTIME_ALLOWED,
  isExpressionAllowed,
} from '../../tools/supply-chain/licence-policy.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const srcDir = path.join(root, 'src');
const modules = Object.keys(MODULE_RULES);

function reasons(file: string, text: string, deps: ReadonlySet<string> = new Set()): string[] {
  return analyzeSource(file, text, MODULE_RULES, deps).map((v) => v.reason);
}

describe('boundary rule table', () => {
  it('declares exactly the module directories present under src/', () => {
    const dirs = readdirSync(srcDir, { withFileTypes: true })
      .filter((e) => e.isDirectory())
      .map((e) => e.name)
      .sort();
    expect(dirs).toEqual([...modules].sort());
  });

  it('only references declared modules and never lets a module list itself', () => {
    for (const [name, rule] of Object.entries(MODULE_RULES)) {
      expect(rule.allows).not.toContain(name);
      for (const target of rule.allows) {
        expect(modules).toContain(target);
      }
    }
  });

  it('encodes the approved separations', () => {
    const allows = (from: string, to: string) => MODULE_RULES[from]?.allows.includes(to) ?? false;
    // MC4 / R4: the verifier never imports the engine or the structural graph.
    expect(allows('verification', 'validation')).toBe(false);
    expect(allows('verification', 'graph')).toBe(false);
    // MC8b: only application may import scoring; benchmark has no label access.
    for (const name of modules.filter((m) => m !== 'application')) {
      expect(allows(name, 'scoring')).toBe(false);
    }
    // MC8a: reporting renders, it never recomputes labels.
    expect(allows('reporting', 'validation')).toBe(false);
    // Nothing but application depends on application, adapters or the engine's consumers.
    for (const name of modules.filter((m) => m !== 'application')) {
      expect(allows(name, 'application')).toBe(false);
      expect(allows(name, 'adapters')).toBe(false);
    }
    // Domain logic does not perform I/O.
    for (const name of modules.filter((m) => m !== 'application' && m !== 'adapters')) {
      expect(MODULE_RULES[name]?.io).toBe(false);
    }
  });

  it('grants third-party packages narrowly and only from the approved list (M0-R2)', () => {
    const grants = Object.fromEntries(modules.map((m) => [m, [...(MODULE_RULES[m]?.packages ?? [])]]));
    // Exactly these grants exist; any change must be reviewed and reflected here.
    expect(grants).toEqual({
      foundation: [],
      domain: ['zod'],
      ports: [],
      evidence: [],
      graph: [],
      transitions: [],
      validation: [],
      verification: [],
      reporting: [],
      benchmark: [],
      scoring: [],
      adapters: ['@actsecurity/iam-simulate'],
      application: [],
    });
    for (const [name, list] of Object.entries(grants)) {
      expect(new Set(list).size, name).toBe(list.length);
      for (const pkg of list) expect(Object.hasOwn(APPROVED_PACKAGES, pkg), `${name}: ${pkg}`).toBe(true);
    }
    // The independent verifier and scoring never receive a package of their own.
    expect(grants['verification']).toEqual([]);
    expect(grants['scoring']).toEqual([]);
  });

  it('keeps approved packages consistent with the licence policy', () => {
    for (const [pkg, approval] of Object.entries(APPROVED_PACKAGES)) {
      const users = modules.filter((m) => MODULE_RULES[m]?.packages.includes(pkg));
      expect(users.length, `${pkg} is approved but no module may use it`).toBeGreaterThan(0);
      if (isExpressionAllowed(approval.expectedLicence, RUNTIME_ALLOWED) === true) continue;
      // A non-permissive approved package needs a licence exception for the same
      // licence, and only the modules named by that exception may import it.
      const exception = APPROVED_LICENCE_EXCEPTIONS.find((e) => e.package === pkg);
      expect(exception, `${pkg} needs a licence exception`).toBeDefined();
      expect(exception?.licence).toBe(approval.expectedLicence);
      expect([...users].sort()).toEqual([...(exception?.modules ?? [])].sort());
    }
  });

  it('is acyclic', () => {
    const visiting = new Set<string>();
    const done = new Set<string>();
    const visit = (name: string): void => {
      if (done.has(name)) return;
      expect(visiting.has(name), `cycle through ${name}`).toBe(false);
      visiting.add(name);
      for (const next of MODULE_RULES[name]?.allows ?? []) visit(next);
      visiting.delete(name);
      done.add(name);
    };
    for (const name of modules) visit(name);
  });
});

describe('the current source tree', () => {
  it('has no boundary violations', () => {
    const report = checkTree(srcDir, MODULE_RULES, readRuntimeDependencies(path.join(root, 'package.json')));
    expect(report.violations).toEqual([]);
    expect(report.filesChecked).toBeGreaterThan(0);
  });
});

describe('reference extraction', () => {
  it('finds every syntactic form of module reference', () => {
    const text = [
      "import a from './a.js';",
      "import type { B } from './b.js';",
      "export { c } from './c.js';",
      "export * from './d.js';",
      "import e = require('./e.js');",
      "const f = await import('./f.js');",
      "const g = require('./g.js');",
      "type H = import('./h.js').H;",
      'const i = await import(name);',
    ].join('\n');
    const specs = collectModuleReferences('x.ts', text).map((r) => r.specifier);
    expect(specs).toEqual(['./a.js', './b.js', './c.js', './d.js', './e.js', './f.js', './g.js', './h.js', null]);
  });
});

describe('violation detection', () => {
  it('rejects the verifier importing the engine, including type-only imports', () => {
    expect(reasons('verification/v.ts', "import { x } from '../validation/x.js';")).toEqual([
      'module "verification" may not import module "validation"',
    ]);
    expect(reasons('verification/v.ts', "import type { X } from '../validation/x.js';")).toHaveLength(1);
    expect(reasons('verification/v.ts', "type X = import('../validation/x.js').X;")).toHaveLength(1);
  });

  it('rejects label access paths: benchmark or reporting reaching scoring', () => {
    expect(reasons('benchmark/b.ts', "import { s } from '../scoring/s.js';")).toHaveLength(1);
    expect(reasons('reporting/r.ts', "export * from '../scoring/s.js';")).toHaveLength(1);
    expect(reasons('application/a.ts', "import { s } from '../scoring/s.js';")).toEqual([]);
  });

  it('rejects I/O built-ins in the core and allows them in adapters', () => {
    expect(reasons('validation/v.ts', "import { readFileSync } from 'node:fs';")).toHaveLength(1);
    expect(reasons('domain/d.ts', "import fs from 'fs';")).toHaveLength(1);
    expect(reasons('evidence/e.ts', "import { Worker } from 'node:worker_threads';")).toHaveLength(1);
    expect(reasons('adapters/a.ts', "import { readFileSync } from 'node:fs';")).toEqual([]);
    expect(reasons('foundation/f.ts', "import { createHash } from 'node:crypto';")).toEqual([]);
  });

  it('forbids dynamic code evaluation built-ins everywhere', () => {
    expect(reasons('adapters/a.ts', "import vm from 'node:vm';")).toHaveLength(1);
    expect(reasons('application/a.ts', "import vm from 'vm';")).toHaveLength(1);
  });

  it('rejects non-literal specifiers, require() and escapes from src/', () => {
    expect(reasons('adapters/a.ts', 'const m = await import(name);')).toEqual([
      'non-literal module specifier cannot be checked and is forbidden',
    ]);
    expect(reasons('validation/v.ts', "const x = require('../scoring/s.js');")).toHaveLength(1);
    expect(reasons('domain/d.ts', "import x from '../../tools/x.mjs';")).toEqual(['import escapes src/']);
    expect(reasons('domain/d.ts', "import x from '/etc/passwd';")).toEqual(['absolute import paths are forbidden']);
  });

  it('allows a granted package only in its module and only once it is a runtime dependency (M0-R2)', () => {
    const zod = new Set(['zod']);
    const evaluator = new Set(['@actsecurity/iam-simulate']);
    // Positive: the grants themselves, including subpath imports and type-only imports.
    expect(reasons('domain/d.ts', "import { z } from 'zod';", zod)).toEqual([]);
    expect(reasons('domain/d.ts', "import { z } from 'zod/v4';", zod)).toEqual([]);
    expect(reasons('domain/d.ts', "import type { ZodType } from 'zod';", zod)).toEqual([]);
    expect(reasons('adapters/a.ts', "import { simulate } from '@actsecurity/iam-simulate';", evaluator)).toEqual([]);
    // Granted but not a runtime dependency: still rejected (the analyser reads the
    // dependency set it is given; zod became a runtime dependency only in M1).
    expect(reasons('domain/d.ts', "import { z } from 'zod';")).toEqual([
      'package "zod" is not a runtime dependency in package.json',
    ]);
  });

  it('rejects packages outside a module\'s own grant, even when installed (M0-R2)', () => {
    const both = new Set(['zod', '@actsecurity/iam-simulate']);
    const notGranted = (from: string, pkg: string) =>
      `module "${from}" may not import package "${pkg}" (not in its package allowlist)`;
    // Zod belongs to domain only; other core modules use it through domain.
    for (const from of ['foundation', 'validation', 'verification', 'scoring', 'reporting', 'benchmark', 'adapters']) {
      expect(reasons(`${from}/x.ts`, "import { z } from 'zod';", both), from).toEqual([notGranted(from, 'zod')]);
    }
    // The evaluator is reachable only through the adapter, never from the verifier or the engine.
    for (const from of ['domain', 'validation', 'verification', 'application']) {
      expect(reasons(`${from}/x.ts`, "import x from '@actsecurity/iam-simulate';", both), from).toEqual([
        notGranted(from, '@actsecurity/iam-simulate'),
      ]);
    }
    // Type-only and dynamic imports are checked the same way.
    expect(reasons('verification/v.ts', "import type { T } from '@actsecurity/iam-simulate';", both)).toHaveLength(1);
    expect(reasons('validation/v.ts', "const z = await import('zod');", both)).toHaveLength(1);
    // Packages with no grant anywhere.
    expect(reasons('adapters/a.ts', "import x from '@scope/pkg/sub';", new Set(['@scope/pkg']))).toEqual([
      notGranted('adapters', '@scope/pkg'),
    ]);
    expect(reasons('application/a.ts', "import x from 'left-pad';", new Set(['left-pad']))).toEqual([
      notGranted('application', 'left-pad'),
    ]);
  });

  it('rejects a grant that is not backed by APPROVED_PACKAGES', () => {
    const rules = { ...MODULE_RULES, adapters: { ...MODULE_RULES['adapters'], packages: ['unapproved'] } } as typeof MODULE_RULES;
    const violations = analyzeSource('adapters/a.ts', "import x from 'unapproved';", rules, new Set(['unapproved']));
    expect(violations.map((v) => v.reason)).toEqual(['package "unapproved" is not in APPROVED_PACKAGES']);
  });

  it('keeps I/O and verifier restrictions independent of package grants', () => {
    const zod = new Set(['zod']);
    expect(reasons('domain/d.ts', "import { z } from 'zod';\nimport fs from 'node:fs';", zod)).toEqual([
      'module "domain" may not use built-in "fs" (no I/O rights)',
    ]);
    expect(reasons('verification/v.ts', "import { x } from '../validation/x.js';", zod)).toEqual([
      'module "verification" may not import module "validation"',
    ]);
  });

  it('rejects files outside declared modules', () => {
    expect(reasons('loose.ts', '')).toEqual(['file is not inside a declared module directory']);
    expect(reasons('rogue/r.ts', '')).toEqual([
      'undeclared module "rogue" (add it to module-rules.mjs with review)',
    ]);
  });

  it('agrees with the rule table for every pair of modules (property)', () => {
    fc.assert(
      fc.property(fc.constantFrom(...modules), fc.constantFrom(...modules), (from, to) => {
        const violations = analyzeSource(`${from}/file.ts`, `import { x } from '../${to}/x.js';`);
        const allowed = from === to || (MODULE_RULES[from]?.allows.includes(to) ?? false);
        expect(violations.length === 0).toBe(allowed);
      }),
    );
  });
});
