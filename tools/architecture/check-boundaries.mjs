// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Import-boundary checker (NFR01, roadmap R4/R6, threat model S3).
 *
 * Parses every TypeScript file under src/ with the TypeScript compiler API and
 * checks each module reference against tools/architecture/module-rules.mjs:
 * static imports, `export ... from`, `import x = require()`, dynamic `import()`,
 * `require()` calls and `import("...")` type references. Type-only imports count
 * too: a module that may not depend on another may not depend on its types.
 *
 * Usage: node tools/architecture/check-boundaries.mjs [srcDir]
 * Exit code: 0 when no violation is found, 1 otherwise, 2 on internal error.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { builtinModules } from 'node:module';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import ts from 'typescript';
import { APPROVED_PACKAGES, FORBIDDEN_BUILTINS, MODULE_RULES, PURE_BUILTINS } from './module-rules.mjs';

/**
 * @typedef {object} Violation
 * @property {string} file      Path relative to src/, POSIX separators.
 * @property {number} line      1-based line of the reference.
 * @property {string} specifier The module specifier as written ('' for non-literal).
 * @property {string} reason    Human-readable explanation.
 */

/**
 * @typedef {object} ModuleReference
 * @property {string | null} specifier Literal specifier, or null when not statically known.
 * @property {number} line
 */

const BUILTINS = new Set(builtinModules);

/**
 * Extracts every module reference from TypeScript source text.
 * @param {string} fileName
 * @param {string} text
 * @returns {ModuleReference[]}
 */
export function collectModuleReferences(fileName, text) {
  const source = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  /** @type {ModuleReference[]} */
  const references = [];
  /** @param {ts.Node} node */
  const lineOf = (node) => source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
  /**
   * @param {ts.Node} node
   * @param {ts.Expression | undefined} expression
   */
  const add = (node, expression) => {
    const literal =
      expression !== undefined &&
      (ts.isStringLiteral(expression) || ts.isNoSubstitutionTemplateLiteral(expression))
        ? expression.text
        : null;
    references.push({ specifier: literal, line: lineOf(node) });
  };
  /** @param {ts.Node} node */
  const visit = (node) => {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      if (node.moduleSpecifier !== undefined) {
        add(node, node.moduleSpecifier);
      }
    } else if (ts.isImportEqualsDeclaration(node)) {
      if (ts.isExternalModuleReference(node.moduleReference)) {
        add(node, node.moduleReference.expression);
      }
    } else if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const isDynamicImport = callee.kind === ts.SyntaxKind.ImportKeyword;
      const isRequire = ts.isIdentifier(callee) && callee.text === 'require';
      if (isDynamicImport || isRequire) {
        add(node, node.arguments[0]);
      }
    } else if (ts.isImportTypeNode(node)) {
      const argument = node.argument;
      add(
        node,
        ts.isLiteralTypeNode(argument) && ts.isStringLiteral(argument.literal)
          ? argument.literal
          : undefined,
      );
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return references;
}

/**
 * @param {string} relativeFile POSIX path relative to src/.
 * @returns {string | null} The module name, or null for files directly in src/.
 */
function moduleOf(relativeFile) {
  const parts = relativeFile.split('/');
  return parts.length > 1 ? (parts[0] ?? null) : null;
}

/**
 * Checks one file's references against the rules.
 * @param {string} relativeFile POSIX path relative to src/ (e.g. "validation/x.ts").
 * @param {string} text         Source text.
 * @param {Readonly<Record<string, import('./module-rules.mjs').ModuleRule>>} [rules]
 * @param {ReadonlySet<string>} [runtimeDependencies] package.json "dependencies" names.
 * @param {Readonly<Record<string, unknown>>} [approvedPackages] Packages approved for product code.
 * @returns {Violation[]}
 */
export function analyzeSource(
  relativeFile,
  text,
  rules = MODULE_RULES,
  runtimeDependencies = new Set(),
  approvedPackages = APPROVED_PACKAGES,
) {
  /** @type {Violation[]} */
  const violations = [];
  const from = moduleOf(relativeFile);
  /** @param {number} line @param {string} specifier @param {string} reason */
  const report = (line, specifier, reason) => {
    violations.push({ file: relativeFile, line, specifier, reason });
  };
  if (from === null) {
    report(1, '', 'file is not inside a declared module directory');
    return violations;
  }
  const rule = rules[from];
  if (rule === undefined) {
    report(1, '', `undeclared module "${from}" (add it to module-rules.mjs with review)`);
    return violations;
  }
  for (const reference of collectModuleReferences(relativeFile, text)) {
    const { specifier, line } = reference;
    if (specifier === null) {
      report(line, '', 'non-literal module specifier cannot be checked and is forbidden');
      continue;
    }
    if (specifier.startsWith('.') || specifier.startsWith('/')) {
      if (specifier.startsWith('/')) {
        report(line, specifier, 'absolute import paths are forbidden');
        continue;
      }
      const target = path.posix.normalize(path.posix.join(path.posix.dirname(relativeFile), specifier));
      if (target === '..' || target.startsWith('../')) {
        report(line, specifier, 'import escapes src/');
        continue;
      }
      const to = moduleOf(target);
      if (to === null) {
        report(line, specifier, 'import of a file outside any module');
        continue;
      }
      if (to !== from && !rule.allows.includes(to)) {
        report(line, specifier, `module "${from}" may not import module "${to}"`);
      }
      continue;
    }
    const bare = specifier.startsWith('node:') ? specifier.slice('node:'.length) : specifier;
    if (specifier.startsWith('node:') || BUILTINS.has(bare)) {
      if (FORBIDDEN_BUILTINS.includes(bare)) {
        report(line, specifier, `built-in "${bare}" is forbidden in all modules`);
      } else if (!rule.io && !PURE_BUILTINS.includes(bare)) {
        report(line, specifier, `module "${from}" may not use built-in "${bare}" (no I/O rights)`);
      }
      continue;
    }
    const packageName = specifier.startsWith('@')
      ? specifier.split('/').slice(0, 2).join('/')
      : (specifier.split('/')[0] ?? specifier);
    if (!rule.packages.includes(packageName)) {
      report(line, specifier, `module "${from}" may not import package "${packageName}" (not in its package allowlist)`);
    } else if (!Object.hasOwn(approvedPackages, packageName)) {
      report(line, specifier, `package "${packageName}" is not in APPROVED_PACKAGES`);
    } else if (!runtimeDependencies.has(packageName)) {
      report(line, specifier, `package "${packageName}" is not a runtime dependency in package.json`);
    }
  }
  return violations;
}

/**
 * @param {string} dir
 * @returns {string[]} Absolute paths of .ts files (excluding .d.ts) under dir.
 */
function listTypeScriptFiles(dir) {
  /** @type {string[]} */
  const files = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) {
      throw new Error(`symbolic link in source tree is not allowed: ${full}`);
    }
    if (entry.isDirectory()) {
      files.push(...listTypeScriptFiles(full));
    } else if (entry.isFile() && /\.(c|m)?tsx?$/.test(entry.name) && !entry.name.endsWith('.d.ts')) {
      files.push(full);
    }
  }
  return files;
}

/**
 * @typedef {object} TreeReport
 * @property {Violation[]} violations
 * @property {number} filesChecked
 * @property {string[]} modulesFound
 */

/**
 * Checks a whole source tree.
 * @param {string} srcDir
 * @param {Readonly<Record<string, import('./module-rules.mjs').ModuleRule>>} [rules]
 * @param {ReadonlySet<string>} [runtimeDependencies]
 * @returns {TreeReport}
 */
export function checkTree(srcDir, rules = MODULE_RULES, runtimeDependencies = new Set()) {
  /** @type {Violation[]} */
  const violations = [];
  const modulesFound = readdirSync(srcDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
  for (const name of modulesFound) {
    if (rules[name] === undefined) {
      violations.push({ file: `${name}/`, line: 0, specifier: '', reason: `undeclared module directory "${name}"` });
    }
  }
  const files = listTypeScriptFiles(srcDir);
  for (const file of files) {
    const relative = path.relative(srcDir, file).split(path.sep).join('/');
    violations.push(...analyzeSource(relative, readFileSync(file, 'utf8'), rules, runtimeDependencies));
  }
  return { violations, filesChecked: files.length, modulesFound };
}

/**
 * @param {string} packageJsonPath
 * @returns {Set<string>}
 */
export function readRuntimeDependencies(packageJsonPath) {
  /** @type {unknown} */
  const manifest = JSON.parse(readFileSync(packageJsonPath, 'utf8'));
  if (typeof manifest !== 'object' || manifest === null || Array.isArray(manifest)) {
    throw new Error(`${packageJsonPath} is not a JSON object`);
  }
  const dependencies = /** @type {unknown} */ (
    Object.getOwnPropertyDescriptor(manifest, 'dependencies')?.value
  );
  if (dependencies === undefined) {
    return new Set();
  }
  if (typeof dependencies !== 'object' || dependencies === null || Array.isArray(dependencies)) {
    throw new Error('package.json "dependencies" is not an object');
  }
  return new Set(Object.keys(dependencies));
}

function main() {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
  const srcDir = path.resolve(process.argv[2] ?? path.join(root, 'src'));
  if (!statSync(srcDir).isDirectory()) {
    throw new Error(`not a directory: ${srcDir}`);
  }
  const report = checkTree(srcDir, MODULE_RULES, readRuntimeDependencies(path.join(root, 'package.json')));
  for (const v of report.violations) {
    process.stderr.write(`BOUNDARY VIOLATION src/${v.file}:${String(v.line)} ${JSON.stringify(v.specifier)}: ${v.reason}\n`);
  }
  process.stdout.write(
    `boundary check: ${String(report.filesChecked)} files, ${String(report.modulesFound.length)} modules, ` +
      `${String(report.violations.length)} violations\n`,
  );
  process.exitCode = report.violations.length === 0 ? 0 : 1;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`boundary check failed: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 2;
  }
}
