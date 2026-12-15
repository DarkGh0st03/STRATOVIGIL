// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Dependency licence policy (SEC10, NFR13). Project-owned code is
 * AGPL-3.0-or-later. Changing this policy requires owner review.
 *
 * - RUNTIME dependencies (package.json "dependencies", shipped with the product)
 *   must carry a licence in RUNTIME_ALLOWED: permissive licences compatible with
 *   distribution under AGPL-3.0-or-later.
 * - DEVELOPMENT dependencies (build, lint and test toolchain, never shipped) may
 *   additionally use DEV_ONLY_ALLOWED (file-level weak copyleft, unmodified use).
 * - A package whose licence is outside both lists is allowed only through an
 *   entry in APPROVED_LICENCE_EXCEPTIONS: one exact package name, one exact
 *   licence expression, a recorded owner decision. Exceptions never cover a
 *   missing licence, a different licence, or any other package. A transitive
 *   dependency of an excepted package needs its own owner-approved entry
 *   (transitive-only: never importable, required only by its parent).
 * - Anything else, a missing licence field, or an unparseable expression is
 *   BLOCKING and must be resolved or explicitly approved by the owner; the tool
 *   never waives a finding on its own.
 */

export const RUNTIME_ALLOWED = Object.freeze([
  '0BSD',
  'Apache-2.0',
  'BlueOak-1.0.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'CC0-1.0',
  'ISC',
  'MIT',
]);

export const DEV_ONLY_ALLOWED = Object.freeze(['MPL-2.0']);

/**
 * @typedef {object} LicenceException
 * @property {string} package    Exact npm package name (no wildcard, no scope-wide entry).
 * @property {string} licence    Exact SPDX expression the lockfile must record for it.
 * @property {'runtime' | 'development'} scope  'runtime' also covers development use.
 * @property {string} decision   Owner decision(s) approving the dependency and its licence.
 * @property {readonly string[]} modules  src/ modules that may import it (enforced by module-rules.mjs).
 *   Empty only for a transitive-only entry.
 * @property {string} [transitiveOf]  Set only for a transitive-only entry: the exact name of
 *   another approved exception whose package must be the only one in the lockfile that depends
 *   on this one. Such a package is never importable (modules must be empty) and is never a
 *   direct dependency of this project (checked by transitiveOnlyProblems).
 * @property {string} rationale
 * @property {readonly string[]} conditions  Obligations that remain open while the exception is used.
 */

/**
 * Owner-approved exceptions. Adding, widening or removing an entry is a licence
 * decision and requires owner review; it is never done to make a
 * check pass.
 *
 * M2a (owner decision recorded in docs/phase-08/m2a/IDENTITY_AND_LICENCE_GATE.md):
 * the M0 entry named @cloud-copilot/iam-simulate, the frozen former npm name.
 * The evaluator reviewed in phase 4 (repository act-security-labs/iam-simulate,
 * tag v0.1.214) is published as @actsecurity/iam-simulate. The entry was renamed,
 * and its two AGPL-3.0-or-later runtime dependencies got narrow transitive-only
 * entries. No other package or licence was added.
 * @type {readonly Readonly<LicenceException>[]}
 */
export const APPROVED_LICENCE_EXCEPTIONS = Object.freeze([
  Object.freeze({
    package: '@actsecurity/iam-simulate',
    licence: 'AGPL-3.0-or-later',
    scope: /** @type {const} */ ('runtime'),
    decision: 'iam-simulate as IAM evaluator, subject to conformance; project licence AGPL-3.0-or-later; M2a identity and licence gate',
    modules: Object.freeze(['adapters']),
    rationale:
      'Approved IAM evaluator behind the Evaluator adapter; its licence matches the project licence. ' +
      'Identity established at the M2a gate (2026-12-07): npm 0.1.214, SLSA provenance from act-security-labs/iam-simulate, ' +
      'a commit that is an ancestor of tag v0.1.214 (fc0fde4), the version reviewed in phase 4.',
    conditions: Object.freeze([
      'Pinned to exactly 0.1.214. Any version change repeats the identity, licence and conformance checks.',
      'Installed in M2a as a devDependency for the test-only conformance harness; promoted in M2b to an exact runtime dependency for the production evaluator adapter (worker), imported only by the adapters module.',
      'Release-time licence verification (ST09 release instance), including the bundled third-party notices of its dependencies.',
    ]),
  }),
  Object.freeze({
    package: '@actsecurity/iam-policy',
    licence: 'AGPL-3.0-or-later',
    scope: /** @type {const} */ ('runtime'),
    decision: 'Owner approval at the M2a identity and licence gate (transitive dependency of the evaluator)',
    modules: Object.freeze([]),
    transitiveOf: '@actsecurity/iam-simulate',
    rationale:
      'Policy parser and validator used by @actsecurity/iam-simulate; same maintainer, same licence. ' +
      'Allowed only as a dependency of the evaluator, never imported by project code.',
    conditions: Object.freeze([
      'Version fixed by the lockfile; a change is reviewed with the evaluator.',
      'Release-time licence verification (ST09 release instance).',
    ]),
  }),
  Object.freeze({
    package: '@actsecurity/iam-utils',
    licence: 'AGPL-3.0-or-later',
    scope: /** @type {const} */ ('runtime'),
    decision: 'Owner approval at the M2a identity and licence gate (transitive dependency of the evaluator)',
    modules: Object.freeze([]),
    transitiveOf: '@actsecurity/iam-simulate',
    rationale:
      'Utility library used by @actsecurity/iam-simulate; same maintainer, same licence. ' +
      'Allowed only as a dependency of the evaluator, never imported by project code.',
    conditions: Object.freeze([
      'Version fixed by the lockfile; a change is reviewed with the evaluator.',
      'Its distribution bundles a Unicode License V3 notice for embedded Unicode data; preserve it in release notices.',
      'Release-time licence verification (ST09 release instance).',
    ]),
  }),
]);

/**
 * Structural validation of exception entries. Returns a list of problems (empty when valid).
 * @param {readonly Readonly<LicenceException>[]} exceptions
 * @returns {string[]}
 */
export function validateExceptions(exceptions) {
  /** @type {string[]} */
  const problems = [];
  const seen = new Set();
  for (const e of exceptions) {
    const name = e.package;
    if (!/^(@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(name)) {
      problems.push(`exception "${name}": package must be one exact npm name (no wildcard)`);
    }
    if (seen.has(name)) problems.push(`exception "${name}": duplicate entry`);
    seen.add(name);
    const spdxIds = e.licence.replace(/[()]/g, ' ').split(/\s+/).filter((t) => t !== '' && t !== 'OR' && t !== 'AND');
    if (e.licence.trim() === '' || isExpressionAllowed(e.licence, spdxIds) === null) {
      problems.push(`exception "${name}": licence "${e.licence}" is not a parseable SPDX expression`);
    } else if (isExpressionAllowed(e.licence, RUNTIME_ALLOWED) === true) {
      problems.push(`exception "${name}": licence "${e.licence}" is already allowed; remove the exception`);
    }
    const scope = /** @type {unknown} */ (e.scope); // entries may come from untyped data
    if (scope !== 'runtime' && scope !== 'development') {
      problems.push(`exception "${name}": scope must be "runtime" or "development"`);
    }
    if (e.decision.trim() === '') problems.push(`exception "${name}": missing owner decision`);
    if (e.rationale.trim() === '') problems.push(`exception "${name}": missing rationale`);
    const parent = /** @type {unknown} */ (e.transitiveOf);
    if (parent === undefined) {
      if (e.modules.length === 0) problems.push(`exception "${name}": no module may use it`);
    } else {
      if (typeof parent !== 'string' || parent === name || !exceptions.some((p) => p.package === parent)) {
        problems.push(`exception "${name}": transitiveOf must name another approved exception`);
      } else if (exceptions.find((p) => p.package === parent)?.transitiveOf !== undefined) {
        problems.push(`exception "${name}": transitiveOf must name a direct (not transitive-only) exception`);
      }
      if (e.modules.length > 0) {
        problems.push(`exception "${name}": a transitive-only exception must not be importable by any module`);
      }
    }
  }
  return problems;
}

/**
 * Lockfile checks for transitive-only exceptions: each such package that is in
 * the lockfile must be required only by its declared parent, never by the root
 * project or by any other package. Returns a list of problems (empty when valid).
 * @param {unknown} lock  npm v3 lockfile object.
 * @param {readonly Readonly<LicenceException>[]} [exceptions]
 * @returns {string[]}
 */
export function transitiveOnlyProblems(lock, exceptions = APPROVED_LICENCE_EXCEPTIONS) {
  lockEntries(lock); // validates the lockfile shape
  const rawPackages = /** @type {unknown} */ (Object.getOwnPropertyDescriptor(lock, 'packages')?.value);
  const packages = /** @type {Record<string, Record<string, unknown>>} */ (rawPackages);
  /** @type {string[]} */
  const problems = [];
  for (const e of exceptions) {
    if (e.transitiveOf === undefined) continue;
    const present = Object.keys(packages).some((key) => key !== '' && key.endsWith(`node_modules/${e.package}`));
    if (!present) continue;
    for (const [key, record] of Object.entries(packages)) {
      const requirer = key === '' ? '(root project)' : key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
      const fields = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
      const requires = fields.some((field) => {
        const deps = record[field];
        return typeof deps === 'object' && deps !== null && Object.hasOwn(deps, e.package);
      });
      if (requires && requirer !== e.transitiveOf) {
        problems.push(`transitive-only exception "${e.package}" is required by ${requirer}, not only by ${e.transitiveOf}`);
      }
    }
  }
  return problems;
}

/**
 * Evaluates a (simple) SPDX expression. Supports single identifiers, parentheses,
 * OR (any operand acceptable) and AND (all operands acceptable). "WITH" exceptions
 * and "+" suffixes are treated as unknown and therefore blocking.
 * @param {string} expression
 * @param {readonly string[]} allowed
 * @returns {boolean | null} true/false, or null when the expression cannot be parsed.
 */
export function isExpressionAllowed(expression, allowed) {
  const tokens = expression.replace(/\(/g, ' ( ').replace(/\)/g, ' ) ').trim().split(/\s+/);
  let position = 0;
  /** @returns {boolean | null} */
  const parseOr = () => {
    let value = parseAnd();
    while (value !== null && tokens[position] === 'OR') {
      position += 1;
      const right = parseAnd();
      value = right === null ? null : value || right;
    }
    return value;
  };
  /** @returns {boolean | null} */
  const parseAnd = () => {
    let value = parseAtom();
    while (value !== null && tokens[position] === 'AND') {
      position += 1;
      const right = parseAtom();
      value = right === null ? null : value && right;
    }
    return value;
  };
  /** @returns {boolean | null} */
  const parseAtom = () => {
    const token = tokens[position];
    if (token === undefined) return null;
    position += 1;
    if (token === '(') {
      const value = parseOr();
      if (tokens[position] !== ')') return null;
      position += 1;
      return value;
    }
    if (!/^[A-Za-z0-9.-]+$/.test(token) || token === 'OR' || token === 'AND' || token === 'WITH') {
      return null;
    }
    return allowed.includes(token);
  };
  const result = parseOr();
  return position === tokens.length ? result : null;
}

/**
 * @typedef {object} LockEntry
 * @property {string} path      Lockfile key, e.g. "node_modules/vitest".
 * @property {string} name
 * @property {string} version
 * @property {string | null} license
 * @property {boolean} dev
 * @property {boolean} optional
 */

/**
 * @typedef {object} LicenceFinding
 * @property {LockEntry} entry
 * @property {'allowed' | 'allowed-dev-only' | 'allowed-by-exception' | 'blocking'} verdict
 * @property {string} reason
 */

/**
 * @param {LockEntry} entry
 * @param {readonly Readonly<LicenceException>[]} [exceptions]
 * @returns {LicenceFinding}
 */
export function classify(entry, exceptions = APPROVED_LICENCE_EXCEPTIONS) {
  if (entry.license === null || entry.license.trim() === '') {
    return { entry, verdict: 'blocking', reason: 'no licence declared in lockfile' };
  }
  if (isExpressionAllowed(entry.license, RUNTIME_ALLOWED) !== true) {
    const exception = exceptions.find((e) => e.package === entry.name);
    if (exception !== undefined) {
      if (exception.licence !== entry.license) {
        return {
          entry,
          verdict: 'blocking',
          reason: `licence "${entry.license}" differs from the approved exception ("${exception.licence}", ${exception.decision})`,
        };
      }
      if (exception.scope === 'development' && !entry.dev) {
        return { entry, verdict: 'blocking', reason: `exception (${exception.decision}) covers development use only` };
      }
      return { entry, verdict: 'allowed-by-exception', reason: `approved exception: ${exception.decision}` };
    }
  }
  const runtime = isExpressionAllowed(entry.license, RUNTIME_ALLOWED);
  if (runtime === null) {
    return { entry, verdict: 'blocking', reason: `unparseable or unsupported SPDX expression "${entry.license}"` };
  }
  if (runtime) {
    return { entry, verdict: 'allowed', reason: 'permissive licence on the runtime allowlist' };
  }
  if (entry.dev && isExpressionAllowed(entry.license, [...RUNTIME_ALLOWED, ...DEV_ONLY_ALLOWED]) === true) {
    return { entry, verdict: 'allowed-dev-only', reason: 'development-only dependency, not distributed' };
  }
  return {
    entry,
    verdict: 'blocking',
    reason: entry.dev
      ? `licence "${entry.license}" is not on the development allowlist`
      : `licence "${entry.license}" is not allowed for runtime dependencies`,
  };
}

/**
 * Reads all package entries from an npm v3 lockfile object.
 * @param {unknown} lock
 * @returns {LockEntry[]}
 */
export function lockEntries(lock) {
  if (typeof lock !== 'object' || lock === null) throw new Error('lockfile is not an object');
  const version = /** @type {unknown} */ (Object.getOwnPropertyDescriptor(lock, 'lockfileVersion')?.value);
  if (version !== 3) throw new Error(`unsupported lockfileVersion ${String(version)} (expected 3)`);
  const packages = /** @type {unknown} */ (Object.getOwnPropertyDescriptor(lock, 'packages')?.value);
  if (typeof packages !== 'object' || packages === null) throw new Error('lockfile has no packages map');
  /** @type {LockEntry[]} */
  const entries = [];
  for (const [key, raw] of Object.entries(/** @type {Record<string, unknown>} */ (packages))) {
    if (key === '') continue; // the root project itself
    if (typeof raw !== 'object' || raw === null) throw new Error(`malformed lockfile entry ${key}`);
    const record = /** @type {Record<string, unknown>} */ (raw);
    const name = key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
    entries.push({
      path: key,
      name,
      version: typeof record['version'] === 'string' ? record['version'] : '?',
      license: typeof record['license'] === 'string' ? record['license'] : null,
      dev: record['dev'] === true,
      optional: record['optional'] === true,
    });
  }
  return entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}
