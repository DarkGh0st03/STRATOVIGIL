// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Enforces the exact pinned toolchain (M0-R4): Node.js must equal .nvmrc and npm
 * must equal the version in package.json "packageManager" ("npm@<version>").
 * package.json "engines" keeps the wider accepted range for installs; this
 * check is stricter and is what CI and `npm run verify` rely on.
 *
 * Usage: npm run check:toolchain   (npm sets npm_config_user_agent)
 * Exit code: 0 when both versions match, 1 on a mismatch, 2 on internal error.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';

/**
 * @param {string} nvmrc Content of .nvmrc.
 * @returns {string} The pinned Node version without a leading "v".
 */
export function expectedNode(nvmrc) {
  const value = nvmrc.trim().replace(/^v/, '');
  if (!/^\d+\.\d+\.\d+$/.test(value)) throw new Error(`.nvmrc must hold an exact version, found "${nvmrc.trim()}"`);
  return value;
}

/**
 * @param {unknown} manifest Parsed package.json.
 * @returns {string} The pinned npm version from "packageManager".
 */
export function expectedNpm(manifest) {
  const field =
    typeof manifest === 'object' && manifest !== null
      ? /** @type {unknown} */ (Object.getOwnPropertyDescriptor(manifest, 'packageManager')?.value)
      : undefined;
  const match = typeof field === 'string' ? /^npm@(\d+\.\d+\.\d+)$/.exec(field) : null;
  if (match?.[1] === undefined) throw new Error('package.json "packageManager" must be "npm@<exact version>"');
  return match[1];
}

/**
 * Extracts the npm version from npm's user agent ("npm/11.21.3 node/v26.14.0 ...").
 * @param {string | undefined} userAgent
 * @returns {string | null}
 */
export function npmFromUserAgent(userAgent) {
  const match = /(?:^|\s)npm\/(\d+\.\d+\.\d+)(?:\s|$)/.exec(userAgent ?? '');
  return match?.[1] ?? null;
}

/**
 * @param {{ node: string, npm: string }} expected
 * @param {{ node: string, npm: string | null }} actual
 * @returns {string[]} Mismatches (empty when the toolchain is exact).
 */
export function compareToolchain(expected, actual) {
  /** @type {string[]} */
  const problems = [];
  const node = actual.node.replace(/^v/, '');
  if (node !== expected.node) problems.push(`Node.js ${node} does not match the pinned ${expected.node} (.nvmrc)`);
  if (actual.npm === null) {
    problems.push('npm version unknown: run this check through `npm run check:toolchain`');
  } else if (actual.npm !== expected.npm) {
    problems.push(`npm ${actual.npm} does not match the pinned ${expected.npm} (package.json packageManager)`);
  }
  return problems;
}

function main() {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
  const expected = {
    node: expectedNode(readFileSync(path.join(root, '.nvmrc'), 'utf8')),
    npm: expectedNpm(/** @type {unknown} */ (JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')))),
  };
  const actual = { node: process.version, npm: npmFromUserAgent(process.env['npm_config_user_agent']) };
  const problems = compareToolchain(expected, actual);
  for (const p of problems) process.stderr.write(`TOOLCHAIN MISMATCH: ${p}\n`);
  process.stdout.write(
    `toolchain check: node ${actual.node} (pinned v${expected.node}), npm ${String(actual.npm)} (pinned ${expected.npm}); ` +
      `${problems.length === 0 ? 'OK' : 'MISMATCH'}\n`,
  );
  process.exitCode = problems.length === 0 ? 0 : 1;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`toolchain check failed: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 2;
  }
}
