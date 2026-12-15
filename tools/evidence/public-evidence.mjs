// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
/**
 * Public evidence generator. Run on a clean clone at the commit to record,
 * after `npm ci --ignore-scripts`, with the pinned toolchain (.nvmrc and
 * package.json "packageManager"):
 *
 *   node tools/evidence/public-evidence.mjs
 *       writes evidence/<HEAD>/ (promotion evidence only; refuses a dirty tree,
 *       an existing directory or a nonconforming toolchain)
 *   node tools/evidence/public-evidence.mjs --diagnostic --out <dir outside the repository>
 *       writes the same artefacts with class "diagnostic" (never committed)
 *   node tools/evidence/public-evidence.mjs --compare evidence/<commit>
 *       independent reproduction: regenerates into a temporary directory and
 *       compares every reproducible field with the committed evidence
 *
 * Artefacts: manifest.json (commit, generator, toolchain and pins, platform,
 * class, the required checks with their exit codes), test-report.json
 * (per test file: path, status and counts), build-identity.json and
 * SHA256SUMS. No absolute path, host name or environment value is written.
 * The script never deletes or overwrites a file.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { expectedNode, expectedNpm } from '../toolchain/check-toolchain.mjs';
import { EVIDENCE_DIR, EVIDENCE_SCHEMA, GENERATOR, REQUIRED_CHECKS, TEST_REPORT_SCHEMA } from '../traceability/public-rtm.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

/** @param {string} cmd @param {string[]} args */
function run(cmd, args) {
  const options = /** @type {const} */ ({ cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (process.platform !== 'win32') return spawnSync(cmd, args, options);
  // npm is a .cmd shim on Windows and needs a shell. Every argument is a fixed
  // string of this file or a temporary path; each is quoted, none is user input.
  const line = [cmd, ...args].map((a) => (/^[\w:./=-]+$/.test(a) ? a : `"${a.replace(/"/g, '')}"`)).join(' ');
  return spawnSync(line, { ...options, shell: true });
}

/** @param {unknown} v @returns {v is Record<string, unknown>} */
function isRecord(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** @param {string} text */
const sha256 = (text) => createHash('sha256').update(text).digest('hex');

/** @param {string} text @returns {unknown} */
const parseJson = (text) => JSON.parse(text);

/** @param {unknown} value */
const json = (value) => `${JSON.stringify(value, null, 2)}\n`;

/** @param {string} target */
function isInsideRoot(target) {
  const rel = path.relative(root, path.resolve(target));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/**
 * Runs every required check and the test suite at the checked-out commit.
 * @returns {Promise<{ commit: string, files: Record<string, string> }>}
 */
async function generate() {
  const head = run('git', ['rev-parse', 'HEAD']);
  const commit = head.stdout.trim();
  if (head.status !== 0 || !/^[0-9a-f]{40}$/.test(commit)) throw new Error('not a Git checkout with a commit');
  if (run('git', ['status', '--porcelain', '--untracked-files=all']).stdout.trim() !== '') {
    throw new Error('working tree is not clean: evidence is recorded only for a committed tree');
  }

  const pinnedNode = expectedNode(readFileSync(path.join(root, '.nvmrc'), 'utf8'));
  const pinnedNpm = expectedNpm(JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')));
  const node = process.version.replace(/^v/, '');
  const pathNode = run('node', ['--version']).stdout.trim().replace(/^v/, '');
  const npm = run('npm', ['--version']).stdout.trim();

  const checks = REQUIRED_CHECKS.filter((c) => c !== 'npm run test').map((command) => ({
    command,
    exitCode: run('npm', ['run', '--silent', command.replace(/^npm run /, '')]).status ?? -1,
  }));
  const reportDir = mkdtempSync(path.join(tmpdir(), 'stratovigil-evidence-'));
  const reportFile = path.join(reportDir, 'vitest.json');
  const testRun = run('npm', ['run', '--silent', 'test', '--', '--reporter=json', `--outputFile=${reportFile}`]);
  checks.push({ command: 'npm run test', exitCode: testRun.status ?? -1 });

  /** @type {unknown} */
  const raw = existsSync(reportFile) ? JSON.parse(readFileSync(reportFile, 'utf8')) : {};
  const results = isRecord(raw) && Array.isArray(raw['testResults']) ? /** @type {unknown[]} */ (raw['testResults']) : [];
  const files = results
    .filter(isRecord)
    .map((r) => {
      const statuses = (Array.isArray(r['assertionResults']) ? /** @type {unknown[]} */ (r['assertionResults']) : [])
        .filter(isRecord)
        .map((a) => String(a['status']));
      const passed = statuses.filter((s) => s === 'passed').length;
      const failed = statuses.filter((s) => s === 'failed').length;
      const skipped = statuses.length - passed - failed;
      const status = String(r['status']) === 'failed' || failed > 0 ? 'failed' : passed > 0 ? 'passed' : 'skipped';
      return { path: path.relative(root, String(r['name'])).split(path.sep).join('/'), status, tests: statuses.length, passed, failed, skipped };
    })
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const totals = { files: files.length, tests: 0, passed: 0, failed: 0, skipped: 0 };
  for (const f of files) {
    totals.tests += f.tests; totals.passed += f.passed; totals.failed += f.failed; totals.skipped += f.skipped;
  }
  /** @type {unknown} */
  const vitestManifest = JSON.parse(readFileSync(path.join(root, 'node_modules', 'vitest', 'package.json'), 'utf8'));
  const vitestVersion = isRecord(vitestManifest) ? String(vitestManifest['version']) : '';

  /** @type {unknown} */
  const buildInfo = await import(pathToFileURL(path.join(root, 'dist', 'application', 'build-info.js')).href);
  if (!isRecord(buildInfo) || typeof buildInfo['buildIdentity'] !== 'function') throw new Error('build identity unavailable: build failed?');
  const { buildIdentity } = /** @type {{ buildIdentity: (r: string) => Promise<unknown> }} */ (/** @type {unknown} */ (buildInfo));
  const identity = await buildIdentity(root);

  const conforms = node === pinnedNode && pathNode === pinnedNode && npm === pinnedNpm && checks[0]?.exitCode === 0;
  const artefacts = {
    'build-identity.json': json(identity),
    'manifest.json': json({
      schema: EVIDENCE_SCHEMA,
      sourceCommit: commit,
      generator: GENERATOR,
      toolchain: { node, npm, pinnedNode, pinnedNpm },
      platform: `${process.platform}-${process.arch}`,
      class: conforms ? 'promotion' : 'diagnostic',
      checks,
    }),
    'test-report.json': json({ schema: TEST_REPORT_SCHEMA, sourceCommit: commit, runner: { name: 'vitest', version: vitestVersion }, totals, files }),
  };
  for (const text of Object.values(artefacts)) {
    if (text.includes(root) || text.includes(root.split(path.sep).join('/'))) throw new Error('an artefact would contain a local path');
  }
  const sums = Object.entries(artefacts).map(([name, text]) => `${sha256(text)}  ${name}`).sort((a, b) => (a.slice(66) < b.slice(66) ? -1 : 1));
  return { commit, files: { ...artefacts, SHA256SUMS: `${sums.join('\n')}\n` } };
}

/** @param {string} dir @param {Record<string, string>} files */
function writeAll(dir, files) {
  mkdirSync(dir, { recursive: true });
  for (const [name, text] of Object.entries(files)) writeFileSync(path.join(dir, name), text, { flag: 'wx' });
}

/** Fields that must be reproduced exactly; platform and the checksums of the manifest may differ. */
function reproducible(/** @type {Record<string, string>} */ files) {
  const m = /** @type {Record<string, unknown>} */ (parseJson(files['manifest.json'] ?? '{}'));
  return {
    manifest: { ...m, platform: undefined },
    testReport: parseJson(files['test-report.json'] ?? '{}'),
    buildIdentity: parseJson(files['build-identity.json'] ?? '{}'),
  };
}

const args = process.argv.slice(2);
const compareIndex = args.indexOf('--compare');
if (compareIndex >= 0) {
  const committedDir = path.resolve(root, args[compareIndex + 1] ?? '');
  const committed = Object.fromEntries(['manifest.json', 'test-report.json', 'build-identity.json'].map((n) => [n, readFileSync(path.join(committedDir, n), 'utf8')]));
  const fresh = await generate();
  if (path.basename(committedDir) !== fresh.commit) throw new Error(`checked-out commit ${fresh.commit} is not the evidence commit ${path.basename(committedDir)}`);
  const a = reproducible(committed);
  const b = reproducible(fresh.files);
  const diffs = /** @type {const} */ (['manifest', 'testReport', 'buildIdentity']).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k]));
  const out = mkdtempSync(path.join(tmpdir(), 'stratovigil-reproduction-'));
  writeAll(path.join(out, fresh.commit), fresh.files);
  process.stdout.write(`reproduction of ${fresh.commit}: ${diffs.length === 0 ? 'identical reproducible fields' : `differs in ${diffs.join(', ')}`} (fresh copy written outside the repository)\n`);
  process.exitCode = diffs.length === 0 ? 0 : 1;
} else {
  const diagnostic = args.includes('--diagnostic');
  const outIndex = args.indexOf('--out');
  const result = await generate();
  const manifest = /** @type {Record<string, unknown>} */ (parseJson(result.files['manifest.json'] ?? '{}'));
  if (diagnostic) {
    const out = args[outIndex + 1];
    if (outIndex < 0 || out === undefined || isInsideRoot(out)) throw new Error('--diagnostic needs --out <directory outside the repository>');
    const files = { ...result.files };
    if (manifest['class'] !== 'diagnostic') {
      // Same artefacts, explicitly downgraded: diagnostic output never backs a status.
      files['manifest.json'] = json({ ...manifest, class: 'diagnostic' });
      const sums = Object.entries(files).filter(([n]) => n !== 'SHA256SUMS').map(([n, t]) => `${sha256(t)}  ${n}`).sort((x, y) => (x.slice(66) < y.slice(66) ? -1 : 1));
      files['SHA256SUMS'] = `${sums.join('\n')}\n`;
    }
    writeAll(path.join(path.resolve(out), result.commit), files);
    process.stdout.write(`diagnostic evidence for ${result.commit} written outside the repository\n`);
  } else {
    if (manifest['class'] !== 'promotion') {
      throw new Error('toolchain does not conform to .nvmrc and packageManager: use --diagnostic --out <dir> for a diagnostic record');
    }
    const dir = path.join(root, EVIDENCE_DIR, result.commit);
    if (existsSync(dir)) throw new Error(`${EVIDENCE_DIR}/${result.commit} already exists; evidence is never overwritten`);
    writeAll(dir, result.files);
    const failing = /** @type {{ exitCode: number }[]} */ (manifest['checks']).filter((c) => c.exitCode !== 0).length;
    process.stdout.write(`${EVIDENCE_DIR}/${result.commit}: promotion evidence, ${String(failing)} failing check(s)\n`);
  }
}
