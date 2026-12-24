// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * From evidence to reports with the real CLI: ingests the synthetic
 * environment of test/fixtures/m5, classifies its four requests and its two
 * declared paths, verifies every run and writes each report as HTML. The
 * requests and the paths are the given files: nothing is searched for. No
 * AWS access. Requires `npm run build` (the npm script `demo:report` builds).
 *
 * Usage: node tools/demo/m5-demo.mjs [new directory]   (default: a new one below .stratovigil/)
 * Prints one JSON report. Exit code: 0 every outcome as expected,
 * 1 an outcome differs or a command failed, 2 usage error.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const main = path.join(root, 'dist', 'application', 'main.js');
const fixtures = path.join(root, 'test', 'fixtures', 'm5');
const given = process.argv[2];

if (process.argv.length > 3 || (given !== undefined && existsSync(given))) {
  process.stderr.write('usage: node tools/demo/m5-demo.mjs [directory that does not exist]\n');
  process.exit(2);
}
/** @returns {string} */
function fresh() {
  const parent = path.join(root, '.stratovigil');
  mkdirSync(parent, { recursive: true });
  return mkdtempSync(path.join(parent, 'demo-report-'));
}
const out = given === undefined ? fresh() : path.resolve(given);
mkdirSync(out, { recursive: true });
const workspace = path.join(out, 'workspace');

/**
 * Runs one CLI command and returns its JSON report.
 * @param {string[]} args
 * @returns {Record<string, unknown>}
 */
function cli(args) {
  const r = spawnSync(process.execPath, [main, ...args], { cwd: root, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`${args[0] ?? '?'} exited ${String(r.status)}: ${r.stdout}${r.stderr}`);
  /** @type {unknown} */
  const report = JSON.parse(r.stdout);
  return /** @type {Record<string, unknown>} */ (report);
}
/** @param {Record<string, unknown>} report @returns {string} */
const runOf = (report) => {
  const id = report['runId'];
  if (typeof id !== 'string') throw new Error('no run was published');
  return id;
};

const groups = ['--group-fixture', path.join(fixtures, 'groups'), '--group-config', path.join(fixtures, 'groups', 'group-config.json')];
/** What is classified, the file it is in, whether the evidence about groups is given, and the outcome that has to come out. */
const cases = /** @type {const} */ ([
  ['deploy-to-reader', 'request', 'deploy-to-reader', false, 'VALIDATED'],
  ['deploy-to-vault', 'request', 'deploy-to-vault', false, 'REJECTED'],
  ['deploy-to-office', 'request', 'deploy-to-office', false, 'CONDITIONAL'],
  ['analyst-to-deploy-without-groups', 'request', 'analyst-to-deploy', false, 'UNKNOWN'],
  ['analyst-to-deploy', 'request', 'analyst-to-deploy', true, 'VALIDATED'],
  ['path-analyst-to-reader', 'path', 'analyst-to-reader', true, 'VALIDATED'],
  ['path-analyst-to-vault', 'path', 'analyst-to-vault', true, 'REJECTED'],
]);

const rows = [];
let ok = true;
try {
  const ingest = runOf(cli(['ingest', '--fixture', path.join(fixtures, 'snapshot'), '--config', path.join(fixtures, 'snapshot', 'ingest-config.json'), '--workspace', workspace]));
  for (const [name, kind, file, withGroups, expected] of cases) {
    const input = path.join(fixtures, `${kind}s`, `${file}.json`);
    const at = ['--workspace', workspace, '--run', ingest, ...(withGroups ? groups : [])];
    const run = runOf(cli(kind === 'path' ? ['classify-path', ...at, '--path', input] : ['classify', ...at, '--request', input, '--output', 'run']));
    const verified = cli(['verify', '--workspace', workspace, '--run', run]);
    const report = path.join(out, `${name}.html`);
    cli(['report', '--workspace', workspace, '--run', run, '--verification', runOf(verified), '--format', 'html', '--output', report]);
    const asExpected = verified['outcome'] === expected && verified['verificationStatus'] === 'VERIFIED';
    ok &&= asExpected;
    rows.push({ name, outcome: verified['outcome'], verificationStatus: verified['verificationStatus'], asExpected, report });
  }
} catch (error) {
  ok = false;
  rows.push({ error: error instanceof Error ? error.message : String(error), asExpected: false });
}

process.stdout.write(`${JSON.stringify({ demo: 'ingest -> classify -> verify -> report (synthetic environment, no AWS access)', directory: out, allAsExpected: ok, cases: rows }, null, 2)}\n`);
process.exit(ok ? 0 : 1);
