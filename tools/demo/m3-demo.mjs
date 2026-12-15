// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M3 end-to-end demonstration: for each frozen T1 scenario, runs the real
 * CLI (`dist/application/main.js`) as separate processes, in order
 * ingest -> validate -> verify -> inspect, in a fresh workspace, and compares
 * the observed labels with the frozen expected outcomes
 * (test/fixtures/m3/expected-outcomes.v0.1.json). The expected outcomes are
 * only read, never written. Synthetic fixtures only: no AWS access.
 * Requires `npm run build` first (the npm script `demo:m3` builds).
 *
 * Usage: node tools/demo/m3-demo.mjs [workspace-parent]   (default .stratovigil/demo-m3)
 * Prints one JSON report. Exit code: 0 all scenarios as expected,
 * 1 a scenario differs or a command failed, 2 usage error.
 */
import { spawnSync } from 'node:child_process';
import { readFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const main = path.join(root, 'dist', 'application', 'main.js');
const fixtures = path.join(root, 'test', 'fixtures', 'm3');
const scenarios = /** @type {const} */ (['t1a', 't1b', 't1c', 't1d']);

if (process.argv.length > 3) {
  process.stderr.write('usage: node tools/demo/m3-demo.mjs [workspace-parent]\n');
  process.exit(2);
}
const parent = path.resolve(process.argv[2] ?? path.join(root, '.stratovigil', 'demo-m3'));

/**
 * JSON.parse typed as unknown (never `any`).
 * @param {string} source
 * @returns {unknown}
 */
function parseJson(source) {
  /** @type {unknown} */
  const value = JSON.parse(source);
  return value;
}

/** @typedef {{ label: string; provisional: boolean; blocker: string | null }} Exposed */
/** @typedef {{ requestConclusion: string; engineLabel: string; verificationStatus: string; exposedBeforeVerification: Exposed; exposedAfterVerification: Exposed }} Expected */
const expected = /** @type {{ scenarios: Record<string, Expected> }} */ (parseJson(readFileSync(path.join(fixtures, 'expected-outcomes.v0.1.json'), 'utf8'))).scenarios;

/**
 * Runs one CLI command and returns its JSON report.
 * @param {string[]} args
 * @returns {Record<string, unknown>}
 */
function cli(args) {
  const r = spawnSync(process.execPath, [main, ...args], { cwd: root, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`${args[0] ?? '?'} exited ${String(r.status)}: ${r.stdout}${r.stderr}`);
  return /** @type {Record<string, unknown>} */ (parseJson(r.stdout));
}

/** @param {Record<string, unknown>} report @param {string} key @returns {string} */
const text = (report, key) => {
  const v = report[key];
  if (typeof v !== 'string') throw new Error(`report member ${key} is not a string`);
  return v;
};
/** @param {unknown} v @returns {Exposed} */
const exposedOf = (v) => /** @type {Exposed} */ (v);
/** @param {Exposed} e */
const show = (e) => `${e.label}${e.provisional ? ' (provisional)' : ''}${e.blocker === null ? '' : ` [${e.blocker}]`}`;

const rows = [];
let ok = true;
for (const scenario of scenarios) {
  const fixture = path.join(fixtures, scenario);
  const workspace = path.join(parent, scenario);
  rmSync(workspace, { recursive: true, force: true });
  const want = expected[scenario];
  if (want === undefined) throw new Error(`no expected outcome for ${scenario}`);
  try {
    const ingested = cli(['ingest', '--fixture', fixture, '--config', path.join(fixture, 'ingest-config.json'), '--candidates', path.join(fixture, 'candidates.json'), '--workspace', workspace]);
    const validated = cli(['validate', '--workspace', workspace, '--run', text(ingested, 'runId'), '--spec', path.join(fixture, 'validation-spec.json')]);
    const verified = cli(['verify', '--workspace', workspace, '--run', text(validated, 'runId')]);
    const inspected = cli(['inspect', '--workspace', workspace, '--run', text(validated, 'runId'), '--verification', text(verified, 'runId')]);
    const conclusion = /** @type {{ kind: string; conclusion?: string }} */ (validated['requestConclusion']);
    const observed = {
      requestConclusion: conclusion.kind === 'conclusion' ? (conclusion.conclusion ?? '?') : conclusion.kind,
      engineLabel: text(validated, 'engineLabel'),
      before: exposedOf(validated['exposed']),
      verificationStatus: text(inspected, 'verificationStatus'),
      recordBound: inspected['recordBound'] === true,
      after: exposedOf(inspected['exposed']),
    };
    const matches =
      observed.requestConclusion === want.requestConclusion &&
      observed.engineLabel === want.engineLabel &&
      observed.verificationStatus === want.verificationStatus &&
      observed.recordBound &&
      JSON.stringify(observed.before) === JSON.stringify(want.exposedBeforeVerification) &&
      JSON.stringify(observed.after) === JSON.stringify(want.exposedAfterVerification);
    ok &&= matches;
    rows.push({
      scenario,
      requestConclusion: observed.requestConclusion,
      engineLabel: observed.engineLabel,
      exposedBeforeVerification: show(observed.before),
      verificationStatus: observed.verificationStatus,
      exposedAfterVerification: show(observed.after),
      verificationFailed: verified['failed'],
      verificationInconclusive: verified['inconclusive'],
      runs: { ingest: text(ingested, 'runId'), validate: text(validated, 'runId'), verify: text(verified, 'runId') },
      semantic: { ingest: text(ingested, 'semanticDigest'), validate: text(validated, 'semanticDigest'), verify: text(verified, 'semanticDigest') },
      asExpected: matches,
    });
  } catch (error) {
    ok = false;
    rows.push({ scenario, error: error instanceof Error ? error.message : String(error), asExpected: false });
  }
}

process.stdout.write(`${JSON.stringify({ demo: 'M3 ingest -> validate -> verify -> inspect (synthetic T1 fixtures, no AWS access)', workspaceParent: parent, allAsExpected: ok, scenarios: rows }, null, 2)}\n`);
process.exit(ok ? 0 : 1);
