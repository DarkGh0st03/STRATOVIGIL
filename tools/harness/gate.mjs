// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Validity gate of a replay run. It reads what the run left behind and
 * decides whether the run may be used at all. Prowler reports a scan as
 * completed even when responses are missing, so its own state is necessary
 * and never sufficient.
 *
 * VALID or INVALID concerns the run. EVALUABLE or NOT-EVALUABLE concerns the
 * evidence of one scenario in a valid run. None of them is a conclusion about
 * a permission.
 *
 * Usage: node tools/harness/gate.mjs <run directory> [fixture]
 * Prints one JSON report. Exit code: 0 VALID, 1 INVALID, 2 usage error.
 */
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { readFixture } from './fixture.mjs';
import { array, lines, parseJson, record, sha256, stableJson } from './lib.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
export const RUN_SCHEMA = 'stratovigil.harness-run/v0.1';
export const GATE_SCHEMA = 'stratovigil.harness-gate/v0.1';

/**
 * @typedef {object} Protocol
 * @property {Record<string, string>} images
 * @property {{ sha256: string, path: string, loadedPath: string, sourceImage: string }} apoc
 * @property {Record<string, string>} versions
 * @property {Record<string, string>} files
 * @property {{ count: number, sha256: string }} queries
 * @property {Record<string, number>} calls
 * @property {string[]} tasks
 * @property {Record<string, { exception: string, code: string, operation: string, provenance: string }>} failedSyncs
 * @property {{ reachable: string[], unreachable: string[] }} isolation
 */
/** @typedef {{ code: string, detail: string }} Reason */
/**
 * @typedef {object} Call
 * @property {string} task
 * @property {string} service
 * @property {string} operation
 * @property {string} outcome
 * @property {string | null} provenance
 * @property {string | null} sha256
 */
/** @typedef {Map<string, string>} RunFiles  Relative path to file text. */

/** Environment variables that would carry a credential or a way out of the host into a container. */
const FORBIDDEN_ENVIRONMENT = /^(AWS_(ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN|PROFILE|ROLE_ARN|WEB_IDENTITY_TOKEN_FILE|CONTAINER_CREDENTIALS_\w+)|(HTTPS?|ALL|FTP)_PROXY|GH_TOKEN|GITHUB_TOKEN)$/i;
/** Container paths that must be mounted read-only. */
const READ_ONLY = ['/sv/container', '/sv/fixture.jsonl', '/sv/overrides.jsonl'];

/** @returns {Protocol} */
export function readProtocol() {
  return /** @type {Protocol} */ (parseJson(readFileSync(path.join(here, 'protocol.v0.1.json'), 'utf8')));
}

/** @param {unknown} value */
const show = (value) => (typeof value === 'string' ? value : stableJson(value ?? null));

/**
 * Reads the call log. A line that cannot be read is a problem, never a call
 * that did not happen.
 * @param {RunFiles} files @param {(code: string, detail: string) => void} fail @returns {Call[]}
 */
export function readCalls(files, fail) {
  /** @type {Call[]} */
  const calls = [];
  const names = [...files.keys()].filter((name) => name.startsWith('calls/'));
  if (names.length === 0) fail('call-log', 'no call log');
  for (const name of names) {
    const content = files.get(name) ?? '';
    if (!content.endsWith('\n')) fail('call-log', `${name} is empty or ends in the middle of a line`);
    lines(content).forEach((line, index) => {
      /** @type {Record<string, unknown>} */
      let value;
      try {
        value = record(parseJson(line));
      } catch {
        value = {};
      }
      const { task, service, operation, outcome, provenance, sha256: digest } = value;
      if (outcome === 'hook-error') {
        fail('hook-error', `${name}:${String(index + 1)}: ${show(value['detail'])}`);
        return;
      }
      if (typeof service !== 'string' || typeof operation !== 'string' || (outcome !== 'answered' && outcome !== 'unmapped')) {
        fail('call-log', `${name}:${String(index + 1)} is not a call record`);
        return;
      }
      calls.push({
        task: typeof task === 'string' ? task : 'none',
        service,
        operation,
        outcome,
        provenance: typeof provenance === 'string' ? provenance : null,
        sha256: typeof digest === 'string' ? digest : null,
      });
    });
  }
  return calls;
}

/**
 * The cause of a failed synchronisation, from the last line of its traceback.
 * @param {string} text
 */
export function syncFailureCause(text) {
  const last = lines(text).at(-1) ?? '';
  const match = /^([\w.]+): An error occurred \((\w+)\) when calling the (\w+) operation(?: \([^)]*\))?: /.exec(last);
  return match === null ? null : { exception: match[1] ?? '', code: match[2] ?? '', operation: match[3] ?? '' };
}

/**
 * @param {RunFiles} files @param {string} fixtureText @param {Protocol} protocol
 * @returns {{ schema: string, status: 'VALID' | 'INVALID', reasons: Reason[], calls: Record<string, number>, provenance: Record<string, number> }}
 */
export function evaluateRun(files, fixtureText, protocol) {
  /** @type {Reason[]} */
  const reasons = [];
  const fail = (/** @type {string} */ code, /** @type {string} */ detail) => void reasons.push({ code, detail });
  /** @param {string} code @param {string} what @param {unknown} observed @param {unknown} expected */
  const same = (code, what, observed, expected) => {
    if (stableJson(observed ?? null) !== stableJson(expected)) fail(code, `${what}: ${show(observed)}, expected ${show(expected)}`);
  };
  /** @param {string} name @returns {unknown} */
  const json = (name) => {
    try {
      return parseJson(files.get(name) ?? '');
    } catch {
      fail('incomplete', `${name} is missing or unreadable`);
      return null;
    }
  };

  checkSums(files, fail);
  const run = record(json('run.json'));
  same('protocol', 'run schema', run['schema'], RUN_SCHEMA);
  same('protocol', 'mode', run['mode'], 'replay');

  // Identity: observed values against the pinned ones.
  same('protocol', 'images', run['images'], protocol.images);
  same('protocol', 'versions', run['versions'], protocol.versions);
  for (const moment of ['before', 'after']) {
    const observed = record(record(run['files'])[moment]);
    for (const name of new Set([...Object.keys(observed), ...Object.keys(protocol.files)])) {
      same('protocol', `${name} ${moment} the run`, observed[name], protocol.files[name] ?? null);
    }
    same('plugin', `APOC ${moment} the run`, record(run['apoc'])[moment], protocol.apoc.sha256);
  }
  same('plugin', 'APOC loaded by the database', record(run['apoc'])['loaded'], protocol.apoc.sha256);

  checkIsolation(run, protocol, fail, same);

  // Calls.
  const fixture = readFixture(fixtureText);
  for (const problem of fixture.problems) fail('fixture', problem);
  same('fixture', 'fixture used by the gate', sha256(fixtureText), record(record(run['files'])['before'])['fixture']);
  const stored = new Map(fixture.entries.map((entry) => [`${entry.service}:${entry.operation}:${entry.sha256}`, entry.provenance]));
  const calls = readCalls(files, fail);
  /** @type {Record<string, number>} */
  const perTask = {};
  /** @type {Record<string, number>} */
  const perProvenance = {};
  for (const call of calls) {
    perTask[call.task] = (perTask[call.task] ?? 0) + 1;
    if (call.outcome === 'unmapped') {
      fail('unmapped', `${call.task}: ${call.service}:${call.operation}`);
      continue;
    }
    const provenance = stored.get(`${call.service}:${call.operation}:${call.sha256 ?? ''}`);
    if (provenance === undefined || provenance !== call.provenance) {
      fail('call-log', `${call.task}: ${call.service}:${call.operation} was answered with a response the fixture does not hold`);
    } else {
      perProvenance[provenance] = (perProvenance[provenance] ?? 0) + 1;
    }
  }
  same('call-count', 'calls per task', perTask, protocol.calls);

  // States, from the database: the API does not expose the failures.
  const tasks = array(json('db/tasks.json')).map(record);
  same('task', 'tasks', tasks.map((t) => t['name']).sort(), [...protocol.tasks].sort());
  for (const task of tasks) same('task', show(task['name']), task['status'], 'SUCCESS');
  const scans = array(json('db/scans.json')).map(record);
  same('scan', 'scans', scans.map((s) => s['state']), ['completed']);
  const graphs = array(json('db/attack-paths-scans.json')).map(record);
  same('scan', 'Attack Paths scans', graphs.map((g) => [g['state'], g['progress'], g['graph_data_ready']]), [['completed', 100, true]]);

  const failures = record(graphs[0]?.['ingestion_exceptions']);
  same('sync', 'failed synchronisations', Object.keys(failures).sort(), Object.keys(protocol.failedSyncs).sort());
  for (const [name, expected] of Object.entries(protocol.failedSyncs)) {
    if (!(name in failures)) continue;
    const { provenance, ...cause } = expected;
    same('sync', `cause of ${name}`, syncFailureCause(String(failures[name])), cause);
    const [service] = name.split(':');
    const origins = calls.filter((c) => c.service === service && c.operation === expected.operation).map((c) => c.provenance);
    same('sync', `provenance behind ${name}`, [...new Set(origins)], [provenance]);
  }

  // Outputs.
  const queries = array(record(json('api/queries.json'))['data']);
  same('protocol', 'query set', { count: queries.length, sha256: sha256(stableJson(queries)) }, protocol.queries);
  const results = record(json('api/query-results.json'));
  same('incomplete', 'query results', Object.keys(results).sort(), queries.map((q) => String(record(q)['id'])).sort());
  for (const [id, result] of Object.entries(results)) {
    // 404 is how this API says that a query has no result.
    const status = record(result)['status'];
    if (status !== 200 && status !== 404) fail('incomplete', `query ${id}: HTTP ${show(status)}`);
  }
  json('api/inventory.json');
  if ((files.get('db/findings.txt') ?? '') === '') fail('incomplete', 'db/findings.txt is missing or empty');

  return {
    schema: GATE_SCHEMA,
    status: reasons.length === 0 ? 'VALID' : 'INVALID',
    reasons,
    calls: perTask,
    provenance: perProvenance,
  };
}

/** SHA256SUMS is written last, so a run that was interrupted has none. @param {RunFiles} files @param {(code: string, detail: string) => void} fail */
function checkSums(files, fail) {
  const listed = new Map(lines(files.get('SHA256SUMS') ?? '').map((line) => [line.slice(66), line.slice(0, 64)]));
  if (listed.size === 0) fail('incomplete', 'SHA256SUMS is missing or empty');
  for (const [name, content] of files) {
    if (name === 'SHA256SUMS') continue;
    if (!listed.has(name)) fail('incomplete', `${name} is not in SHA256SUMS`);
    else if (listed.get(name) !== sha256(content)) fail('incomplete', `${name} changed after the run`);
  }
  for (const name of listed.keys()) if (!files.has(name)) fail('incomplete', `${name} is missing`);
}

/**
 * @param {Record<string, unknown>} run @param {Protocol} protocol
 * @param {(code: string, detail: string) => void} fail
 * @param {(code: string, what: string, observed: unknown, expected: unknown) => void} same
 */
function checkIsolation(run, protocol, fail, same) {
  // The probe must reach what is reachable: a broken probe would look like isolation.
  /** @type {Record<string, boolean>} */
  const expected = {};
  for (const target of protocol.isolation.reachable) expected[target] = true;
  for (const target of protocol.isolation.unreachable) expected[target] = false;
  for (const moment of ['before', 'after']) same('isolation', `probe ${moment} the run`, record(run['isolation'])[moment], expected);
  same('isolation', 'host listener used by the probe', record(run['isolation'])['hostListenerAlive'], true);
  same('isolation', 'network', run['network'], { internal: true, ipv6: false, gatewayMode: 'isolated' });

  const containers = record(run['containers']);
  same('container', 'containers', Object.keys(containers).sort(), Object.keys(protocol.images).sort());
  for (const [name, value] of Object.entries(containers)) {
    const container = record(value);
    same('container', `${name} published ports`, container['ports'], []);
    same('container', `${name} networks`, container['networks'], [name === 'permissions' ? 'none' : 'isolated']);
    same('container', `${name} privileged`, container['privileged'], false);
    same('container', `${name} restarts`, container['restarts'], 0);
    same('container', `${name} killed for memory`, container['oomKilled'], false);
    same('container', `${name} state`, container['state'], name === 'permissions' ? 'exited:0' : 'running');
    for (const variable of array(container['environment']).map(String)) {
      if (FORBIDDEN_ENVIRONMENT.test(variable)) fail('container', `${name} has the variable ${variable}`);
    }
    const mounts = array(container['mounts']).map(record);
    for (const mount of mounts) {
      const target = String(mount['target']);
      const readOnly = READ_ONLY.includes(target);
      // Anything taken from the host must be one of the project's read-only files.
      if (mount['type'] === 'bind' && !readOnly) fail('container', `${name} mounts ${target} from the host`);
      if (readOnly && mount['writable'] !== false) fail('container', `${name} can write ${target}`);
    }
    if (name === 'api' || name === 'worker') {
      const targets = mounts.map((mount) => mount['target']);
      for (const target of READ_ONLY) if (!targets.includes(target)) fail('container', `${name} does not mount ${target}`);
    }
  }
}

/**
 * @typedef {object} EvidenceProfile
 * @property {string} id
 * @property {{ service: string, operation: string, expect: ('ok' | 'access-denied' | 'not-found' | 'error')[] }[]} evidence
 *   The operations the scenario depends on, and every acquisition state they
 *   may have. A deliberate omission is declared by expecting its state.
 */

/**
 * Whether the evidence a scenario depends on was collected as declared. The
 * profile is written without looking at any expected outcome.
 * @param {EvidenceProfile} profile @param {Call[]} calls @param {import('./fixture.mjs').Entry[]} entries
 * @returns {{ id: string, status: 'EVALUABLE' | 'NOT-EVALUABLE', reasons: string[] }}
 */
export function evaluateScenario(profile, calls, entries) {
  /** @type {string[]} */
  const reasons = [];
  if (profile.evidence.length === 0) reasons.push('the profile declares no evidence');
  const acquisition = new Map(entries.map((e) => [`${e.service}:${e.operation}:${e.sha256}`, e.acquisition]));
  for (const { service, operation, expect } of profile.evidence) {
    const name = `${service}:${operation}`;
    const observed = new Set(
      calls
        .filter((c) => c.service === service && c.operation === operation)
        .map((c) => acquisition.get(`${name}:${c.sha256 ?? ''}`) ?? 'unmapped'),
    );
    if (observed.size === 0) reasons.push(`${name} was never requested`);
    for (const state of observed) {
      if (state === 'unmapped' || !expect.includes(state)) reasons.push(`${name}: ${state}, declared ${expect.join(' or ')}`);
    }
    for (const state of expect) {
      if (state !== 'ok' && !observed.has(state)) reasons.push(`${name}: the declared state ${state} did not occur`);
    }
  }
  return { id: profile.id, status: reasons.length === 0 ? 'EVALUABLE' : 'NOT-EVALUABLE', reasons };
}

/** @param {string} directory @returns {RunFiles} */
export function loadRun(directory) {
  /** @type {RunFiles} */
  const files = new Map();
  for (const entry of readdirSync(directory, { recursive: true, withFileTypes: true })) {
    if (entry.isDirectory()) continue;
    if (!entry.isFile()) throw new Error(`${entry.name} is not a regular file`);
    const file = path.join(entry.parentPath, entry.name);
    files.set(path.relative(directory, file).split(path.sep).join('/'), readFileSync(file, 'utf8'));
  }
  return files;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [directory, fixture = path.join(here, 'fixture', 'replay.v0.1.jsonl'), extra] = process.argv.slice(2);
  if (directory === undefined || extra !== undefined) {
    process.stderr.write('usage: node tools/harness/gate.mjs <run directory> [fixture]\n');
    process.exit(2);
  }
  const report = evaluateRun(loadRun(directory), readFileSync(fixture, 'utf8'), readProtocol());
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  process.exitCode = report.status === 'VALID' ? 0 : 1;
}

