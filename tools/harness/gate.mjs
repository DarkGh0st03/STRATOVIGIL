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
/** The committed fixture. */
export const FIXTURE = path.join(here, 'fixture', 'replay.v0.1.jsonl');
export const GATE_SCHEMA = 'stratovigil.harness-gate/v0.2';

/**
 * @typedef {object} Protocol
 * @property {Record<string, string>} images
 * @property {{ sha256: string, path: string, loadedPath: string, sourceImage: string }} apoc
 * @property {Record<string, string>} versions
 * @property {Record<string, string>} files
 * @property {{ count: number, sha256: string }} queries
 * @property {string[]} tasks
 * @property {Record<string, { exception: string, code: string, operation: string, provenance: string }>} failedSyncs
 * @property {{ reachable: string[], unreachable: string[] }} isolation
 * @property {Expected} expected
 */
/**
 * @typedef {object} Expected
 * @property {Record<string, Record<string, number>>} calls     Task, then "service:operation".
 * @property {Record<string, number>} findings                 "check|status".
 * @property {Record<string, { nodes: number, relationships: number }>} queries  Those with a result.
 * @property {Record<string, number>} inventory                Nodes of each kind.
 * @property {Record<string, string>} parameters               Query parameters, without the address.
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
  const read = (/** @type {string} */ name) => record(parseJson(readFileSync(path.join(here, name), 'utf8')));
  return /** @type {Protocol} */ ({ ...read('protocol.v0.1.json'), expected: read('expected.v0.1.json') });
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
  const perOperation = {};
  /** @type {Record<string, number>} */
  const perProvenance = {};
  for (const call of calls) {
    perTask[call.task] = (perTask[call.task] ?? 0) + 1;
    const operation = `${call.task} ${call.service}:${call.operation}`;
    perOperation[operation] = (perOperation[operation] ?? 0) + 1;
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
  // Totals would hide a missing call behind a repeated one.
  sameCounts('call-count', 'calls', perOperation, Object.fromEntries(
    Object.entries(protocol.expected.calls).flatMap(([task, operations]) => Object.entries(operations).map(([name, n]) => [`${task} ${name}`, n])),
  ), fail);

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
  checkResults({ queries, results, inventory: record(json('api/inventory.json')), findings: files.get('db/findings.txt') ?? '' },
    { ...protocol.expected.parameters, ip: publicAddress(fixture.entries) }, protocol.expected, fail);

  return {
    schema: GATE_SCHEMA,
    status: reasons.length === 0 ? 'VALID' : 'INVALID',
    reasons,
    calls: perTask,
    provenance: perProvenance,
  };
}

/**
 * Compares counts name by name, so that the reason says which one differs.
 * @param {string} code @param {string} what @param {Record<string, number>} observed @param {Record<string, number>} expected
 * @param {(code: string, detail: string) => void} fail
 */
function sameCounts(code, what, observed, expected, fail) {
  for (const name of [...new Set([...Object.keys(observed), ...Object.keys(expected)])].sort()) {
    const [n, m] = [observed[name] ?? 0, expected[name] ?? 0];
    if (n !== m) fail(code, `${what}, ${name}: ${String(n)}, expected ${String(m)}`);
  }
}

/** The address the driver asks about: the first public one of the stored instances. @param {import('./fixture.mjs').Entry[]} entries */
function publicAddress(entries) {
  const addresses = entries
    .filter((entry) => entry.service === 'ec2' && entry.operation === 'DescribeInstances')
    .flatMap((entry) => array(record(record(parseJson(entry.body))['response'])['Reservations']))
    .flatMap((reservation) => array(record(reservation)['Instances']))
    .map((instance) => record(instance)['PublicIpAddress'])
    .filter((address) => typeof address === 'string');
  return addresses.sort()[0] ?? 'none';
}

/**
 * Nodes and relationships of one API answer, or null when it holds no complete graph.
 * @param {unknown} answer
 */
function graphSize(answer) {
  const graph = record(record(record(record(answer)['result'])['data'])['attributes']);
  const { nodes, relationships } = graph;
  if (record(answer)['status'] !== 200 || !Array.isArray(nodes) || !Array.isArray(relationships)) return null;
  if (graph['truncated'] !== false || graph['total_nodes'] !== nodes.length) return null;
  return { nodes: nodes.length, relationships: relationships.length };
}

/**
 * Prowler gives empty or partial results without an error, so their size is
 * compared with what is expected. Their content is not: compare.mjs does that
 * between two runs.
 * @param {{ queries: unknown[], results: Record<string, unknown>, inventory: Record<string, unknown>, findings: string }} observed
 * @param {Record<string, string>} parameters @param {Expected} expected
 * @param {(code: string, detail: string) => void} fail
 */
function checkResults({ queries, results, inventory, findings }, parameters, expected, fail) {
  const defined = new Map(queries.map(record).map((query) => [String(query['id']), query]));
  for (const id of new Set([...defined.keys(), ...Object.keys(results)])) {
    const answer = record(results[id]);
    if (!defined.has(id) || !(id in results)) {
      fail('incomplete', `query ${id} has no ${defined.has(id) ? 'result' : 'definition'}`);
      continue;
    }
    // 404 is how this API says that a query has no result.
    const wanted = expected.queries[id];
    const size = graphSize(answer);
    if (wanted === undefined ? answer['status'] !== 404 : stableJson(size) !== stableJson(wanted)) {
      fail('results', `query ${id}: HTTP ${show(answer['status'])}, ${show(size)}, expected ${show(wanted ?? 'HTTP 404')}`);
    }
    const names = array(record(record(defined.get(id))['attributes'])['parameters']).map((parameter) => String(record(parameter)['name']));
    const used = Object.fromEntries(names.map((name) => [name, parameters[name] ?? 'undeclared']));
    if (stableJson(answer['parameters'] ?? null) !== stableJson(used)) fail('results', `query ${id}: parameters ${show(answer['parameters'])}, expected ${show(used)}`);
  }
  for (const id of Object.keys(expected.queries)) if (!defined.has(id)) fail('results', `query ${id}, which has a result, is not defined`);

  for (const kind of new Set([...Object.keys(inventory), ...Object.keys(expected.inventory)])) {
    const nodes = graphSize(inventory[kind])?.nodes ?? null;
    if (nodes !== (expected.inventory[kind] ?? 'undeclared')) fail('results', `inventory of ${kind}: ${show(nodes)}, expected ${show(expected.inventory[kind])}`);
  }

  if (findings === '') fail('incomplete', 'db/findings.txt is missing or empty');
  /** @type {Record<string, number>} */
  const perStatus = {};
  for (const line of lines(findings)) {
    const name = line.split('|').slice(0, 2).join('|');
    perStatus[name] = (perStatus[name] ?? 0) + 1;
  }
  sameCounts('results', 'findings', perStatus, expected.findings, fail);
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
 * @property {{ task: string, service: string, operation: string, expect: import('./fixture.mjs').Acquisition[] }[]} evidence
 *   The operations the scenario depends on, the task that must have asked them
 *   (the scan and the graph collect separately), and the acquisition states
 *   that must occur: all of them and no other. A deliberate omission is
 *   declared by its state.
 */
/** @typedef {{ task: string, service: string, operation: string, states: string[], provenance: string[] }} CollectedEvidence */

/**
 * Whether the evidence a scenario depends on was collected as declared. The
 * profile is written without looking at any expected outcome. The report names
 * the provenance of the evidence, because a hand-written answer is `ok` too.
 * @param {EvidenceProfile} profile @param {RunFiles} files @param {string} fixtureText @param {Protocol} protocol
 * @returns {{ id: string, status: 'EVALUABLE' | 'NOT-EVALUABLE', reasons: string[], evidence: CollectedEvidence[] }}
 */
export function evaluateScenario(profile, files, fixtureText, protocol) {
  /** @type {string[]} */
  const reasons = [];
  if (evaluateRun(files, fixtureText, protocol).status !== 'VALID') reasons.push('the run is INVALID');
  if (profile.evidence.length === 0) reasons.push('the profile declares no evidence');
  const entries = new Map(readFixture(fixtureText).entries.map((e) => [`${e.service}:${e.operation}:${e.sha256}`, e]));
  const calls = readCalls(files, () => undefined);
  const evidence = profile.evidence.map(({ task, service, operation, expect }) => {
    const name = `${task}: ${service}:${operation}`;
    const asked = calls.filter((c) => c.task === task && c.service === service && c.operation === operation);
    const answers = asked.map((c) => entries.get(`${service}:${operation}:${c.sha256 ?? ''}`));
    const states = [...new Set(answers.map((e) => e?.acquisition ?? 'unmapped'))].sort();
    if (asked.length === 0) reasons.push(`${name} was never requested`);
    if (expect.length === 0) reasons.push(`${name}: no state is declared`);
    for (const state of states) if (state === 'unmapped' || !expect.includes(state)) reasons.push(`${name}: ${state}, declared ${expect.join(' and ')}`);
    for (const state of expect) if (!states.includes(state)) reasons.push(`${name}: the declared state ${state} did not occur`);
    return { task, service, operation, states, provenance: [...new Set(answers.map((e) => e?.provenance ?? 'none'))].sort() };
  });
  return { id: profile.id, status: reasons.length === 0 ? 'EVALUABLE' : 'NOT-EVALUABLE', reasons, evidence };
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
  const [directory, fixture = FIXTURE, extra] = process.argv.slice(2);
  if (directory === undefined || extra !== undefined) {
    process.stderr.write('usage: node tools/harness/gate.mjs <run directory> [fixture]\n');
    process.exit(2);
  }
  const report = evaluateRun(loadRun(directory), readFileSync(fixture, 'utf8'), readProtocol());
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  process.exitCode = report.status === 'VALID' ? 0 : 1;
}

