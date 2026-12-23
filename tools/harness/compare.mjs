// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Compares the results of two replay runs, from the raw answers of the API.
 *
 * Only what is listed here is set aside, because it is new in every run:
 * the identifiers the graph database assigns, the tenant and provider
 * identifiers inside two internal labels, and five fields of the finding rows.
 * Everything else counts: properties, labels, direction and number of
 * relationships, number of nodes.
 *
 * Some checks state an age in days, so results depend on the date. Two runs
 * can be compared only when both ran within one and the same UTC day.
 *
 * Only VALID runs can be compared: two empty or equally broken runs are equal
 * too, and say nothing.
 *
 * Usage: node tools/harness/compare.mjs <run directory> <run directory> [fixture]
 * Prints one JSON report. Exit code: 0 identical, 1 different or not
 * comparable, 2 usage error.
 */
import { readFileSync } from 'node:fs';
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import { FIXTURE, evaluateRun, loadRun, readProtocol } from './gate.mjs';
import { array, parseJson, record, sha256, stableJson } from './lib.mjs';

export const VOLATILE_FINDING_FIELDS = Object.freeze(['first_seen_at', 'id', 'inserted_at', 'scan_id', 'updated_at']);
const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;
const INTERNAL_LABEL = /^(_Tenant_|_Provider_).+$/;

/** @param {Record<string, unknown>} node */
const labelsOf = (node) => array(node['labels']).map((label) => String(label).replace(INTERNAL_LABEL, '$1')).sort();

/** @param {Record<string, unknown>} value @param {string} name */
const without = (value, name) => Object.fromEntries(Object.entries(value).filter(([key]) => key !== name));

/**
 * The comparable form of one API answer that may contain a graph.
 * @param {unknown} answer @returns {unknown}
 */
export function comparable(answer) {
  if (Array.isArray(answer)) return answer.map(comparable);
  const value = record(answer);
  if (value !== answer) return answer;
  if (!Array.isArray(value['nodes']) || !Array.isArray(value['relationships'])) {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, comparable(item)]));
  }
  /** @type {Map<unknown, string>} */
  const names = new Map();
  const nodes = value['nodes'].map(record).map((node) => {
    const labels = labelsOf(node);
    const all = record(node['properties']);
    const own = [all['arn'], all['uid'], all['id']].find((value) => typeof value === 'string');
    const name = typeof own === 'string' ? own : labels.join('+');
    if ([...names.values()].includes(name)) throw new Error(`two nodes are called ${name}`);
    names.set(node['id'], name);
    const finding = labels.includes('ProwlerFinding');
    const properties = Object.fromEntries(
      Object.entries(all).filter(([key]) => !finding || !VOLATILE_FINDING_FIELDS.includes(key)),
    );
    return { ...without(node, 'id'), labels, name, properties };
  });
  /** @param {unknown} id */
  const nameOf = (id) => {
    const name = names.get(id);
    if (name === undefined) throw new Error('a relationship points outside the graph');
    return name;
  };
  const relationships = value['relationships'].map(record).map((relationship) => ({
    ...without(relationship, 'id'),
    source: nameOf(relationship['source']),
    target: nameOf(relationship['target']),
  }));
  /** @param {unknown[]} items */
  const sorted = (items) => items.map(stableJson).sort().map(parseJson);
  return { ...value, nodes: sorted(nodes), relationships: sorted(relationships) };
}

/** @param {import('./gate.mjs').RunFiles} files */
function resultsOf(files) {
  /** @param {string} name */
  const answers = (name) => Object.entries(record(parseJson(files.get(name) ?? 'null')));
  /** @type {Map<string, string>} */
  const results = new Map([['findings', files.get('db/findings.txt') ?? '']]);
  for (const kind of ['query-results', 'inventory']) {
    for (const [id, answer] of answers(`api/${kind}.json`)) results.set(`${kind}/${id}`, stableJson(comparable(answer)));
  }
  return results;
}

/** The UTC days in which a run started and ended; null for a time that cannot be read. @param {import('./gate.mjs').RunFiles} files */
function daysOf(files) {
  const run = record(parseJson(files.get('run.json') ?? 'null'));
  return [run['startedAt'], run['finishedAt']].map((time) => (typeof time === 'string' && TIME.test(time) ? time.slice(0, 10) : null));
}

/**
 * @param {import('./gate.mjs').RunFiles} left @param {import('./gate.mjs').RunFiles} right
 * @param {string} fixtureText @param {import('./gate.mjs').Protocol} protocol
 */
export function compareRuns(left, right, fixtureText, protocol) {
  // Both runs are held to one protocol and one fixture, so VALID also means equal inputs.
  const obstacles = [left, right].flatMap((files, index) => {
    const { status, reasons } = evaluateRun(files, fixtureText, protocol);
    return status === 'VALID' ? [] : [`run ${String(index + 1)} is INVALID: ${[...new Set(reasons.map((reason) => reason.code))].join(', ')}`];
  });
  if (obstacles.length === 0) {
    const days = [...new Set([...daysOf(left), ...daysOf(right)])];
    if (days.includes(null)) obstacles.push('a run has no readable start or end');
    else if (days.length !== 1) obstacles.push(`the runs span several UTC days: ${days.join(', ')}`);
  }
  if (obstacles.length > 0) return report('NOT-COMPARABLE', obstacles, new Map(), new Map());
  const [x, y] = [resultsOf(left), resultsOf(right)];
  return report(stableJson(Object.fromEntries(x)) === stableJson(Object.fromEntries(y)) ? 'IDENTICAL' : 'DIFFERENT', obstacles, x, y);
}

/**
 * @param {'IDENTICAL' | 'DIFFERENT' | 'NOT-COMPARABLE'} status @param {string[]} obstacles
 * @param {Map<string, string>} x @param {Map<string, string>} y
 */
const report = (status, obstacles, x, y) => ({
  schema: 'stratovigil.harness-comparison/v0.2',
  status,
  obstacles,
  compared: x.size,
  // Two VALID runs have the same queries and the same inventory kinds.
  different: [...x.keys()].filter((key) => x.get(key) !== y.get(key)).sort(),
  digests: [x, y].map((results) => (results.size === 0 ? null : sha256(stableJson(Object.fromEntries(results))))),
});

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [left, right, fixture, extra] = process.argv.slice(2);
  if (left === undefined || right === undefined || extra !== undefined) {
    process.stderr.write('usage: node tools/harness/compare.mjs <run directory> <run directory> [fixture]\n');
    process.exit(2);
  }
  const result = compareRuns(loadRun(left), loadRun(right), readFileSync(fixture ?? FIXTURE, 'utf8'), readProtocol());
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  process.exitCode = result.status === 'IDENTICAL' ? 0 : 1;
}
