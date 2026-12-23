// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Replay fixture: one JSON line of header, then one line for each stored
 * response. Every response names its provenance and carries the digest of its
 * exact text, so a response cannot change or lose its origin unnoticed.
 *
 *   recorded       answered by the emulator
 *   emulator-gap   the emulator does not implement the operation; the stored
 *                  AccessDenied is only the transport that makes the caller
 *                  degrade, never an authorization decision
 *   override       declared coverage of the fixture, for every request of one
 *                  operation
 *   hand-authored  written by a person, with the reason in `rationale`
 */
import { isRecord, lines, parseJson, record, sha256 } from './lib.mjs';

export const FIXTURE_SCHEMA = 'stratovigil.replay-fixture/v0.1';
export const PROVENANCES = /** @type {const} */ (['recorded', 'emulator-gap', 'override', 'hand-authored']);
const GAP_PREFIX = 'StratovigilEmulatorGap: ';
const GAP_REQUEST_ID = 'sv-emulator-gap';

/** @typedef {typeof PROVENANCES[number]} Provenance */
/** @typedef {'ok' | 'access-denied' | 'not-found' | 'error'} Acquisition */
/**
 * @typedef {object} Entry
 * @property {Provenance} provenance
 * @property {string} service
 * @property {string} operation
 * @property {string | null} key        Canonical request; null for an override.
 * @property {string} sourceRun
 * @property {string | null} rationale
 * @property {string} sha256
 * @property {string} body
 * @property {Acquisition} acquisition
 */
/** @typedef {{ header: Record<string, unknown>, entries: Entry[], problems: string[] }} Fixture */

/**
 * What a stored response means for the collection of evidence. A gap is an
 * error whatever its transport says; a denied collection is a coverage gap of
 * the collector, not an IAM decision about the modelled principals.
 * @param {string} provenance @param {number} status @param {string | null} code @returns {Acquisition}
 */
export function acquisitionOf(provenance, status, code) {
  if (provenance === 'emulator-gap') return 'error';
  if (status < 400) return 'ok';
  if (/^(AccessDenied(Exception)?|UnauthorizedOperation)$/.test(code ?? '')) return 'access-denied';
  return status === 404 || /^NoSuch|NotFound/.test(code ?? '') ? 'not-found' : 'error';
}

/** @param {unknown} value @returns {value is string} */
const text = (value) => typeof value === 'string' && value !== '';

/** Parses and checks a fixture. Nothing is repaired: every problem is listed. @param {string} source @returns {Fixture} */
export function readFixture(source) {
  /** @type {string[]} */
  const problems = [];
  /** @type {Entry[]} */
  const entries = [];
  const [first, ...rest] = lines(source);
  const header = parseLine(first ?? 'null');
  if (!isRecord(header) || header['schema'] !== FIXTURE_SCHEMA) problems.push('line 1: no valid header');
  const overridden = new Set();
  const seen = new Set();
  for (const [index, line] of rest.entries()) {
    const where = `line ${String(index + 2)}`;
    const problem = (/** @type {string} */ message) => { problems.push(`${where}: ${message}`); };
    const value = parseLine(line);
    if (!isRecord(value)) {
      problem('not a JSON object');
      continue;
    }
    const { provenance, service, operation, key, sourceRun, rationale, body } = value;
    const known = PROVENANCES.find((p) => p === provenance);
    if (known === undefined) {
      problem('no valid provenance');
      continue;
    }
    if (!text(service) || !text(operation)) {
      problem('no service or operation');
      continue;
    }
    if (!text(sourceRun)) {
      problem('no source run');
      continue;
    }
    if (!text(body) || value['sha256'] !== sha256(body)) {
      problem('the response does not match its digest');
      continue;
    }
    if (known === 'hand-authored' && !text(rationale)) problem('hand-authored without a rationale');

    if (known === 'override') {
      if (key !== null) problem('an override answers an operation, not one request');
      if (overridden.has(`${service}:${operation}`)) problem('second override of the operation');
      overridden.add(`${service}:${operation}`);
    } else {
      const request = text(key) ? parseLine(key) : null;
      if (!Array.isArray(request) || request.length !== 4 || request[0] !== service || request[2] !== operation) {
        problem('the request key does not match the service and operation');
        continue;
      }
      if (seen.has(`${String(key)}\n${body}`)) problem('the same response is stored twice');
      seen.add(`${String(key)}\n${body}`);
    }

    const stored = record(parseLine(body));
    const response = record(stored['response']);
    const status = stored['status'];
    if (typeof status !== 'number' || !isRecord(stored['response'])) {
      problem('no status or response');
      continue;
    }
    const error = record(response['Error']);
    const code = text(error['Code']) ? error['Code'] : null;
    const looksLikeGap =
      record(response['ResponseMetadata'])['RequestId'] === GAP_REQUEST_ID ||
      (text(error['Message']) && error['Message'].startsWith(GAP_PREFIX));
    if (looksLikeGap !== (known === 'emulator-gap')) problem('emulator gap and provenance disagree');

    entries.push({
      provenance: known,
      service,
      operation,
      key: text(key) ? key : null,
      sourceRun,
      rationale: text(rationale) ? rationale : null,
      sha256: sha256(body),
      body,
      acquisition: acquisitionOf(known, status, code),
    });
  }
  for (const entry of entries) {
    if (entry.provenance !== 'override' && overridden.has(`${entry.service}:${entry.operation}`)) {
      problems.push(`${entry.service}:${entry.operation} has an override and a stored response`);
    }
  }
  return { header: record(header), entries, problems };
}

/** @param {string} line @returns {unknown} */
function parseLine(line) {
  try {
    return parseJson(line);
  } catch {
    return undefined;
  }
}

/**
 * Builds a fixture from the overrides and the recordings of one record run.
 * Responses of one request stay in the order they were first given; metadata
 * that differs in every answer does not make a response new.
 * @param {Record<string, unknown>} header @param {string} overrides  JSON lines of the override file.
 * @param {string[]} recordings  Text of each recording file. @param {string} sourceRun
 */
export function buildFixture(header, overrides, recordings, sourceRun) {
  const recorded = recordings.flatMap((file) => lines(file).map((line) => record(parseJson(line))));
  recorded.sort((a, b) => Number(a['at']) - Number(b['at']));
  /** @type {Map<string, Set<string>>} */
  const seen = new Map();
  /** @type {Map<string, string[]>} */
  const byKey = new Map();
  for (const { key, provenance, body, sha256: digest } of recorded) {
    if (!text(key) || !text(body)) throw new Error('a recording has no key or no response');
    const stored = record(parseJson(body));
    const content = Object.entries(record(stored['response'])).filter(([name]) => name !== 'ResponseMetadata');
    const signature = JSON.stringify([stored['status'], content]);
    const signatures = seen.get(key) ?? new Set();
    if (signatures.has(signature)) continue;
    seen.set(key, signatures.add(signature));
    const [service, , operation] = /** @type {[string, string, string]} */ (parseJson(key));
    const line = JSON.stringify({ provenance, service, operation, key, sourceRun, sha256: digest, body });
    byKey.set(key, [...(byKey.get(key) ?? []), line]);
  }
  const keys = [...byKey.keys()].sort();
  return `${[
    JSON.stringify({ schema: FIXTURE_SCHEMA, sourceRun, ...header }),
    ...lines(overrides).slice(1),
    ...keys.flatMap((key) => byKey.get(key) ?? []),
  ].join('\n')}\n`;
}

/** The fixture without the stored responses of one operation. @param {string} source @param {string} service @param {string} operation */
export function withoutOperation(source, service, operation) {
  const kept = lines(source).filter((line, index) => {
    const value = record(parseJson(line));
    return index === 0 || value['service'] !== service || value['operation'] !== operation;
  });
  return `${kept.join('\n')}\n`;
}
