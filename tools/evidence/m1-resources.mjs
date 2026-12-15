// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M1 resource measurements (ST01 local stress, M-S1). Runs the bounded decoder
 * on worst-case inputs at and just over the policy-document bounds, and the
 * ingest pipeline on the synthetic fixture, and prints one JSON report with
 * wall time and the process peak RSS. Requires `npm run build` first.
 *
 * Usage: node tools/evidence/m1-resources.mjs <workspace-outside-source>
 * Exit code: 0 report printed, 1 an expectation failed, 2 usage error.
 */
import { mkdtempSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { TextEncoder } from 'node:util';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
/** @param {string} p @returns {Promise<unknown>} */
const load = (p) => import(pathToFileURL(path.join(root, 'dist', p)).href);

/** @typedef {typeof import('../../src/foundation/index.js')} Foundation */
/** @typedef {typeof import('../../src/domain/index.js')} Domain */
/** @typedef {typeof import('../../src/application/ingest.js')} Ingest */
const { decodeJson } = /** @type {Foundation} */ (await load('foundation/index.js'));
const { POLICY_DOCUMENT_LIMITS: L } = /** @type {Domain} */ (await load('domain/index.js'));
const { ingest } = /** @type {Ingest} */ (await load('application/ingest.js'));

const workspaceParent = process.argv[2];
if (workspaceParent === undefined) {
  process.stderr.write('usage: node tools/evidence/m1-resources.mjs <workspace-parent-outside-source>\n');
  process.exit(2);
}

const enc = new TextEncoder();
/** @type {{ name: string, bytes: number, outcome: string, ms: number }[]} */
const cases = [];
let failed = false;

/**
 * @param {string} name
 * @param {string} text
 * @param {string} expected `ok` or an error code
 */
function measure(name, text, expected) {
  const bytes = enc.encode(text);
  const start = process.hrtime.bigint();
  const result = decodeJson(bytes, L);
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  const outcome = result.ok ? 'ok' : result.error.code;
  if (outcome !== expected) failed = true;
  cases.push({ name, bytes: bytes.byteLength, outcome, ms: Math.round(ms * 100) / 100 });
}

const fill = (/** @type {number} */ n, /** @type {string} */ s) => s.repeat(n);
// Largest flat string at the string bound, escaped characters only.
measure('string of escapes filling the byte bound', `"${fill(Math.floor((L.maxBytes - 2) / 6), '\u0041')}"`, 'ok');
// Maximum nesting depth, then one more level.
measure('nesting at depth bound', `${fill(L.maxDepth, '[')}${fill(L.maxDepth, ']')}`, 'ok');
measure('nesting one over depth bound', `${fill(L.maxDepth + 1, '[')}${fill(L.maxDepth + 1, ']')}`, 'limit-depth');
measure('adversarial nesting 1,000,000 deep (over byte bound)', fill(1_000_000, '['), 'limit-bytes');
measure('adversarial nesting within byte bound', `${fill(L.maxBytes / 2, '[')}${fill(L.maxBytes / 2, ']')}`, 'limit-depth');
// Many members: distinct short names up to the byte bound (duplicate detection cost).
{
  const names = [];
  for (let i = 0; names.join(',').length < L.maxBytes - 20 && i < L.maxMembers; i += 1) names.push(`"${i.toString(36)}":0`);
  measure('object with many distinct members', `{${names.join(',')}}`, 'ok');
}
// Each element takes at least two bytes, so the byte bound is reached before the element bound.
measure('array of zeros filling the byte bound', `[${fill(Math.floor((L.maxBytes - 3) / 2), '0,')}0]`, 'ok');
measure('array of empty objects filling the byte bound', `[${fill(Math.floor((L.maxBytes - 4) / 3), '{},')}{}]`, 'ok');
measure('long number literal over bound', `1${fill(L.maxNumberLength, '0')}`, 'limit-number-literal');
measure('one byte over the byte bound', ' '.repeat(L.maxBytes + 1), 'limit-bytes');

const parent = mkdtempSync(path.join(path.resolve(workspaceParent), 'm1-resources-'));
const fixture = path.join(root, 'test', 'fixtures', 'm1', 'basic');
/** @type {{ run: number, ms: number, semanticDigest: string }[]} */
const runs = [];
for (let run = 1; run <= 5; run += 1) {
  const start = process.hrtime.bigint();
  const outcome = await ingest({
    fixture,
    config: path.join(fixture, 'ingest-config.json'),
    candidates: path.join(fixture, 'candidates.json'),
    workspace: path.join(parent, `ws-${String(run)}`),
  });
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  if (outcome.kind !== 'published') failed = true;
  const digest = outcome.kind === 'published' ? String(outcome.summary['semanticDigest']) : outcome.kind;
  runs.push({ run, ms: Math.round(ms), semanticDigest: digest });
}
if (new Set(runs.map((r) => r.semanticDigest)).size !== 1) failed = true;

/** @param {string} dir @returns {{ files: number, bytes: number }} */
function usage(dir) {
  let files = 0;
  let bytes = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const sub = usage(full);
      files += sub.files;
      bytes += sub.bytes;
    } else {
      files += 1;
      bytes += statSync(full).size;
    }
  }
  return { files, bytes };
}

const report = {
  schema: 'stratovigil.m1-resources/v0.1',
  node: process.version,
  platform: `${process.platform}-${process.arch}`,
  policyDocumentLimits: L,
  decoderCases: cases,
  ingestRuns: runs,
  workspacePerRun: usage(path.join(parent, 'ws-1')),
  peakRssBytes: process.resourceUsage().maxRSS * 1024,
  expectationsMet: !failed,
};
process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
process.exit(failed ? 1 : 0);
