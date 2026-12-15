// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Runs the frozen M2a vectors against @actsecurity/iam-simulate@0.1.214.
 *
 * - The vector file must still match the digest recorded at the freeze.
 * - Every vector must run (no harness ERROR).
 * - Per-vector results must equal the committed observed baseline
 *   (observed-status.v0.1.json). The baseline records what the evaluator DID
 *   on 2026-12-07; it is not an oracle. Its job is to make any change of
 *   behaviour visible (for example a new iam-data release resolved by the
 *   lockfile, or a version bump), including changes in either direction.
 *
 * Environment (manual evidence runs only):
 * - STRATOVIGIL_CONFORMANCE_OUT=<dir> writes results.json (current mapping, A1) and
 *   results-frozen-mapping.json (section 2 exactly as frozen), with raw evaluator output.
 * - STRATOVIGIL_CONFORMANCE_RECORD=1 rewrites the observed baseline instead of comparing.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import { CURRENT_MAPPING, runVector, type VectorResult } from './harness.js';
import { FROZEN_SHA256, parseVectorFile, sha256, vectorFileBytes, type VectorFile } from './vectors.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const BASELINE = path.join(here, 'observed-status.v0.1.json');

interface BaselineEntry {
  readonly status: string;
  readonly actual: string;
  readonly attribution: string;
  readonly residual: string;
}

function summaryOf(r: VectorResult): BaselineEntry {
  return {
    status: r.status,
    actual: r.actual.decision + (r.actual.denyKind === undefined ? '' : `/${r.actual.denyKind}`),
    attribution: r.attribution,
    residual: r.residual,
  };
}

let file: VectorFile;
let results: VectorResult[] = [];
let frozenMappingResults: VectorResult[] = [];

beforeAll(async () => {
  file = parseVectorFile(vectorFileBytes());
  results = [];
  for (const vector of file.vectors) results.push(await runVector(vector));
  frozenMappingResults = [];
  for (const vector of file.vectors) frozenMappingResults.push(await runVector(vector, 'frozen'));
  const out = process.env['STRATOVIGIL_CONFORMANCE_OUT'];
  if (out !== undefined && out !== '') {
    mkdirSync(out, { recursive: true });
    writeFileSync(path.join(out, 'results.json'), `${JSON.stringify(results, null, 2)}\n`);
    writeFileSync(path.join(out, 'results-frozen-mapping.json'), `${JSON.stringify(frozenMappingResults, null, 2)}\n`);
  }
  if (process.env['STRATOVIGIL_CONFORMANCE_RECORD'] === '1') {
    const baseline = Object.fromEntries(results.map((r) => [r.id, summaryOf(r)]));
    const frozenBaseline = Object.fromEntries(frozenMappingResults.map((r) => [r.id, summaryOf(r)]));
    writeFileSync(
      BASELINE,
      `${JSON.stringify(
        {
          schema: 'stratovigil.iam-conformance-observed/v0.1',
          note: 'Observed evaluator behaviour, not an oracle. Expected outcomes are in vectors/iam-conformance-vectors.v0.1.json.',
          evaluator: '@actsecurity/iam-simulate@0.1.214',
          mapping: CURRENT_MAPPING,
          vectorsSha256: FROZEN_SHA256,
          results: baseline,
          frozenMappingResults: frozenBaseline,
        },
        null,
        2,
      )}\n`,
    );
  }
}, 120_000);

describe('M2a conformance vectors', () => {
  it('are byte-identical to the frozen file', () => {
    expect(sha256(vectorFileBytes())).toBe(FROZEN_SHA256);
  });

  it('all run through the harness (no undeclared keys, no harness error)', () => {
    expect(results).toHaveLength(file.vectors.length);
    expect(results.filter((r) => r.status === 'ERROR').map((r) => `${r.id}: ${r.reasons.join('; ')}`)).toEqual([]);
  });

  it('match the committed observed baseline', () => {
    expect(existsSync(BASELINE)).toBe(true);
    const baseline = JSON.parse(readFileSync(BASELINE, 'utf8')) as {
      vectorsSha256: string;
      mapping: string;
      results: Record<string, BaselineEntry>;
      frozenMappingResults: Record<string, BaselineEntry>;
    };
    expect(baseline.vectorsSha256).toBe(FROZEN_SHA256);
    expect(baseline.mapping).toBe(CURRENT_MAPPING);
    expect(Object.fromEntries(results.map((r) => [r.id, summaryOf(r)]))).toEqual(baseline.results);
    expect(Object.fromEntries(frozenMappingResults.map((r) => [r.id, summaryOf(r)]))).toEqual(baseline.frozenMappingResults);
  });
});
