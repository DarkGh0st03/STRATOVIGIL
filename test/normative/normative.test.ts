// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M2b.4 and M2b-R: normative adapter suite. Runs every frozen v0.1 vector
 * (through the documented mapping), every v0.2 vector and every v0.3
 * supplementary vector through the production pipeline with the real worker
 * from the ESM build, and grades the request conclusions against the
 * expectations frozen before the run: the erratum v0.2.1 over the unchanged
 * v0.2 expectations (docs/phase-08/m2b/NORMATIVE_SUITE_V0.2.1.md). The
 * errata-only and historical v0.2 gradings are reported alongside. The M2a
 * observed regression suite (test/conformance) is separate and untouched.
 * Synthetic inputs only.
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { RequestConclusion } from '../../src/domain/index.js';
import { evaluateRequest } from '../../src/validation/index.js';
import { FROZEN_SHA256, parseVectorFile, vectorFileBytes } from '../conformance/vectors.js';
import { buildWorld } from '../validation/world.js';
import { MemoryStore } from '../validation/memory-store.js';
import { ERRATUM_FILE, EXPECTATIONS_FILE, V02_FILE, V03_FILE, specFor, v01Cases, v02Cases, v03Cases, type Fault, type NormativeCase } from './cases.js';
import { grade, observe, summarise, type ExpectationFile, type GradeResult, type Observed, type Expectation } from './grade.js';

vi.setConfig({ testTimeout: 600_000, hookTimeout: 120_000 });

const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
const sha256 = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex');

function faultWorker(fault: Fault): { url: URL; deadlineMs?: number } {
  const body: Record<Fault, string> = {
    timeout: '',
    crash: "throw new Error('normative fault: crash');",
    exit: 'process.exit(3);',
    'malformed-response': "parentPort.postMessage({ id: m.id, ok: true, response: '{' });",
    'oversize-response': "parentPort.postMessage({ id: m.id, ok: true, response: 'x'.repeat(2 * 1024 * 1024) });",
  };
  const code = `import { parentPort } from 'node:worker_threads';\nparentPort.on('message', (m) => { ${body[fault]} });`;
  return { url: new URL(`data:text/javascript,${encodeURIComponent(code)}`), ...(fault === 'timeout' ? { deadlineMs: 300 } : {}) };
}

interface Row {
  readonly key: string;
  readonly expectation: Expectation;
  readonly observed: Observed;
  readonly result: GradeResult;
}

interface Erratum {
  readonly schema: string;
  readonly base: { readonly file: string; readonly sha256: string };
  readonly vectorSets: Readonly<Record<string, { readonly file: string; readonly sha256: string }>>;
  readonly changes: Readonly<Record<string, { readonly kind: 'erratum' | 'rule-change'; readonly finding: string; readonly expectation: Expectation }>>;
  readonly supplement: Readonly<Record<string, Expectation>>;
}

const expectations = JSON.parse(readFileSync(EXPECTATIONS_FILE, 'utf8')) as ExpectationFile;
const erratum = JSON.parse(readFileSync(ERRATUM_FILE, 'utf8')) as Erratum;
/** v0.2.1: base + every change, and the supplement. */
const corrected: Record<string, Expectation> = { ...expectations.expectations, ...erratum.supplement };
/** errata-only: base + changes of kind erratum (rule-change effects stay visible as deviations). */
const errataOnly: Record<string, Expectation> = { ...expectations.expectations };
for (const [key, c] of Object.entries(erratum.changes)) {
  corrected[key] = c.expectation;
  if (c.kind === 'erratum') errataOnly[key] = c.expectation;
}
const cases: NormativeCase[] = [...v01Cases(parseVectorFile(vectorFileBytes())), ...v02Cases(), ...v03Cases()];
const rows: Row[] = [];
const errataOnlyRows: Row[] = [];
const historicalRows: Row[] = [];
let evaluator: WorkerEvaluator;

beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first (the worker is tested from the ESM build)');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(async () => {
  await evaluator.dispose();
});

describe('frozen inputs', () => {
  it('uses the frozen v0.1 vectors and the v0.2 vectors named by the expectations', () => {
    expect(sha256(vectorFileBytes())).toBe(FROZEN_SHA256);
    expect(expectations.schema).toBe('stratovigil.normative-expectations/v0.2');
    expect(expectations.vectorSets['v0.1']?.sha256).toBe(FROZEN_SHA256);
    expect(expectations.vectorSets['v0.2']?.sha256).toBe(sha256(readFileSync(V02_FILE)));
    expect(sha256(readFileSync(EXPECTATIONS_FILE))).toBe(V02_EXPECTATIONS_SHA256);
  });

  it('uses the erratum v0.2.1 over the unchanged v0.2 expectations and the v0.3 vectors it names', () => {
    expect(erratum.schema).toBe('stratovigil.normative-expectations-erratum/v0.2.1');
    expect(erratum.base.sha256).toBe(V02_EXPECTATIONS_SHA256);
    expect(erratum.vectorSets['v0.1']?.sha256).toBe(FROZEN_SHA256);
    expect(erratum.vectorSets['v0.2']?.sha256).toBe(sha256(readFileSync(V02_FILE)));
    expect(erratum.vectorSets['v0.3']?.sha256).toBe(sha256(readFileSync(V03_FILE)));
    for (const [key, c] of Object.entries(erratum.changes)) expect(expectations.expectations[key]?.normative, key).toBe(c.expectation.normative);
  });

  it('has exactly one expectation per vector', () => {
    expect(cases.map((c) => c.key).sort()).toEqual(Object.keys(corrected).sort());
    expect(cases.filter((c) => !c.key.startsWith('v0.3/')).map((c) => c.key).sort()).toEqual(Object.keys(expectations.expectations).sort());
  });
});

describe('production run', () => {
  it('evaluates every vector through the production pipeline', async () => {
    for (const c of cases) {
      const w = buildWorld(c.world);
      const store = MemoryStore.of(w.files);
      const fault = c.fault === undefined ? null : faultWorker(c.fault);
      const used = fault === null ? evaluator : new WorkerEvaluator({ workerUrl: fault.url, ...(fault.deadlineMs === undefined ? {} : { deadlineMs: fault.deadlineMs }) });
      const outcome = await evaluateRequest({ snapshot: w.snapshot, spec: specFor(c, store), store, evaluator: used });
      if (fault !== null) await used.dispose();
      if (outcome.kind === 'concluded') expect(RequestConclusion.safeParse(outcome.conclusion).success, c.key).toBe(true);
      const expectation = corrected[c.key];
      if (expectation === undefined) throw new Error(`no expectation for ${c.key}`);
      const observed = observe(outcome);
      const assumeRole = c.request.action === 'sts:AssumeRole';
      rows.push({ key: c.key, expectation, observed, result: grade(expectation, observed, assumeRole) });
      const base = expectations.expectations[c.key];
      const errata = errataOnly[c.key];
      if (base !== undefined && errata !== undefined) {
        errataOnlyRows.push({ key: c.key, expectation: errata, observed, result: grade(errata, observed, assumeRole) });
        historicalRows.push({ key: c.key, expectation: base, observed, result: grade(base, observed, assumeRole) });
      }
    }
    expect(rows).toHaveLength(cases.length);
    const out = process.env['NORMATIVE_REPORT_OUT'];
    if (out !== undefined && out !== '') {
      const gradeOf = (list: readonly Row[], key: string): GradeResult | null => list.find((r) => r.key === key)?.result ?? null;
      writeFileSync(
        out,
        `${JSON.stringify(
          {
            schema: 'stratovigil.normative-results/v0.2.1',
            evaluatorVersion: '0.1.214',
            expectations: { erratum: 'test/normative/expectations.v0.2.1.json', base: 'test/normative/expectations.v0.2.json' },
            summary: { 'v0.2.1': summarise(rows), 'errata-only': summarise(errataOnlyRows), 'v0.2': summarise(historicalRows) },
            rows: rows.map((r) => ({ ...r, errataOnly: gradeOf(errataOnlyRows, r.key), historical: gradeOf(historicalRows, r.key) })),
          },
          null,
          1,
        )}\n`,
      );
    }
  });

  it('reports no unsound conclusion', () => {
    expect(rows.filter((r) => r.result.unsound).map((r) => `${r.key}: ${r.result.reasons.join('; ')}`)).toEqual([]);
  });

  it('grades every vector as declared in the erratum v0.2.1 before the run, except the recorded deviations, which stay visible', () => {
    const deviations = rows.filter((r) => r.result.grade === 'mismatch' || r.result.grade === 'error');
    expect(Object.fromEntries(deviations.map((r) => [r.key, `${r.result.grade}: ${r.result.reasons.join('; ')}`]))).toEqual(KNOWN_DEVIATIONS);
  });
});

const V02_EXPECTATIONS_SHA256 = '9c865a33ae3206d037ef68f5082682cd223dd72ea08ea4bd46db9fed41d5f88a';

/**
 * Deviations from the erratum v0.2.1, analysed in the M2b correction review.
 * The expectations are not edited after
 * the run; a deviation that disappears or appears fails this test. (The M2b
 * deviations PB-07 and ORG-20 are resolved by the erratum.)
 */
const KNOWN_DEVIATIONS: Record<string, string> = {
  // Prediction error in the erratum: the conclusion is the declared UNKNOWN with the declared blocker material-unknown-key, but s3:prefix is
  // undeclared (U), so the evaluator ignores no supplied key and P7 is satisfied; P1 blocks instead (not a decision).
  'v0.2/CTX2-01': 'mismatch: obligation P7: expected blocks-conclusion, got satisfied',
  // Prediction error in the erratum: the evaluator evaluates the declared cross-service key instead of ignoring it, so the conclusion is the
  // documented ALLOW, bound to the declared assumption creds-from-function (sound; see the R2-03 regression test in evaluate.test.ts).
  'v0.3/R2-03': 'mismatch: expected UNKNOWN, got ALLOW',
  // The conclusion is the declared UNKNOWN, for another reason: in one account Block Public Access denies nothing that an identity policy
  // grants, so it no longer blocks, and what stays open is who owns the object, which the vector does not say.
  'v0.1/XACCT-08': 'mismatch: none of the declared blockers unmodelled-deny-source in [object-owner-not-declared]',
};

describe('summary', () => {
  it('keeps definitive conclusions sound and reports coverage separately from correctness', () => {
    const s = summarise(rows);
    expect(s.total).toBe(193);
    expect(s.unsound).toBe(0);
    expect(s.correct + s.grades.mismatch + s.grades.error).toBe(s.total);
  });
});
