// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Pre-M4 R-1 (L-F2): an evaluator attribution that does not match the
 * resolved evidence never supports a definitive conclusion or a certificate.
 *
 * Request level: the frozen normative vectors that conclude DENY on
 * `implicit-deny-complete-filter` or `implicit-deny-required-resource-grant`
 * are evaluated with the production worker, once with its real observation
 * and once with the attribution altered to `<class>:no-policy` (or to an
 * unknown qualifier). The real observation keeps the frozen expectation; the
 * altered one is UNKNOWN with the blocker `evaluator-attribution-inconsistent`.
 * `<class>:no-policy` for a class that is applicable, complete and empty
 * (v0.1/XACCT-02) still supports its DENY.
 *
 * Path level: T1b with an altered trust attribution is not REJECTED, has no
 * certificate, and its recorded request conclusion carries the blocker.
 */
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import type { EvaluationRecord, EvaluatorObservation, PathResult, RequestConclusion } from '../../src/domain/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { CONCLUSION_RULES_VERSION, evaluateRequest } from '../../src/validation/index.js';
import { parseVectorFile, vectorFileBytes } from '../conformance/vectors.js';
import { ERRATUM_FILE, EXPECTATIONS_FILE, specFor, v01Cases, v02Cases, v03Cases, type NormativeCase } from '../normative/cases.js';
import { Scratch, fixtureCopy, ingestAndValidate, readPathRun, requireBuild, summaryOf, workerFactory } from '../application/m3-world.js';
import { buildWorld } from './world.js';
import { MemoryStore } from './memory-store.js';

vi.setConfig({ testTimeout: 300_000, hookTimeout: 180_000 });

const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
type Evaluated = Extract<EvaluatorObservation, { kind: 'evaluated' }>;
type Edit = (o: Evaluated) => Evaluated;

let real: WorkerEvaluator;
beforeAll(() => {
  requireBuild();
  real = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(async () => {
  await real.dispose();
});

const cases: NormativeCase[] = [...v01Cases(parseVectorFile(vectorFileBytes())), ...v02Cases(), ...v03Cases()];
const caseOf = (key: string): NormativeCase => {
  const c = cases.find((x) => x.key === key);
  if (c === undefined) throw new Error(`no vector ${key}`);
  return c;
};

/** The frozen expectation of a vector (erratum v0.2.1 over v0.2), read only. */
interface Expectation { readonly expected: string; readonly denyBasis?: string }
const base = JSON.parse(readFileSync(EXPECTATIONS_FILE, 'utf8')) as { expectations: Record<string, Expectation> };
const erratum = JSON.parse(readFileSync(ERRATUM_FILE, 'utf8')) as { changes: Record<string, { expectation: Expectation }>; supplement: Record<string, Expectation> };
const expectationOf = (key: string): Expectation | undefined => erratum.changes[key]?.expectation ?? erratum.supplement[key] ?? base.expectations[key];

async function conclude(key: string, edit: Edit = (o) => o): Promise<{ conclusion: RequestConclusion; seen: readonly string[] }> {
  const c = caseOf(key);
  const w = buildWorld(c.world);
  const store = MemoryStore.of(w.files);
  let seen: readonly string[] = [];
  const evaluator: Evaluator = {
    async evaluate(call) {
      const run = await real.evaluate(call);
      if (run.observation.kind !== 'evaluated') return run;
      seen = run.observation.implicitDenials;
      return { ...run, observation: edit(run.observation) };
    },
    dispose: async () => {},
  };
  const outcome = await evaluateRequest({ snapshot: w.snapshot, spec: specFor(c, store), store, evaluator });
  if (outcome.kind !== 'concluded') throw new Error(`${key}: ${outcome.kind}`);
  return { conclusion: outcome.conclusion, seen };
}

const qualify: Edit = (o) => ({ ...o, implicitDenials: o.implicitDenials.map((d) => (d.includes(':') ? d : `${d}:no-policy`)) });
const codes = (c: RequestConclusion): string[] => c.blockers.map((b) => b.code);
const INCONSISTENT = 'evaluator-attribution-inconsistent';

describe('R-1: conclusion rules version', () => {
  it('is 0.6.0', () => {
    expect(CONCLUSION_RULES_VERSION).toBe('0.10.0');
  });
});

describe('R-1: qualified attributions against classes with resolved policies', () => {
  const DENY_ON_CLASS_ATTRIBUTION = ['v0.1/STS-01', 'v0.1/SCP-02', 'v0.2/ORG-03', 'v0.2/ORG-13', 'v0.3/R1-04', 'v0.3/R1-05'];

  it.each(DENY_ON_CLASS_ATTRIBUTION)('%s: the real attribution keeps the frozen DENY and basis', async (key) => {
    const { conclusion, seen } = await conclude(key);
    expect(seen.every((d) => !d.includes(':'))).toBe(true);
    const expected = expectationOf(key);
    expect(expected?.expected.startsWith('DENY')).toBe(true);
    expect(conclusion.result).toMatchObject({ kind: 'conclusion', conclusion: 'DENY' });
    if (expected?.denyBasis !== undefined && conclusion.result.kind === 'conclusion') expect(conclusion.result.denyBasis).toBe(expected.denyBasis);
    expect(codes(conclusion)).not.toContain(INCONSISTENT);
  });

  it.each(DENY_ON_CLASS_ATTRIBUTION)('%s: the same denial attributed as <class>:no-policy is UNKNOWN with the diagnostic blocker', async (key) => {
    const { conclusion } = await conclude(key, qualify);
    expect(conclusion.result).toMatchObject({ kind: 'conclusion', conclusion: 'UNKNOWN', denyBasis: null });
    expect(codes(conclusion)).toContain(INCONSISTENT);
    const blocker = conclusion.blockers.find((b) => b.code === INCONSISTENT);
    expect(blocker?.message).toMatch(/the snapshot resolved \d+ polic(y|ies) of the class/);
    expect(blocker?.evidence.every((e) => e.endsWith(':no-policy'))).toBe(true);
  });

  it('a NotPrincipal that leaves out the account of the caller is named among the reasons there is no ALLOW', async () => {
    const codes = async (key: string) => (await conclude(key)).conclusion.blockers.map((b) => b.code);
    expect(await codes('v0.3/NP-02')).toEqual(expect.arrayContaining(['inherited-deny-possible', 'notprincipal-not-established']));
    // The caller is denied by name: nothing is open.
    expect(await codes('v0.3/NP-01')).toEqual([]);
  });

  it('an unknown qualifier is not accepted either', async () => {
    const { conclusion } = await conclude('v0.1/SCP-02', (o) => ({ ...o, implicitDenials: o.implicitDenials.map((d) => `${d}:unexpected`) }));
    expect(conclusion.result).toMatchObject({ conclusion: 'UNKNOWN' });
    expect(conclusion.blockers.find((b) => b.code === INCONSISTENT)?.message).toContain('qualifier not recognised');
  });

  it('an inconsistent qualified entry blocks even when an unqualified entry would support the basis', async () => {
    const { conclusion } = await conclude('v0.1/SCP-02', (o) => ({ ...o, implicitDenials: [...o.implicitDenials, 'identity:no-policy'] }));
    expect(conclusion.result).toMatchObject({ conclusion: 'UNKNOWN' });
    expect(codes(conclusion)).toContain(INCONSISTENT);
  });
});

describe('R-1: consistent qualified attributions', () => {
  it('v0.1/XACCT-02: resource:no-policy with an applicable, complete, empty resource class keeps its DENY', async () => {
    const { conclusion, seen } = await conclude('v0.1/XACCT-02');
    expect(seen).toEqual(['resource:no-policy']);
    expect(conclusion.result).toMatchObject({ kind: 'conclusion', conclusion: 'DENY', denyBasis: 'implicit-deny-required-resource-grant' });
    expect(codes(conclusion)).not.toContain(INCONSISTENT);
  });

  it('v0.2/EV2-07: a no-policy attribution of an applicable class that is not complete keeps denying-class-incomplete', async () => {
    const { conclusion, seen } = await conclude('v0.2/EV2-07');
    expect(seen.some((d) => d.endsWith(':no-policy'))).toBe(true);
    expect(conclusion.result).toMatchObject({ conclusion: 'UNKNOWN' });
    expect(codes(conclusion)).toContain('denying-class-incomplete');
    expect(codes(conclusion)).not.toContain(INCONSISTENT);
  });

  it('v0.2/STS2-03: an attribution to a class outside the resolved coverage is reported; the frozen UNKNOWN is unchanged', async () => {
    const { conclusion, seen } = await conclude('v0.2/STS2-03');
    expect(seen).toEqual(['resource:no-policy']);
    expect(expectationOf('v0.2/STS2-03')?.expected).toBe('UNKNOWN');
    expect(conclusion.result).toMatchObject({ conclusion: 'UNKNOWN' });
    expect(conclusion.blockers.find((b) => b.code === INCONSISTENT)?.message).toContain('class not in the resolved coverage');
  });
});

describe('R-1: inconsistent attribution never yields a certified path', () => {
  const scratch = new Scratch('pre-m4-r1');
  afterAll(() => {
    scratch.dispose();
  });
  const altered =
    (edit: Edit) =>
    (deadlineMs: number): Evaluator => {
      const inner = workerFactory(deadlineMs);
      return {
        async evaluate(call) {
          const run = await inner.evaluate(call);
          return run.observation.kind === 'evaluated' ? { ...run, observation: edit(run.observation) } : run;
        },
        dispose: () => inner.dispose(),
      };
    };

  it('T1b with trust attributed as trust:no-policy: not REJECTED, no certificate, blocker recorded', async () => {
    const v = await ingestAndValidate(scratch, fixtureCopy(scratch, 't1b'), { evaluatorFactory: altered(qualify) });
    const run = await readPathRun(v.workspace, summaryOf(v.outcome).runId);
    const result = run.outputs.get('path-result')?.value as PathResult;
    expect(result.engineLabel).not.toBe('REJECTED');
    expect(result.engineLabel).not.toBe('VALIDATED');
    expect(result.certificate).toBeNull();
    const record = run.outputs.get('evaluation-record')?.value as EvaluationRecord;
    expect(record.conclusion.result).toMatchObject({ conclusion: 'UNKNOWN' });
    expect(record.conclusion.blockers.map((b) => b.code)).toContain(INCONSISTENT);
  });

  it('T1b with the real attribution stays REJECTED', async () => {
    const v = await ingestAndValidate(scratch, fixtureCopy(scratch, 't1b'));
    const result = (await readPathRun(v.workspace, summaryOf(v.outcome).runId)).outputs.get('path-result')?.value as PathResult;
    expect(result.engineLabel).toBe('REJECTED');
  });
});
