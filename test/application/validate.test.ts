// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M3.2 `validate`: the frozen T1 outcomes, the MC1 classification boundaries
 * (an ALLOW is not a VALIDATED path, a DENY is not a REJECTED path by itself),
 * negative cases on edited copies of the fixtures, counters and determinism
 * across runs and workspaces. Real ingest and the production worker.
 */
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADAPTER_NAME, ADAPTER_VERSION, EVALUATOR_NAME, EVALUATOR_VERSION } from '../../src/adapters/index.js';
import { validate } from '../../src/application/validate.js';
import { EVALUATOR_RUN_SCHEMA, type EvaluationRecord, type PathCertificate, type PathResult, type TransitionRecord } from '../../src/domain/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { M3_FIXTURES, SCENARIOS, Scratch, expectedOutcomes, fixtureCopy, ingestAndValidate, readPathRun, requireBuild, summaryOf, workerFactory } from './m3-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 120_000 });

const scratch = new Scratch('m3-validate');
beforeAll(() => {
  requireBuild();
});
afterAll(() => {
  scratch.dispose();
});

const T1A_SESSION = 'arn:aws:sts::111111111111:assumed-role/t1-caller/t1-initial';

async function run(scenario: (typeof SCENARIOS)[number], edit: Parameters<typeof fixtureCopy>[2] = {}) {
  const fixture = fixtureCopy(scratch, scenario, edit);
  const validated = await ingestAndValidate(scratch, fixture);
  const summary = summaryOf(validated.outcome);
  const { manifest, outputs } = await readPathRun(validated.workspace, summary.runId);
  const result = outputs.get('path-result')?.value as PathResult;
  return { ...validated, summary, manifest, outputs, result };
}

const setParams = (params: { name: string; value: string }[]) => ({
  candidates: (c: { candidates: Record<string, unknown>[] }) => {
    const t = (c.candidates[0] as { transitions: { parameters: unknown }[] }).transitions[0];
    if (t !== undefined) t.parameters = params;
  },
  spec: (s: Record<string, unknown>) => {
    ((s['transition'] as Record<string, unknown>)['request'] as Record<string, unknown>)['parameters'] = params;
  },
});

describe('frozen fixtures', () => {
  it('every T1 fixture file still matches SHA256SUMS', () => {
    const sums = readFileSync(path.join(M3_FIXTURES, 'SHA256SUMS'), 'utf8').trim().split('\n');
    expect(sums.length).toBe(40);
    for (const line of sums) {
      const [hash, file] = line.split(/\s+\*?/);
      if (hash === undefined || file === undefined) throw new Error(`bad line ${line}`);
      const bytes = readFileSync(path.join(M3_FIXTURES, file));
      expect(createHash('sha256').update(bytes).digest('hex'), file).toBe(hash);
    }
  });
});

describe('T1 engine outcomes against the frozen expectations', () => {
  const expected = expectedOutcomes();
  it.each(SCENARIOS)('%s', async (scenario) => {
    const e = expected[scenario];
    const { result, outputs, manifest } = await run(scenario);
    const evaluation = outputs.get('evaluation-record')?.value as EvaluationRecord;
    const r = evaluation.conclusion.result;
    expect(r.kind).toBe('conclusion');
    if (r.kind !== 'conclusion') return;
    expect(r.conclusion).toBe(e.requestConclusion);
    expect(r.denyBasis).toBe(e.denyBasis);
    expect(evaluation.conclusion.blockers.map((b) => b.code)).toEqual(e.requestBlockers);
    expect(result.engineLabel).toBe(e.engineLabel);
    expect(result.verificationStatus).toBe('PENDING');
    expect(result.exposed).toEqual(e.exposedBeforeVerification);
    expect(manifest.semantic.outcome).toBe(e.engineLabel);
    const certificate = outputs.get('certificate')?.value as PathCertificate | undefined;
    if (e.certificate === null) {
      expect(certificate).toBeUndefined();
      expect(result.certificate).toBeNull();
      expect(result.blockers.length).toBeGreaterThan(0);
    } else {
      expect(certificate?.kind).toBe(e.certificate.kind);
      if (certificate?.kind === 'direct-refutation') expect(certificate.refutation.kind).toBe(e.certificate.refutation);
      expect(result.certificate).toEqual(outputs.get('certificate')?.ref);
      expect(result.blockers).toEqual([]);
    }
    expect(result.counters).toEqual({ steps: e.engineLabel === 'VALIDATED' ? 1 : 0, maxSteps: 1, evaluations: 1, maxEvaluations: 1, truncated: false });
  });

  it('applies the effect only on the justified ALLOW (T1a) and records it', async () => {
    const a = await run('t1a');
    const transition = a.outputs.get('transition-record')?.value as TransitionRecord;
    expect(transition.effect.state).toBe('applied');
    const final = a.outputs.get('final-state')?.value as { sessions: { sessionRef: string; principalArn: string; chained: boolean; validity: { issuedAt: string; expiresAt: string } }[] };
    expect(final.sessions.map((s) => s.sessionRef)).toEqual(['S0', 'S1']);
    expect(final.sessions[1]).toMatchObject({ principalArn: 'arn:aws:sts::111111111111:assumed-role/t1-target/t1-target-session', chained: true, validity: { issuedAt: '2026-12-01T00:00:00Z', expiresAt: '2026-12-01T00:15:00Z' } });
    for (const scenario of ['t1b', 't1c', 't1d'] as const) {
      const other = await run(scenario);
      expect(other.outputs.has('final-state'), scenario).toBe(false);
      const t = other.outputs.get('transition-record')?.value as TransitionRecord;
      expect(t.effect.state, scenario).toBe('not-applied');
    }
  });
});

describe('MC1 classification boundaries (edited copies)', () => {
  it('an evaluator ALLOW with an unreached goal is UNKNOWN, not VALIDATED', async () => {
    const caller = 'arn:aws:iam::111111111111:role/t1-caller';
    const { result } = await run('t1a', {
      candidates: (c) => {
        ((c.candidates[0] as { goal: { resource: { arn: string } } }).goal.resource.arn = caller);
      },
      spec: (s) => {
        (s['goal'] as { roleArn: string }).roleArn = caller;
      },
    });
    expect(result.engineLabel).toBe('UNKNOWN');
    expect(result.blockers.map((b) => b.code)).toContain('goal-not-reached');
  });

  it('a candidate whose goal differs from the specification is an input error', async () => {
    const { result } = await run('t1a', {
      spec: (s) => {
        (s['goal'] as { roleArn: string }).roleArn = 'arn:aws:iam::111111111111:role/t1-caller';
      },
    });
    expect(result.engineLabel).toBe('INPUT_ERROR');
    expect(result.blockers.map((b) => b.code)).toEqual(['candidate-binding']);
  });

  it('an unknown candidate id is an input error', async () => {
    const { result } = await run('t1a', { spec: (s) => (s['candidateId'] = 'no-such-candidate') });
    expect(result.engineLabel).toBe('INPUT_ERROR');
    expect(result.blockers.map((b) => b.code)).toEqual(['candidate-not-found']);
  });

  it('an unsupported request parameter is UNKNOWN (never REJECTED)', async () => {
    const { result } = await run('t1d', setParams([{ name: 'RoleSessionName', value: 't1-target-session' }, { name: 'DurationSeconds', value: '900' }, { name: 'ExternalId', value: 'x-1' }]));
    expect(result.engineLabel).toBe('UNKNOWN');
    expect(result.blockers.map((b) => b.code)).toContain('precondition-unknown:operation:parameters-modelled');
  });

  it('a DurationSeconds outside the role chaining bound is an input error', async () => {
    const { result } = await run('t1a', setParams([{ name: 'RoleSessionName', value: 't1-target-session' }, { name: 'DurationSeconds', value: '7200' }]));
    expect(result.engineLabel).toBe('INPUT_ERROR');
    expect(result.blockers.map((b) => b.code)).toEqual(['invalid-fixed-request']);
  });

  it('a missing initial capability (no evidenced session) is UNKNOWN', async () => {
    const { result } = await run('t1a', {
      spec: (s) => {
        const session = (s['initialState'] as { session: { sessionName: string; sessionArn: string; issuedAt: string; expiresAt: string } }).session;
        session.sessionName = 'not-observed';
        session.sessionArn = 'arn:aws:sts::111111111111:assumed-role/t1-caller/not-observed';
      },
      // The candidate names the same initial session, so the input is consistent (O-R1) and only the evidence is missing.
      candidates: (c) => {
        const first = c.candidates[0] as { initialState: { abstractState: { name: string; value: string }[] } };
        first.initialState.abstractState = [{ name: 'initial-session-name', value: 'not-observed' }];
      },
    });
    expect(result.engineLabel).toBe('UNKNOWN');
    expect(result.blockers.map((b) => b.code)).toContain('precondition-unknown:state:session-evidenced');
  });

  it('a declared session of another role incarnation is UNKNOWN', async () => {
    const { result } = await run('t1a', {
      spec: (s) => {
        (s['initialState'] as { session: { roleUniqueId: string } }).session.roleUniqueId = 'AROAT1CALLER00000099';
      },
    });
    expect(result.engineLabel).toBe('UNKNOWN');
    expect(result.blockers.map((b) => b.code)).toContain('precondition-not-satisfied:state:role-incarnation');
  });

  it('an expired declared session window is UNKNOWN', async () => {
    const { result } = await run('t1d', {
      spec: (s) => {
        const session = (s['initialState'] as { session: { sessionName: string; sessionArn: string; issuedAt: string; expiresAt: string } }).session;
        session.issuedAt = '2026-11-30T23:30:00Z';
        session.expiresAt = '2026-11-30T23:50:00Z';
      },
    });
    expect(result.engineLabel).toBe('UNKNOWN');
    expect(result.blockers.map((b) => b.code)).toContain('precondition-not-satisfied:state:session-window-bounded');
  });

  it('stale trust evidence is UNKNOWN, not VALIDATED', async () => {
    const { result } = await run('t1a', {
      bundle: (b) => {
        const trust = b.observations.find((o) => o['observationId'] === 'trust-target');
        if (trust !== undefined) trust['observedAt'] = '2026-10-01T00:00:00Z';
      },
    });
    expect(result.engineLabel).toBe('UNKNOWN');
    expect(result.certificate).toBeNull();
  });

  it('contradictory trust evidence is UNKNOWN, not REJECTED', async () => {
    const { result } = await run('t1b', {
      files: { 'policies/target-trust-alt.json': `${JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::222222222222:root' }, Action: 'sts:AssumeRole' }] })}\n` },
      bundle: (b) => {
        const trust = b.observations.find((o) => o['observationId'] === 'trust-target');
        if (trust === undefined) throw new Error('no trust observation');
        b.observations.push({ ...structuredClone(trust), observationId: 'trust-target-alt', content: { documentFile: 'policies/target-trust-alt.json', attachedPolicy: null } });
      },
    });
    expect(result.engineLabel).toBe('UNKNOWN');
    expect(result.certificate).toBeNull();
  });

  it('a missing SCP listing (filter coverage) is UNKNOWN, not VALIDATED', async () => {
    const { result } = await run('t1a', {
      bundle: (b) => {
        b.observations = b.observations.filter((o) => o['observationId'] !== 'scp-list-ou');
      },
    });
    expect(result.engineLabel).toBe('UNKNOWN');
    expect(result.certificate).toBeNull();
  });

  it('an evaluator timeout is UNKNOWN, never a refutation, and counted', async () => {
    const timeout: Evaluator = {
      evaluate: () =>
        Promise.resolve({
          schema: EVALUATOR_RUN_SCHEMA,
          evaluator: { name: EVALUATOR_NAME, version: EVALUATOR_VERSION },
          adapter: { name: ADAPTER_NAME, version: ADAPTER_VERSION },
          mode: 'Strict',
          callDigest: null,
          observation: { kind: 'operational-error', code: 'timeout', message: 'deadline exceeded' },
        }),
      dispose: () => Promise.resolve(),
    };
    const fixture = fixtureCopy(scratch, 't1d');
    const validated = await ingestAndValidate(scratch, fixture, { evaluatorFactory: () => timeout });
    const summary = summaryOf(validated.outcome);
    expect(summary.engineLabel).toBe('UNKNOWN');
    const { outputs } = await readPathRun(validated.workspace, summary.runId);
    const result = outputs.get('path-result')?.value as PathResult;
    expect(result.certificate).toBeNull();
    expect(result.counters.evaluations).toBe(1);
    expect(result.counters.truncated).toBe(false);
  });
});

describe('input errors publish nothing', () => {
  async function runsAfter(specText: string): Promise<{ kind: string; runs: number }> {
    const fixture = fixtureCopy(scratch, 't1a');
    writeFileSync(path.join(fixture, 'validation-spec.json'), specText);
    const v = await ingestAndValidate(scratch, fixture);
    return { kind: v.outcome.kind, runs: readdirSync(path.join(v.workspace, 'runs')).length };
  }
  it('malformed JSON', async () => {
    expect(await runsAfter('{"schema": ')).toEqual({ kind: 'input-error', runs: 1 });
  });
  it('duplicate keys', async () => {
    expect(await runsAfter('{"schema":"stratovigil.validation-spec/v0.1","schema":"x"}')).toEqual({ kind: 'input-error', runs: 1 });
  });
  it('unknown member', async () => {
    const spec = JSON.parse(readFileSync(path.join(M3_FIXTURES, 't1a', 'validation-spec.json'), 'utf8')) as Record<string, unknown>;
    expect(await runsAfter(JSON.stringify({ ...spec, extra: true }))).toEqual({ kind: 'input-error', runs: 1 });
  });
  it('undeclared assumption', async () => {
    const spec = JSON.parse(readFileSync(path.join(M3_FIXTURES, 't1a', 'validation-spec.json'), 'utf8')) as { assumptions: unknown[] };
    spec.assumptions = spec.assumptions.slice(1);
    expect(await runsAfter(JSON.stringify(spec))).toEqual({ kind: 'input-error', runs: 1 });
  });
  it('an unknown ingest run', async () => {
    const fixture = fixtureCopy(scratch, 't1a');
    const v = await ingestAndValidate(scratch, fixture);
    const outcome = await validate({ workspace: v.workspace, run: 'f'.repeat(64), spec: path.join(fixture, 'validation-spec.json'), evaluatorFactory: workerFactory });
    expect(outcome.kind).not.toBe('published');
  });
});

describe('determinism', () => {
  it('same semantic run and outputs across workspaces and repeated runs', async () => {
    const one = await run('t1a');
    const two = await run('t1a');
    expect(two.summary.semanticDigest).toBe(one.summary.semanticDigest);
    // Run ids hash volatile execution metadata (M1 design); the semantic digest and every output are stable.
    expect(two.summary.runId).not.toBe(one.summary.runId);
    expect(two.summary.outputs).toEqual(one.summary.outputs);
    const again = summaryOf(await validate({ workspace: one.workspace, run: one.ingestRun, spec: path.join(one.fixture, 'validation-spec.json'), evaluatorFactory: workerFactory }));
    expect(again.semanticDigest).toBe(one.summary.semanticDigest);
    expect(again.outputs).toEqual(one.summary.outputs);
    for (const scenario of ['t1b', 't1c', 't1d'] as const) {
      const a = await run(scenario);
      const b = await run(scenario);
      expect(b.summary.outputs, scenario).toEqual(a.summary.outputs);
    }
  });

  it('the initial session is the declared one and carries no credential', async () => {
    const { outputs } = await run('t1a');
    const s0 = outputs.get('initial-state')?.value as { sessions: Record<string, unknown>[] };
    expect(s0.sessions[0]?.['principalArn']).toBe(T1A_SESSION);
    expect(JSON.stringify(s0)).not.toMatch(/secret|AccessKey|SessionToken|ASIA/i);
  });
});
