// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M3 final consistency and integrity corrections: verifier version, the
 * engine's input boundary for inconsistent candidate specifications (O-R1),
 * conservative handling of ambiguous evaluator attribution (O-R2), and the
 * displayed verification status following from the recorded checks.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { buildIdentity } from '../../src/application/build-info.js';
import { inspect } from '../../src/application/inspect.js';
import { verify } from '../../src/application/verify.js';
import { PATH_RUN_MANIFEST_SCHEMA, VerificationRecord, type CanonicalRef, type EvaluatorObservation, type PathResult, type PathRunManifest } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { VERIFIER_VERSION } from '../../src/verification/index.js';
import { Scratch, fixtureCopy, ingestAndValidate, readPathRun, requireBuild, summaryOf, workerFactory } from './m3-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 180_000 });

const scratch = new Scratch('m3-final');
let t1a: { workspace: string; validateRun: string; verifyRun: string };
beforeAll(async () => {
  requireBuild();
  const v = await ingestAndValidate(scratch, fixtureCopy(scratch, 't1a'));
  const validateRun = summaryOf(v.outcome).runId;
  const verifyRun = summaryOf(await verify({ workspace: v.workspace, run: validateRun, evaluatorFactory: workerFactory })).runId;
  t1a = { workspace: v.workspace, validateRun, verifyRun };
});
afterAll(() => {
  scratch.dispose();
});

type Obj = Record<string, unknown>;
const resultOf = async (workspace: string, runId: string): Promise<PathResult> => (await readPathRun(workspace, runId)).outputs.get('path-result')?.value as PathResult;

describe('verifier version', () => {
  it('is 0.1.1 and bound into the build identity', async () => {
    expect(VERIFIER_VERSION).toBe('0.1.1');
    expect((await buildIdentity()).verifierVersion).toBe('0.1.1');
  });

  it('a record made by verifier 0.1.0 is not reused (PENDING)', async () => {
    const same = summaryOf(await inspect({ workspace: t1a.workspace, run: t1a.validateRun, verification: t1a.verifyRun }));
    expect(same['verificationStatus']).toBe('VERIFIED');
    const old = summaryOf(await inspect({ workspace: t1a.workspace, run: t1a.validateRun, verification: t1a.verifyRun, build: { ...(await buildIdentity()), verifierVersion: '0.1.0' } }));
    expect(old['verificationStatus']).toBe('PENDING');
    expect(JSON.stringify(old['notBoundReasons'])).toMatch(/build identity differs/);
  });
});

describe('O-R1: inconsistent candidate specifications at the input boundary', () => {
  it('a candidate whose abstract state the engine does not model is UNKNOWN, not certified', async () => {
    const v = await ingestAndValidate(
      scratch,
      fixtureCopy(scratch, 't1a', {
        candidates: (c) => {
          const first = c.candidates[0] as { initialState: { abstractState: { name: string; value: string }[] } };
          first.initialState.abstractState.push({ name: 'mfa-present', value: 'true' });
        },
      }),
    );
    const result = await resultOf(v.workspace, summaryOf(v.outcome).runId);
    expect(result.engineLabel).toBe('UNKNOWN');
    expect(result.certificate).toBeNull();
    expect(result.blockers.map((b) => b.code)).toContain('candidate-state-unmodelled');
  });

  it.each([
    [
      'the transition is not step 1',
      (c: Obj): void => {
        const t = (c['transitions'] as Obj[])[0];
        if (t !== undefined) t['step'] = 2;
      },
    ],
    [
      'sts is outside the candidate domain',
      (c: Obj): void => {
        (c['domain'] as Obj)['services'] = ['iam'];
      },
    ],
  ])('a candidate where %s is INPUT_ERROR or refused by ingest, never certified', async (_name, edit) => {
    const v = await ingestAndValidate(scratch, fixtureCopy(scratch, 't1a', { candidates: (c) => { edit(c.candidates[0] as Obj); } }));
    const summary = summaryOf(v.outcome);
    if (summary['result'] === 'run-published') {
      const result = await resultOf(v.workspace, summary.runId);
      expect(result.engineLabel).toBe('INPUT_ERROR');
      expect(result.certificate).toBeNull();
    } else expect(summary['result']).not.toBe('run-published');
  });
});

describe('O-R2: ambiguous evaluator attribution establishes nothing', () => {
  /** The production worker with its evaluated observation altered. */
  const altered =
    (edit: (o: Extract<EvaluatorObservation, { kind: 'evaluated' }>) => Extract<EvaluatorObservation, { kind: 'evaluated' }>) =>
    (deadlineMs: number): Evaluator => {
      const real = workerFactory(deadlineMs);
      return {
        async evaluate(call) {
          const run = await real.evaluate(call);
          return run.observation.kind === 'evaluated' ? { ...run, observation: edit(run.observation) } : run;
        },
        dispose: () => real.dispose(),
      };
    };

  it('T1b stays REJECTED with the real attribution to the trust policy', async () => {
    const v = await ingestAndValidate(scratch, fixtureCopy(scratch, 't1b'));
    expect((await resultOf(v.workspace, summaryOf(v.outcome).runId)).engineLabel).toBe('REJECTED');
  });

  it.each([[['trust:no-policy']], [['resource:no-policy']], [['trust', 'identity:no-policy']]])('T1b with implicit denials %j is UNKNOWN, not REJECTED', async (implicitDenials) => {
    const v = await ingestAndValidate(scratch, fixtureCopy(scratch, 't1b'), { evaluatorFactory: altered((o) => ({ ...o, implicitDenials })) });
    const result = await resultOf(v.workspace, summaryOf(v.outcome).runId);
    expect(result.engineLabel).not.toBe('REJECTED');
    expect(result.certificate).toBeNull();
  });
});

describe('displayed status follows the recorded checks', () => {
  /** Publishes a copy of the verify run whose record is edited, resealed and content-addressed. */
  async function tampered(edit: (r: VerificationRecord) => VerificationRecord): Promise<string> {
    const store = await FsArtifactStore.open(t1a.workspace);
    try {
      const run = await store.readRun(t1a.verifyRun);
      if (!run.ok) throw new Error(run.error.message);
      const manifest = run.value.manifest as PathRunManifest;
      const recordRef = manifest.semantic.outputs.find((o) => o.role === 'verification-record')?.ref as CanonicalRef;
      const bytes = await store.read(recordRef);
      if (!bytes.ok) throw new Error(bytes.error.message);
      const record = edit(VerificationRecord.parse(JSON.parse(Buffer.from(bytes.value).toString('utf8'))));
      const put = await store.putCanonical(record);
      if (!put.ok) throw new Error(put.error.message);
      const semantic = { ...manifest.semantic, outputs: [{ role: 'verification-record', ref: put.value }], outcome: record.verificationStatus };
      const digest = canonicalDigest(semantic);
      if (!digest.ok) throw new Error(digest.error);
      const published = await store.publishRun({ ...manifest, schema: PATH_RUN_MANIFEST_SCHEMA, semantic, semanticDigest: digest.value });
      if (!published.ok) throw new Error(published.error.message);
      return published.value.runId;
    } finally {
      await store.dispose();
    }
  }

  it.each([
    ['a mandatory check removed', (r: VerificationRecord): VerificationRecord => ({ ...r, checks: r.checks.filter((c) => c.checkId !== 'goal') })],
    ['a failed check kept', (r: VerificationRecord): VerificationRecord => ({ ...r, checks: r.checks.map((c) => (c.checkId === 'goal' ? { ...c, status: 'fail' as const } : c)) })],
    ['an inconclusive check kept', (r: VerificationRecord): VerificationRecord => ({ ...r, checks: r.checks.map((c) => (c.checkId === 'replay' ? { ...c, status: 'inconclusive' as const } : c)) })],
  ])('a VERIFIED record with %s is not used (PENDING)', async (name, edit) => {
    const run = await tampered(edit);
    const shown = summaryOf(await inspect({ workspace: t1a.workspace, run: t1a.validateRun, verification: run }));
    expect(shown['verificationStatus']).toBe('PENDING');
    expect(shown['exposed']).not.toBe('VALIDATED');
    // The record contract already refuses a VERIFIED record with a failed or inconclusive check; a missing
    // mandatory check passes the contract and is caught by the completeness rule.
    expect(JSON.stringify(shown['notBoundReasons'])).toMatch(/verification status and checks differs|verification record malformed/);
    if (name === 'a mandatory check removed') expect(JSON.stringify(shown['notBoundReasons'])).toMatch(/verification status and checks differs/);
  });
});
