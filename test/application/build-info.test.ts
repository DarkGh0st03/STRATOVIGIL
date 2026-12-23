// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Build identity of the verification and exposure pipeline (M3-R4): the
 * distribution digest covers the compiled closure of verify, inspect, the
 * build identity and the evaluator worker; a change to any covered module
 * (domain, foundation, evidence, application, verification, transitions,
 * adapters) changes the identity and makes an earlier record PENDING.
 */
import { appendFileSync, copyFileSync, cpSync, mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { CLASSIFICATION_VERIFY_TCB_ENTRY_MODULES, HISTORY_TCB_ENTRY_MODULES, TCB_ENTRY_MODULES, buildIdentity, classificationBuildIdentity, historyBuildIdentity, trustedModules } from '../../src/application/build-info.js';
import { inspect } from '../../src/application/inspect.js';
import { verify } from '../../src/application/verify.js';
import { HISTORY_CLASSIFICATION_VERIFIER_VERSION, HISTORY_VERIFIER_VERSION, REQUEST_VERIFIER_VERSION } from '../../src/verification/index.js';
import { Scratch, fixtureCopy, ingestAndValidate, requireBuild, ROOT, summaryOf, workerFactory } from './m3-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 180_000 });

const copies: string[] = [];
function distCopy(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-build-'));
  copies.push(dir);
  cpSync(path.join(ROOT, 'dist'), path.join(dir, 'dist'), { recursive: true });
  copyFileSync(path.join(ROOT, 'package-lock.json'), path.join(dir, 'package-lock.json'));
  return dir;
}

beforeAll(() => {
  requireBuild();
});
afterAll(() => {
  for (const d of copies) rmSync(d, { recursive: true, force: true });
});

describe('trusted computing base of the verification pipeline', () => {
  it('is the import closure of verify, inspect, build identity and the worker, without the engine', async () => {
    const modules = await trustedModules(ROOT);
    expect(modules).not.toBeNull();
    const list = modules ?? [];
    for (const entry of TCB_ENTRY_MODULES) expect(list).toContain(entry);
    for (const area of ['domain/', 'foundation/', 'evidence/', 'verification/', 'transitions/', 'adapters/']) expect(list.some((m) => m.startsWith(area)), area).toBe(true);
    for (const m of ['application/path-common.js', 'application/workspace.js', 'application/integrity.js', 'domain/path.js', 'foundation/index.js', 'evidence/index.js']) expect(list).toContain(m);
    expect(list.filter((m) => m.startsWith('validation/'))).toEqual([]);
    expect(list).not.toContain('application/validate.js');
    expect(list).not.toContain('application/cli.js');
  });

  it('a missing module makes the identity unavailable instead of partial', async () => {
    const dir = distCopy();
    rmSync(path.join(dir, 'dist', 'evidence'), { recursive: true, force: true });
    expect(await trustedModules(dir)).toBeNull();
    await expect(buildIdentity(dir)).rejects.toThrow();
  });
});

describe('trusted computing base of stored supplied histories', () => {
  it('is the import closure of its module, without the engine, and does not enter the path pipeline', async () => {
    const list = (await trustedModules(ROOT, HISTORY_TCB_ENTRY_MODULES)) ?? [];
    for (const m of [...HISTORY_TCB_ENTRY_MODULES, 'application/environment-derivation.js', 'application/overlay-ancestry.js', 'verification/history-verifier.js', 'evidence/abstract-transition.js', 'transitions/operations.js']) expect(list).toContain(m);
    expect(list.filter((m) => m.startsWith('validation/'))).toEqual([]);
    expect(await trustedModules(ROOT)).not.toContain('application/supplied-history.js');
  });

  it('has an identity of its own, changed by its module only', async () => {
    const dir = distCopy();
    const [path0, history0] = [await buildIdentity(dir), await historyBuildIdentity(dir)];
    expect(history0.verifierVersion).toBe(HISTORY_VERIFIER_VERSION);
    expect(history0.distributionSha256).not.toBe(path0.distributionSha256);
    appendFileSync(path.join(dir, 'dist', 'application', 'supplied-history.js'), '\n// changed\n');
    expect(await buildIdentity(dir)).toEqual(path0);
    expect((await historyBuildIdentity(dir)).distributionSha256).not.toBe(history0.distributionSha256);
  });
});

describe('the exposure of a candidate path', () => {
  it('reaches the verifiers and no module of the engine', async () => {
    const list = (await trustedModules(ROOT, ['application/path-exposure.js'])) ?? [];
    for (const m of ['verification/path-binding-verifier.js', 'verification/history-classification-verifier.js', 'application/history-exposure.js']) expect(list).toContain(m);
    expect(list.filter((m) => m.startsWith('validation/'))).toEqual([]);
  });
});

describe('trusted computing base of stored classifications', () => {
  it('has both verifiers and the evaluator worker, without the engine and the producers', async () => {
    const list = (await trustedModules(ROOT, CLASSIFICATION_VERIFY_TCB_ENTRY_MODULES)) ?? [];
    for (const m of [...CLASSIFICATION_VERIFY_TCB_ENTRY_MODULES, 'adapters/iam-evaluator/worker.js', 'application/request-exposure.js', 'application/history-exposure.js', 'application/uncertainty.js', 'application/supplied-history.js', 'domain/condition-semantics.js', 'evidence/group-supply.js', 'verification/request-verifier.js', 'verification/history-classification-verifier.js']) expect(list).toContain(m);
    expect(list.filter((m) => m.startsWith('validation/'))).toEqual([]);
    for (const m of ['application/classification-run.js', 'application/request-classification.js', 'application/history-classification.js', 'application/cli.js']) expect(list).not.toContain(m);
    expect(await trustedModules(ROOT, HISTORY_TCB_ENTRY_MODULES)).not.toContain('application/classification-use.js');
  });

  it.each([
    ['domain/condition-semantics.js', true],
    ['evidence/group-supply.js', true],
    ['verification/request-verifier.js', true],
    ['application/classification-use.js', true],
    // The engine makes the claim; what is exposed is what the verifiers obtain.
    ['validation/request-classification.js', false],
    ['application/classification-run.js', false],
  ])('has an identity of its own: a change of %s changes it: %s', async (rel, changes) => {
    const dir = distCopy();
    const before = await classificationBuildIdentity(dir);
    expect(before.verifierVersion).toBe(`${REQUEST_VERIFIER_VERSION}/${HISTORY_CLASSIFICATION_VERIFIER_VERSION}`);
    appendFileSync(path.join(dir, 'dist', ...rel.split('/')), '\n// changed\n');
    expect((await classificationBuildIdentity(dir)).distributionSha256 !== before.distributionSha256).toBe(changes);
  });
});

describe('a change to any covered compiled module changes the build identity', () => {
  it.each([['domain/path.js'], ['foundation/index.js'], ['evidence/index.js'], ['application/inspect.js'], ['application/path-common.js'], ['verification/path-verifier.js'], ['transitions/assume-role.js'], ['adapters/iam-evaluator/worker.js']])('%s', async (rel) => {
    const dir = distCopy();
    const before = await buildIdentity(dir);
    expect(before).toEqual(await buildIdentity(ROOT));
    appendFileSync(path.join(dir, 'dist', ...rel.split('/')), '\n// changed\n');
    const after = await buildIdentity(dir);
    expect(after.distributionSha256).not.toBe(before.distributionSha256);
    expect({ ...after, distributionSha256: '' }).toEqual({ ...before, distributionSha256: '' });
  });

  it('a module outside the scope (the engine) does not change it (documented limitation of scope)', async () => {
    const dir = distCopy();
    const before = await buildIdentity(dir);
    appendFileSync(path.join(dir, 'dist', 'validation', 'path-engine.js'), '\n// changed\n');
    expect((await buildIdentity(dir)).distributionSha256).toBe(before.distributionSha256);
  });

  it('a record made by a build with another domain module is not reused (PENDING)', async () => {
    const scratch = new Scratch('m3-build');
    try {
      const v = await ingestAndValidate(scratch, fixtureCopy(scratch, 't1a'));
      const validateRun = summaryOf(v.outcome).runId;
      const verified = await verify({ workspace: v.workspace, run: validateRun, evaluatorFactory: workerFactory });
      const verifyRun = summaryOf(verified).runId;
      const same = summaryOf(await inspect({ workspace: v.workspace, run: validateRun, verification: verifyRun }));
      expect(same['verificationStatus']).toBe('VERIFIED');
      const dir = distCopy();
      appendFileSync(path.join(dir, 'dist', 'domain', 'path.js'), '\n// changed\n');
      const other = summaryOf(await inspect({ workspace: v.workspace, run: validateRun, verification: verifyRun, build: await buildIdentity(dir) }));
      expect(other['verificationStatus']).toBe('PENDING');
      expect(other['recordBound']).toBe(false);
      expect(JSON.stringify(other['notBoundReasons'])).toMatch(/build identity differs/);
    } finally {
      scratch.dispose();
    }
  });
});
