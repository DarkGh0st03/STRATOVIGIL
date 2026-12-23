// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A classification as a published run, and its verification (M5; FR38, ST04,
 * ST11, MC4). What a store holds is untrusted here: each altered run is
 * published through the store like an honest one, so that only what the
 * verification reads tells them apart. Synthetic evidence, real evaluator.
 */
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { CLASSIFICATION_VERIFY_TCB_ENTRY_MODULES, trustedModules } from '../../src/application/build-info.js';
import { classify } from '../../src/application/classify.js';
import { EXIT_DATAERR, EXIT_INTERNAL, EXIT_IOERR, EXIT_OK, EXIT_USAGE, EXIT_VERIFICATION_FAILED, runCli } from '../../src/application/cli.js';
import { verifyRun } from '../../src/application/verify-run.js';
import { ANALYSIS_RUN_SCHEMA, AnalysisRunManifest, ClassificationCheck, ClassificationRunManifest, type BuildIdentity, type CanonicalRef } from '../../src/domain/index.js';
import { canonicalDigest, decodeJson } from '../../src/foundation/index.js';
import { ARTEFACT_JSON_LIMITS } from '../../src/domain/index.js';
import { SCRATCH, groupRun, options, printed, saved, tree, worldRun, type Json } from './classify-world.js';
import type { Evaluator } from '../../src/ports/index.js';
import { CALLER, TARGET, allow, deny, doc, trusts } from '../verification/request-world.js';
import { ROOT, requireBuild, workerFactory } from './m3-world.js';

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });
beforeAll(() => {
  requireBuild();
});
afterAll(() => {
  SCRATCH.dispose();
});

const inStore = async <T>(workspace: string, work: (store: FsArtifactStore) => Promise<T>): Promise<T> => {
  const store = await FsArtifactStore.open(workspace);
  try {
    return await work(store);
  } finally {
    await store.dispose();
  }
};
const manifestOf = (workspace: string, run: string): Promise<AnalysisRunManifest> =>
  inStore(workspace, async (store) => {
    const r = await store.readRun(run);
    if (!r.ok) throw new Error(r.error.message);
    return AnalysisRunManifest.parse(r.value.manifest);
  });
const objectOf = (workspace: string, ref: CanonicalRef): Promise<unknown> =>
  inStore(workspace, async (store) => {
    const r = await store.read(ref);
    if (!r.ok) throw new Error(r.error.message);
    const d = decodeJson(r.value, ARTEFACT_JSON_LIMITS);
    if (!d.ok) throw new Error(d.error.message);
    return d.value;
  });
const put = (workspace: string, value: unknown): Promise<CanonicalRef> =>
  inStore(workspace, async (store) => {
    const r = await store.putCanonical(value);
    if (!r.ok) throw new Error(r.error.message);
    return r.value;
  });
type Loose = { semantic: Json & { inputs: { role: string; ref: unknown }[]; outputs: { role: string; ref: CanonicalRef }[]; dependsOn: Json[] }; semanticDigest: string; provenance: { dependsOnRuns: { role: string; runId: string }[] } };
/** Publishes an altered copy of a run, with digests that fit it. */
async function altered(workspace: string, run: string, change: (m: Loose) => void | Promise<void>): Promise<string> {
  const m = structuredClone(await manifestOf(workspace, run)) as unknown as Loose;
  await change(m);
  const digest = canonicalDigest(m.semantic);
  if (!digest.ok) throw new Error(digest.error);
  m.semanticDigest = digest.value;
  return inStore(workspace, async (store) => {
    const r = await store.publishRun(m as unknown as AnalysisRunManifest);
    if (!r.ok) throw new Error(r.error.message);
    return r.value.runId;
  });
}
/** The same with another classification under the run. */
const withClassification = (workspace: string, run: string, change: (c: ClassificationRunManifest) => ClassificationRunManifest | Promise<ClassificationRunManifest>): Promise<string> =>
  altered(workspace, run, async (m) => {
    const [output] = m.semantic.outputs;
    if (output === undefined) throw new Error('no output');
    output.ref = await put(workspace, await change(ClassificationRunManifest.parse(await objectOf(workspace, output.ref))));
  });

const verified = async (workspace: string, run: string): Promise<Json> => printed(await verifyRun({ workspace, run, evaluatorFactory: workerFactory }));
const brief = (r: Json): unknown[] => [r['verificationStatus'], r['outcome'], r['failed'], r['inconclusive']];
const runs = (workspace: string): string[] => readdirSync(path.join(workspace, 'runs')).sort();
const cli = async (args: string[]): Promise<{ code: number; out: string; err: string }> => {
  const [out, err]: [string[], string[]] = [[], []];
  const code = await runCli(args, { out: (l) => out.push(l), error: (l) => err.push(l) });
  return { code, out: out.join('\n'), err: err.join('\n') };
};

describe('a classification as a run', () => {
  it('is published last, names everything, and is verified from the store alone', async () => {
    const at = await worldRun({});
    const o = options(at);
    const summary = printed(await classify(o));
    const r = printed(await classify({ ...o, output: 'run' }));
    expect(r).toMatchObject({ result: 'run-published', command: 'classify', outcome: 'VALIDATED', authorization: 'not-established', ingestRun: at.run });
    const m = await manifestOf(at.workspace, r['runId'] as string);
    expect(m.semantic).toMatchObject({ command: 'classify', outcome: 'VALIDATED', profile: { state: 'used' } });
    expect(m.semantic.inputs.map((i) => i.role)).toEqual(['domains', 'request', 'snapshot']);
    expect(m.semantic.dependsOn.map((d) => d.role)).toEqual(['ingest-run']);
    expect(m.execution.declaredConfinement).toBeNull();
    // The configuration is complete: the profile with its limits, not only its digest.
    expect(await objectOf(at.workspace, m.semantic.configuration)).toMatchObject({ profile: { versions: {}, limits: {} }, evaluationDeadlineMs: 10_000 });

    rmSync(o.request);
    const v = await verified(at.workspace, r['runId'] as string);
    expect(brief(v)).toEqual(['VERIFIED', 'VALIDATED', [], []]);
    expect([v['command'], v['kind'], v['authorization']]).toEqual(['verify', 'request', 'not-established']);
    const vm = await manifestOf(at.workspace, v['runId'] as string);
    expect([vm.semantic.command, vm.semantic.outcome, vm.semantic.dependsOn.map((d) => d.role)]).toEqual(['verify-classification', 'VERIFIED', ['classify-run', 'ingest-run']]);
    const record = ClassificationCheck.parse(await objectOf(at.workspace, vm.semantic.outputs[0]?.ref as CanonicalRef));
    expect(record).toMatchObject({ classifyRunSemantic: m.semanticDigest, verificationStatus: 'VERIFIED', outcome: summary['outcome'], authorization: 'not-established' });
  });

  it('has the same semantic digest when it is repeated, in this store and in another', async () => {
    const at = await worldRun({});
    const copy = SCRATCH.fresh('copy');
    cpSync(at.workspace, copy, { recursive: true });
    const o = options(at, { output: 'run' });
    const [a, b, c] = [printed(await classify(o)), printed(await classify(o)), printed(await classify({ ...o, workspace: copy }))];
    expect(new Set([a, b, c].map((r) => r['semanticDigest'])).size).toBe(1);
    const other = printed(await classify({ ...o, domains: saved('domains.json', [{ key: 'aws:MultiFactorAuthPresent', valued: 'single', absent: true, empty: false, values: [], assumptionId: 'mfa' }]) }));
    expect(other['semanticDigest']).not.toBe(a['semanticDigest']);
    const [v, w] = [await verified(at.workspace, a['runId'] as string), await verified(copy, c['runId'] as string)];
    expect(v['semanticDigest']).toBe(w['semanticDigest']);
  });

  it('takes the evidence about groups with its source, and verifies both', async () => {
    const g = await groupRun();
    const r = printed(await classify(options(g.at, { request: g.request, groups: g.groups, output: 'run' })));
    expect(r).toMatchObject({ outcome: 'VALIDATED', groupEvidence: true });
    const run = r['runId'] as string;
    rmSync(g.groups.fixture, { recursive: true });
    const m = await manifestOf(g.at.workspace, run);
    expect(m.semantic.inputs.map((i) => i.role)).toEqual(['domains', 'group-adapter-output', 'group-evidence', 'group-evidence-manifest', 'request', 'snapshot']);
    expect(brief(await verified(g.at.workspace, run))).toEqual(['VERIFIED', 'VALIDATED', [], []]);

    // Without its source, the evidence is only what somebody wrote into the store.
    const orphan = await altered(g.at.workspace, run, (x) => void (x.semantic.inputs = x.semantic.inputs.filter((i) => i.role !== 'group-evidence-manifest')));
    expect(brief(await verified(g.at.workspace, orphan))).toEqual(['FAILED', 'UNKNOWN', ['group-evidence'], []]);
    // A source whose bundle is another one.
    const swapped = await altered(g.at.workspace, run, async (x) => {
      const i = x.semantic.inputs.find((e) => e.role === 'group-evidence-manifest');
      if (i === undefined) throw new Error('no manifest');
      const source = (await objectOf(g.at.workspace, i.ref as CanonicalRef)) as Json & { configuration: Json };
      i.ref = await put(g.at.workspace, { ...source, configuration: { ...source.configuration, semanticConfigDigest: 'c'.repeat(64) } });
    });
    expect(brief(await verified(g.at.workspace, swapped))).toEqual(['FAILED', 'UNKNOWN', ['group-evidence'], []]);
  });

  it('does not take evidence about groups that it cannot reproduce, or that is about something else', async () => {
    const g = await groupRun();
    const ws = g.at.workspace;
    const publish = async (over: Json = {}): Promise<string> => printed(await classify(options(g.at, { request: g.request, groups: g.groups, output: 'run', ...over })))['runId'] as string;
    const run = await publish();
    const source = (m: Loose): { ref: unknown } => m.semantic.inputs.find((i) => i.role === 'group-evidence-manifest') as { ref: unknown };
    const { ref } = source(structuredClone(await manifestOf(ws, run)));
    const manifest = (await objectOf(ws, ref as CanonicalRef)) as Json;

    // Made by a version this build has not: nothing can be said of it, and that is no pass.
    const later = await altered(ws, run, async (m) => void (source(m).ref = await put(ws, { ...manifest, schema: String(manifest['schema']).replace(/v[\d.]+$/u, 'v9.9') })));
    expect(brief(await verified(ws, later))).toEqual(['INCONCLUSIVE', 'UNKNOWN', [], ['group-evidence']]);

    // A request without groups, next to a source of groups.
    const without = printed(await classify(options(g.at, { request: g.request, output: 'run' })))['runId'] as string;
    const added = await altered(ws, without, (m) => void (m.semantic.inputs = [...m.semantic.inputs, { role: 'group-evidence-manifest', ref }].sort((a, b) => (a.role < b.role ? -1 : 1))));
    expect(brief(await verified(ws, added))).toEqual(['FAILED', 'UNKNOWN', ['group-evidence'], []]);

    // The same evidence, read by another ingest run than the one the classification rests on.
    const again = await inStore(ws, async (store) => {
      const r = await store.readRun(g.at.run);
      if (!r.ok) throw new Error(r.error.message);
      const m = structuredClone(r.value.manifest) as unknown as { execution: Json };
      m.execution['startedAt'] = '2020-01-01T00:00:00.000Z';
      const p = await store.publishRun(m as never);
      if (!p.ok) throw new Error(p.error.message);
      return p.value.runId;
    });
    expect(again).not.toBe(g.at.run);
    const moved = await altered(ws, run, (m) => void (m.provenance.dependsOnRuns = [{ role: 'ingest-run', runId: again }]));
    expect(brief(await verified(ws, moved))).toEqual(['FAILED', 'UNKNOWN', ['group-evidence'], []]);
  });
});

describe('a run that says something else', () => {
  it('is FAILED, whatever part of it was changed, and has no outcome', async () => {
    const at = await worldRun({});
    const ws = at.workspace;
    const run = printed(await classify(options(at, { output: 'run' })))['runId'] as string;
    const other = printed(await classify(options(at, { output: 'run', domains: saved('domains.json', [{ key: 'aws:MultiFactorAuthPresent', valued: 'single', absent: true, empty: false, values: [], assumptionId: 'mfa' }]) })))['runId'] as string;
    const second = ClassificationRunManifest.parse(await objectOf(ws, (await manifestOf(ws, other)).semantic.outputs[0]?.ref as CanonicalRef));
    const failed = async (id: string): Promise<unknown> => {
      const v = await verified(ws, id);
      expect([v['verificationStatus'], v['outcome']]).toEqual(['FAILED', 'UNKNOWN']);
      return v['failed'];
    };
    expect(await failed(await altered(ws, run, (m) => void (m.semantic['outcome'] = 'REJECTED')))).toEqual(['envelope']);
    expect(await failed(await altered(ws, run, (m) => void m.semantic.inputs.pop()))).toEqual(['envelope']);
    expect(await failed(await altered(ws, run, (m) => void (m.semantic['profile'] = { state: 'not-used', reason: 'none' })))).toEqual(['envelope']);
    expect(await failed(await altered(ws, run, (m) => void (m.semantic.dependsOn = [{ role: 'ingest-run', semanticDigest: 'c'.repeat(64) }])))).toEqual(['ingest-run']);
    expect(await failed(await withClassification(ws, run, (c) => ({ ...c, outcome: 'REJECTED' })))).toEqual(['envelope', 'outcome']);
    expect(await failed(await withClassification(ws, run, (c) => ({ ...c, uncertainty: second.verification })))).toEqual(['uncertainty-report']);
    expect(await failed(await withClassification(ws, run, (c) => ({ ...c, verification: second.verification })))).toEqual(['verification-record']);
    expect(await failed(await withClassification(ws, run, (c) => ({ ...c, classification: second.classification })))).toEqual(expect.arrayContaining(['classification', 'verification-record', 'outcome']));
  });

  it('about another snapshot does not rest on the ingest run it names', async () => {
    const [a, b] = [await worldRun({}), await worldRun({ principals: [{ arn: CALLER, type: 'role', trust: doc(trusts()), inline: { ask: doc(allow(), deny()) }, boundary: null }, { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null }] })];
    const run = printed(await classify(options(a, { output: 'run' })))['runId'] as string;
    // Both ingest runs in one store; the envelope is moved to the second one.
    cpSync(b.workspace, a.workspace, { recursive: true });
    const from = await inStore(a.workspace, async (s) => {
      const r = await s.readRun(b.run);
      if (!r.ok) throw new Error(r.error.message);
      return r.value.manifest.semanticDigest;
    });
    const moved = await altered(a.workspace, run, (m) => {
      m.semantic.dependsOn = [{ role: 'ingest-run', semanticDigest: from }];
      m.provenance.dependsOnRuns = [{ role: 'ingest-run', runId: b.run }];
    });
    // The two worlds have the same configuration, so nothing but the snapshot tells them apart.
    expect(brief(await verified(a.workspace, moved))).toEqual(['FAILED', 'UNKNOWN', ['ingest-run'], []]);
  });
});

describe('an evaluator that does not answer', () => {
  it('leaves the verification INCONCLUSIVE: a difference then shows no alteration', async () => {
    const at = await worldRun({});
    const run = printed(await classify(options(at, { output: 'run' })))['runId'] as string;
    const silent = (deadlineMs: number): Evaluator => {
      const real = workerFactory(deadlineMs);
      return { evaluate: async (call) => ({ ...(await real.evaluate(call)), observation: { kind: 'evaluator-error', code: 'worker-crash', message: 'no answer' } as never }), dispose: () => real.dispose() };
    };
    const v = printed(await verifyRun({ workspace: at.workspace, run, evaluatorFactory: silent }));
    expect(brief(v)).toEqual(['INCONCLUSIVE', 'UNKNOWN', [], ['classification', 'verification-record', 'uncertainty-report', 'outcome']]);
    // An alteration that needs no evaluator is still one.
    const changed = await altered(at.workspace, run, (m) => void (m.semantic['outcome'] = 'REJECTED'));
    expect(printed(await verifyRun({ workspace: at.workspace, run: changed, evaluatorFactory: silent }))).toMatchObject({ verificationStatus: 'FAILED', outcome: 'UNKNOWN', failed: ['envelope'] });
  });
});

describe('what this build cannot judge', () => {
  it('is refused with the reason, and no run is published', async () => {
    const at = await worldRun({});
    const ws = at.workspace;
    const run = printed(await classify(options(at, { output: 'run' })))['runId'] as string;
    const codes = async (id: string, classificationBuild?: BuildIdentity): Promise<unknown> => {
      const before = runs(ws);
      const r = await verifyRun({ workspace: ws, run: id, evaluatorFactory: workerFactory, ...(classificationBuild === undefined ? {} : { classificationBuild }) });
      expect(runs(ws)).toEqual(before);
      return r.kind === 'input-error' ? r.issues.map((i) => (i as { code: string }).code) : r.kind;
    };
    const c = ClassificationRunManifest.parse(await objectOf(ws, (await manifestOf(ws, run)).semantic.outputs[0]?.ref as CanonicalRef));
    expect(await codes(run, { ...c.build, distributionSha256: 'c'.repeat(64) })).toEqual(['other-build']);
    expect(await codes(await withClassification(ws, run, (x) => ({ ...x, profile: { ...x.profile, digest: 'c'.repeat(64) } })))).toEqual(['other-profile']);
    const configuration = await put(ws, { schema: 'another' });
    expect(await codes(await altered(ws, run, (m) => void Object.assign(m.semantic, { configuration, semanticConfigDigest: configuration.sha256 })))).toEqual(['other-configuration']);
    expect(await codes(await altered(ws, run, (m) => void (m.semantic['semanticConfigDigest'] = 'c'.repeat(64))))).toEqual(['other-configuration']);
    expect(await codes(await altered(ws, run, (m) => void (m.semantic['versions'] = [{ name: 'product', value: '99.0.0' }, { name: 'audited-by', value: 'somebody' }])))).toEqual(['other-versions']);
    expect(await codes(at.run)).toEqual(['wrong-run-kind']);
    const v = await verified(ws, run);
    expect(await codes(v['runId'] as string)).toEqual(['wrong-run-kind']);
    expect(await codes(await altered(ws, run, (m) => void (m.provenance.dependsOnRuns = [])))).toEqual(['no-ingest-run']);
  });

  it('an object that is missing or changed is a failure of the store', async () => {
    const at = await worldRun({});
    const run = printed(await classify(options(at, { output: 'run' })))['runId'] as string;
    const c = ClassificationRunManifest.parse(await objectOf(at.workspace, (await manifestOf(at.workspace, run)).semantic.outputs[0]?.ref as CanonicalRef));
    const file = path.join(at.workspace, 'objects', 'canonical', 'sha256', c.classification.sha256.slice(0, 2), c.classification.sha256);
    rmSync(file);
    expect((await cli(['verify', '--workspace', at.workspace, '--run', run])).code).toBe(EXIT_IOERR);
  });
});

describe('the contract of the envelope', () => {
  it('has each role once and in order, and an outcome of its own command', async () => {
    const at = await worldRun({});
    const m = await manifestOf(at.workspace, printed(await classify(options(at, { output: 'run' })))['runId'] as string);
    const ok = (semantic: Json): boolean => AnalysisRunManifest.safeParse({ ...m, semantic: { ...m.semantic, ...semantic } }).success;
    expect(ok({})).toBe(true);
    expect(ok({ inputs: [...m.semantic.inputs].reverse() })).toBe(false);
    expect(ok({ inputs: [m.semantic.inputs[0], m.semantic.inputs[0]] })).toBe(false);
    expect(ok({ outcome: 'VERIFIED' })).toBe(false);
    expect(ok({ command: 'verify-classification' })).toBe(false);
    expect(ok({ command: 'verify-classification', outcome: 'FAILED' })).toBe(true);
    expect(ok({ profile: undefined })).toBe(false);
    expect(AnalysisRunManifest.safeParse({ ...m, schema: ANALYSIS_RUN_SCHEMA.replace('v0.1', 'v0.2') }).success).toBe(false);
  });

  it('a check follows from its parts', async () => {
    const at = await worldRun({});
    const v = await verified(at.workspace, printed(await classify(options(at, { output: 'run' })))['runId'] as string);
    const r = ClassificationCheck.parse(await objectOf(at.workspace, (await manifestOf(at.workspace, v['runId'] as string)).semantic.outputs[0]?.ref as CanonicalRef));
    const ok = (x: Partial<ClassificationCheck>): boolean => ClassificationCheck.safeParse({ ...r, ...x }).success;
    const one = (status: 'fail' | 'inconclusive'): ClassificationCheck['checks'] => r.checks.map((c, i) => (i === 3 ? { ...c, status } : c));
    expect(ok({})).toBe(true);
    expect(ok({ checks: one('fail') })).toBe(false);
    expect(ok({ checks: one('fail'), verificationStatus: 'FAILED' })).toBe(false);
    expect(ok({ checks: one('fail'), verificationStatus: 'FAILED', outcome: 'UNKNOWN' })).toBe(true);
    expect(ok({ checks: one('inconclusive'), verificationStatus: 'INCONCLUSIVE', outcome: 'UNKNOWN' })).toBe(true);
    expect(ok({ verificationStatus: 'FAILED', outcome: 'UNKNOWN' })).toBe(false);
    expect(ok({ checks: [...r.checks].reverse() })).toBe(false);
  });
});

describe('the command line', () => {
  it('tells a failed verification from a completed one, a refusal and a defect', async () => {
    const at = await worldRun({});
    const run = printed(await classify(options(at, { output: 'run' })))['runId'] as string;
    // The compiled program: its evaluator, its build identity and its exit code.
    const verify = (id: string): { code: number | null; out: string; err: string } => {
      const r = spawnSync(process.execPath, [path.join(ROOT, 'dist', 'application', 'main.js'), 'verify', '--workspace', at.workspace, '--run', id], { encoding: 'utf8', timeout: 60_000 });
      return { code: r.status, out: r.stdout, err: r.stderr };
    };
    const good = verify(run);
    expect([good.code, (JSON.parse(good.out) as Json)['verificationStatus'], good.err]).toEqual([EXIT_OK, 'VERIFIED', '']);
    const bad = verify(await altered(at.workspace, run, (m) => void (m.semantic['outcome'] = 'REJECTED')));
    expect([bad.code, (JSON.parse(bad.out) as Json)['verificationStatus'], bad.err]).toEqual([EXIT_VERIFICATION_FAILED, 'FAILED', '']);
    expect(verify(at.run).code).toBe(EXIT_DATAERR);
    expect(verify('a'.repeat(64)).code).toBe(EXIT_IOERR);
    expect([EXIT_INTERNAL, EXIT_VERIFICATION_FAILED]).toEqual([70, 76]);
  });

  it('does not repeat an argument or an unforeseen message', async () => {
    const r = await cli(['classify', '--workspace', 'my-secret-value']);
    expect(r.code).toBe(EXIT_USAGE);
    expect(r.err).toContain('for classify');
    expect(r.err).not.toContain('my-secret-value');
    expect((await cli(['my-secret-value'])).err).not.toContain('my-secret-value');
    const err: string[] = [];
    const code = await runCli(['--version'], { out: () => { throw new Error('my-secret-value'); }, error: (l) => err.push(l) });
    expect([code, (JSON.parse(err.join('\n')) as Json)['result']]).toEqual([EXIT_INTERNAL, 'internal-failure']);
    expect(err.join('\n')).not.toMatch(/my-secret-value|at .*\.ts/u);
  });

  it('a store that cannot be written is a store error, and nothing is published', async () => {
    const at = await worldRun({});
    // A file where a directory of the store has to be.
    const run = printed(await classify(options(at, { output: 'run' })))['runId'] as string;
    const before = runs(at.workspace);
    rmSync(path.join(at.workspace, 'tmp'), { recursive: true });
    writeFileSync(path.join(at.workspace, 'tmp'), '');
    const r = await cli(['verify', '--workspace', at.workspace, '--run', run]);
    expect([r.code, (JSON.parse(r.err) as Json)['result']]).toEqual([EXIT_IOERR, 'store-error']);
    expect(runs(at.workspace)).toEqual(before);
  });

  it('classify writes only when it publishes', async () => {
    const at = await worldRun({});
    const before = tree(at.workspace);
    printed(await classify(options(at)));
    expect(tree(at.workspace)).toBe(before);
    const inside = path.join(ROOT, 'not-a-workspace');
    expect(await classify({ ...options(at, { output: 'run' }), workspace: inside })).toMatchObject({ kind: 'input-error', stage: 'workspace' });
    expect(existsSync(inside)).toBe(false);
  });

  it('verifies without the engine', async () => {
    for (const entries of [['application/verify-run.js'], CLASSIFICATION_VERIFY_TCB_ENTRY_MODULES]) expect((await trustedModules(ROOT, entries))?.filter((m) => m.startsWith('validation/'))).toEqual([]);
  });
});
