// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Condition runs: the semantic profile in an execution manifest, every
 * digest that depends on it, the check of a stored run, runs whose parts were
 * replaced and sealed again, older profiles, and the older manifest schemas,
 * whose runs keep their ids. Synthetic runs in temporary stores.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { checkConditionRun, conditionRunVersions, runConditions, type ConditionRunRequest, type PublishedConditionRun } from '../../src/application/condition-run.js';
import { checkRunIntegrity } from '../../src/application/integrity.js';
import { publishOverlayAncestry } from '../../src/application/overlay-ancestry.js';
import { readPathRun } from '../../src/application/path-common.js';
import { AnyRunManifest, ENVIRONMENT_DERIVATION_SCHEMA, M1_OVERLAY_ADAPTER_SCHEMA, PathRunManifest, RunManifest, type CanonicalRef, type ConditionRunManifest, type StateOverlay, type VariableEnvironment } from '../../src/domain/index.js';
import { applyWriteSet, assessStateFreshness, serializeVariableEnvironment } from '../../src/evidence/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import type { ArtifactStore } from '../../src/ports/index.js';
import { DEFAULT_ATOM_LIMITS, DEFAULT_PARTITION_LIMITS, bindConditionResult, fragmentProfile, fragmentProfileDigest } from '../../src/validation/index.js';
import { D, U, V, after, created, fact, finite, got, opening, req, val, type EnvWorld } from '../evidence/environment-world.js';
import { policyDoc } from '../evidence/freshness-world.js';
import { POLICY } from '../evidence/m1-adapter-world.js';
import { answering, enc, publishSeeds, put, slot, withStore, writeSet, type Seeds } from './ancestry-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 180_000 });
const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-condition-run-'));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

const K = fact('k');
const N = fact('n');
const allow = (condition: unknown) => ({ Statement: [{ Effect: 'Allow', Condition: condition }] });
const PROFILE = fragmentProfile();
const PROFILE_DIGEST = fragmentProfileDigest(PROFILE);

let seeds: Seeds;
let env: VariableEnvironment;
let derivation: CanonicalRef;
let base: Omit<ConditionRunRequest, 'store'>;
let first: PublishedConditionRun;

const using = <T>(use: (s: ArtifactStore) => Promise<T>): Promise<T> => withStore(seeds.ws, use);
const store = (value: unknown): Promise<CanonicalRef> =>
  using(async (s) => {
    const r = await s.putCanonical(value);
    if (!r.ok) throw new Error(r.error.message);
    return r.value;
  });
const run = (over: Partial<ConditionRunRequest> = {}) => using((s) => runConditions({ store: s, ...base, ...over }));
const published = async (over: Partial<ConditionRunRequest> = {}): Promise<PublishedConditionRun> => {
  const r = await run(over);
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
};
const check = (id: string, expected?: string) => using((s) => checkConditionRun(s, id, expected));
/** Status and first issue code of a refusal; the status of a success. */
const brief = (r: Awaited<ReturnType<typeof check>> | Awaited<ReturnType<typeof run>>): string => (r.ok ? ('status' in r.value ? r.value.status : 'published') : `${r.status}/${r.issues[0]?.code ?? ''}`);
const manifestOf = (id: string): Promise<ConditionRunManifest> =>
  using(async (s) => {
    const r = await s.readRun(id);
    if (!r.ok || r.value.manifest.schema !== 'stratovigil.condition-run-manifest/v0.1') throw new Error('not a condition run');
    return r.value.manifest;
  });
const documentOf = (ref: CanonicalRef): Promise<Record<string, unknown>> =>
  using(async (s) => {
    const r = await s.read(ref);
    if (!r.ok) throw new Error(r.error.message);
    return JSON.parse(new TextDecoder().decode(r.value)) as Record<string, unknown>;
  });
const digest = (v: unknown): string => {
  const d = canonicalDigest(v);
  if (!d.ok) throw new Error(d.error);
  return d.value;
};
/** A changed semantic part, sealed again and published: every digest of the manifest is right. */
const resealed = async (change: (semantic: ConditionRunManifest['semantic']) => ConditionRunManifest['semantic'], id = first.runId): Promise<string> => {
  const m = await manifestOf(id);
  const semantic = change(m.semantic);
  const r = await using((s) => s.publishRun({ ...m, semantic, semanticDigest: digest(semantic) }));
  if (!r.ok) throw new Error(r.error.message);
  return r.value.runId;
};
const withOutput = (i: 0 | 1 | 2, ref: CanonicalRef) => (s: ConditionRunManifest['semantic']): ConditionRunManifest['semantic'] => {
  const outputs = structuredClone(s.outputs);
  outputs[i].ref = ref;
  return { ...s, outputs };
};
const withConfiguration = (ref: CanonicalRef) => (s: ConditionRunManifest['semantic']): ConditionRunManifest['semantic'] => ({ ...s, configuration: ref, semanticConfigDigest: ref.sha256 });

beforeAll(async () => {
  seeds = await publishSeeds(path.join(scratch, 'ws'), path.join(scratch, 'fixture'), 'app', { 'p/a.json': POLICY });
  const o0 = seeds.m1.overlay;
  const doc = writeSet(o0, o0.overlayDigest, 'ws-1', [put(slot(o0, 'n1'), 'n1')]);
  const applied = applyWriteSet(o0, doc);
  if (!applied.ok) throw new Error('write set');
  const o1: StateOverlay = applied.value;
  const ancestry = await using((s) => publishOverlayAncestry({ store: s, seed: { contract: M1_OVERLAY_ADAPTER_SCHEMA, output: seeds.m1, runId: seeds.runId }, writeSets: [doc] }));
  if (!ancestry.ok) throw new Error(JSON.stringify(ancestry.issues));
  const freshness = policyDoc({ defaultMaxAgeSeconds: 365 * 86_400 });
  const a = assessStateFreshness(seeds.m1.state, freshness);
  if (!a.ok) throw new Error('assessment');
  const w: EnvWorld = { state: seeds.m1.state, o0, o1, assessment: a.value, support: { state: seeds.m1.state, overlays: [o0, o1], assessment: a.value } };
  env = after(w, created(w), opening(o0, 'r1', [D(K, val('v')), V(N, finite([val(1), val(9)]))]));
  env = after(w, env, opening(o1, 'r2', [D(K, val('other')), U(N)]));
  const environmentRef = await store(JSON.parse(new TextDecoder().decode(got(serializeVariableEnvironment(env)))));
  derivation = await store({
    schema: ENVIRONMENT_DERIVATION_SCHEMA,
    environment: { ref: environmentRef, environmentDigest: env.environmentDigest },
    parent: null,
    overlays: { ancestry: ancestry.value.ref, finalOverlay: await store(ancestry.value.finalOverlay) },
    policy: await store(freshness),
  });
  base = {
    derivation,
    policies: [await store(allow({ StringEquals: { k: 'v' } })), await store(allow({ NumericLessThan: { N: '5' } }))],
    request: req(env, 1),
    keys: [{ key: 'N', valued: 'single', subject: N }, { key: 'k', valued: 'single', subject: K }],
  };
  first = await published();
});

describe('a condition run', () => {
  it('names the profile in the semantic part, the configuration, the outputs and the binding', async () => {
    const { semantic, semanticDigest } = await manifestOf(first.runId);
    expect(first).toMatchObject({ profileDigest: PROFILE_DIGEST, semanticDigest, outcome: 'complete' });
    expect(semantic.profile).toEqual({ schema: 'stratovigil.fragment-profile/v0.2', digest: PROFILE_DIGEST });
    expect(semantic.outputs[0].ref.sha256).toBe(PROFILE_DIGEST);
    expect(await documentOf(semantic.outputs[0].ref)).toEqual(PROFILE);
    const config = await documentOf(semantic.configuration);
    expect(config).toMatchObject({ profile: PROFILE, profileDigest: PROFILE_DIGEST, request: base.request, allowUnavailableDocuments: false });
    expect(config['keys']).toEqual([{ key: 'k', valued: 'single', subject: K }, { key: 'n', valued: 'single', subject: N }]);
    expect(semantic.semanticConfigDigest).toBe(semantic.configuration.sha256);
    expect(await documentOf(semantic.outputs[2].ref)).toMatchObject({ kind: 'environment-partition', resultDigest: semantic.outputs[1].ref.sha256, environmentDigest: first.partition.bindingDigest, profile: semantic.profile });
    expect(first.partition.residuals.map((r) => r[0]?.applicability)).toEqual(['applies', 'depends']);
    expect(first.partition.binding).toMatchObject({ environmentDigest: env.environmentDigest, history: null });
  });

  it('is verified by computing it again, and has the same semantic digest each time', async () => {
    expect(await check(first.runId)).toEqual({ ok: true, value: { status: 'verified', runId: first.runId, semanticDigest: first.semanticDigest, profileDigest: PROFILE_DIGEST, outcome: 'complete' } });
    expect((await published({ keys: [...base.keys].reverse() })).semanticDigest).toBe(first.semanticDigest);
  });

  it('changes its semantic digest with a budget, the request, a policy and the key map', async () => {
    const others = await Promise.all([
      published({ limits: { atoms: { ...DEFAULT_ATOM_LIMITS, maxAtoms: 1023 }, partitions: DEFAULT_PARTITION_LIMITS } }),
      published({ limits: { atoms: DEFAULT_ATOM_LIMITS, partitions: { ...DEFAULT_PARTITION_LIMITS, maxKeys: 63 } } }),
      published({ request: req(env, 2) }),
      published({ policies: base.policies.slice(0, 1) }),
      published({ keys: base.keys.slice(0, 1) }),
      published({ allowUnavailableDocuments: true }),
    ]);
    expect(new Set([first, ...others].map((r) => r.semanticDigest)).size).toBe(7);
    expect(new Set([first, ...others].map((r) => r.profileDigest)).size).toBe(3);
    // Limits a caller set are part of a current profile: each is computed again under its own.
    for (const r of others) expect(brief(await check(r.runId))).toBe('verified');
    // The second request reads the post-overlay and other values.
    expect(others[2].partition.residuals.map((r) => r[0]?.applicability)).toEqual(['does-not-apply', 'depends']);
    expect(others[2].partition.binding.overlayDigest).not.toBe(first.partition.binding.overlayDigest);
  });

  it('is incomplete, and no failure, when a condition is not supported or a budget is reached', async () => {
    const r = await published({ policies: [await store(allow({ StringEqualsIgnoreCase: { k: 'v' } }))] });
    expect([r.outcome, brief(await check(r.runId))]).toEqual(['incomplete', 'verified']);
    // A block without keys leaves nothing to partition: only the residual says that it was not read.
    const e = await published({ policies: [await store(allow({ StringEquals: {} }))] });
    expect([e.partition.partition.completeness, e.outcome, brief(await check(e.runId))]).toEqual(['complete', 'incomplete', 'verified']);
    const b = await published({ limits: { atoms: DEFAULT_ATOM_LIMITS, partitions: { ...DEFAULT_PARTITION_LIMITS, maxRegionsPerKey: 1 } } });
    expect([b.outcome, brief(await check(b.runId))]).toEqual(['incomplete', 'verified']);
  });

  it('is refused without a publication when an input does not hold', async () => {
    const before = await using((s) => s.listRuns());
    const missing: CanonicalRef = { kind: 'canonical', sha256: 'f'.repeat(64), size: 3 };
    expect(brief(await run({ derivation: missing }))).toBe('insufficient-evidence/derivation');
    expect(brief(await run({ policies: [missing] }))).toBe('insufficient-evidence/policy');
    expect(brief(await run({ policies: [{ ...missing, size: 2 ** 40 }] }))).toBe('bounds/limit');
    expect(brief(await run({ policies: [await store({ no: 'statement' })] }))).toBe('inconsistent/partition');
    expect(brief(await run({ request: 'none' }))).toBe('inconsistent/partition');
    expect(brief(await run({ request: '' }))).toBe('inconsistent/invalid-request');
    expect(brief(await run({ policies: [{ kind: 'raw', sha256: missing.sha256, size: 3 } as unknown as CanonicalRef] }))).toBe('inconsistent/invalid-request');
    expect(brief(await run({ policies: Array.from({ length: 65 }, () => missing) }))).toBe('bounds/limit');
    expect(brief(await run({ keys: Array.from({ length: 65 }, (_, i) => ({ key: `k${String(i)}`, valued: 'multi' as const })) }))).toBe('bounds/limit');
    expect(await using((s) => s.listRuns())).toEqual(before);
  });
});

describe('the check of a stored run', () => {
  it('accepts only the profile the caller expects, and says so apart from everything else', async () => {
    expect(brief(await check(first.runId, PROFILE_DIGEST))).toBe('verified');
    expect(brief(await check(first.runId, 'a'.repeat(64)))).toBe('profile-mismatch/expected-profile');
    const other = await published({ limits: { atoms: { ...DEFAULT_ATOM_LIMITS, maxAtoms: 1023 }, partitions: DEFAULT_PARTITION_LIMITS } });
    expect(brief(await check(other.runId, PROFILE_DIGEST))).toBe('profile-mismatch/expected-profile');
  });

  it('finds a replaced profile, configuration, result or binding, sealed again', async () => {
    const { semantic } = await manifestOf(first.runId);
    const other = await manifestOf((await published({ limits: { atoms: { ...DEFAULT_ATOM_LIMITS, maxAtoms: 1023 }, partitions: DEFAULT_PARTITION_LIMITS } })).runId);
    const config = await documentOf(semantic.configuration);
    const result = await documentOf(semantic.outputs[1].ref);
    const o = other.semantic;
    const at = async (change: Parameters<typeof resealed>[0]): Promise<string> => brief(await check(await resealed(change)));
    expect(await at(withOutput(0, o.outputs[0].ref))).toBe('inconsistent/profile');
    expect(await at((s) => ({ ...s, profile: o.profile }))).toBe('inconsistent/profile');
    expect(await at((s) => ({ ...s, profile: { ...s.profile, schema: 'stratovigil.fragment-profile/v0.1' } }))).toBe('inconsistent/profile');
    expect(await at(withOutput(0, await store({ schema: 'stratovigil.fragment-profile/v0.9' })))).toBe('unsupported/profile');
    expect(await at(withConfiguration(o.configuration))).toBe('inconsistent/configuration');
    expect(await at(withConfiguration(await store({ ...config, profileDigest: o.profile.digest })))).toBe('inconsistent/configuration');
    expect(await at(withConfiguration(await store({ ...config, profile: await documentOf(o.outputs[0].ref) })))).toBe('inconsistent/configuration');
    expect(await at(withConfiguration(await store({ ...config, extra: 1 })))).toBe('inconsistent/configuration');
    expect(await at((s) => ({ ...s, semanticConfigDigest: o.semanticConfigDigest }))).toBe('inconsistent/configuration');
    expect(await at((s) => ({ ...s, versions: s.versions.slice(1) }))).toBe('inconsistent/configuration');
    expect(await at(withOutput(1, o.outputs[1].ref))).toBe('inconsistent/result');
    expect(await at(withOutput(1, await store({ ...result, extra: 1 })))).toBe('inconsistent/result');
    expect(await at(withOutput(2, o.outputs[2].ref))).toBe('inconsistent/binding');
    expect(await at(withOutput(2, await store({ schema: 'stratovigil.condition-result-binding/v0.9' })))).toBe('unsupported/binding');
  });

  it('finds a result, an outcome, a request or an input that computing again does not give', async () => {
    const { semantic } = await manifestOf(first.runId);
    const result = await documentOf(semantic.outputs[1].ref);
    const partition = result['partition'] as Record<string, unknown>;
    // A forged result with a binding made for it: every digest agrees.
    const forged = { ...result, partition: { ...partition, residuals: [] } };
    const record = bindConditionResult(first.partition.bindingDigest, 'environment-partition', { profile: PROFILE, result: forged, environment: partition['binding'] });
    if (!record.ok) throw new Error(record.of);
    const [forgedRef, recordRef] = [await store(forged), await store(record.record)];
    expect(brief(await check(await resealed((s) => withOutput(2, recordRef)(withOutput(1, forgedRef)(s)))))).toBe('inconsistent/not-reproduced');
    const renamed = await store({ ...record.record, resultDigest: semantic.outputs[1].ref.sha256, resultId: 'another' });
    expect(brief(await check(await resealed(withOutput(2, renamed))))).toBe('inconsistent/not-reproduced');
    expect(brief(await check(await resealed((s) => ({ ...s, outcome: 'incomplete' }))))).toBe('inconsistent/not-reproduced');
    expect(brief(await check(await resealed((s) => ({ ...s, inputs: [s.inputs[0]] }))))).toBe('inconsistent/not-reproduced');
    const config = await documentOf(semantic.configuration);
    expect(brief(await check(await resealed(withConfiguration(await store({ ...config, request: req(env, 2) })))))).toBe('inconsistent/not-reproduced');
  });

  it('keeps a run of an older profile, or of other versions, intact and not current', async () => {
    const { semantic } = await manifestOf(first.runId);
    const config = await documentOf(semantic.configuration);
    const versions = conditionRunVersions().map((v) => (v.name === 'product' ? { ...v, value: 'stratovigil@0.0.1' } : v));
    const configured = await store({ ...config, versions });
    expect(brief(await check(await resealed((s) => ({ ...withConfiguration(configured)(s), versions }))))).toBe('intact-not-current');

    const { budgets, ...rest } = PROFILE;
    expect(budgets.setSize).toBe(256);
    const old = { ...rest, schema: 'stratovigil.fragment-profile/v0.1', versions: { atoms: '0.1.0', algebra: '0.1.0', partitions: '0.1.0' } };
    const oldRef = await store(old);
    const result = structuredClone(await documentOf(semantic.outputs[1].ref)) as { partition: { binding: Record<string, unknown> } };
    result.partition.binding['profileDigest'] = oldRef.sha256;
    const record = bindConditionResult('old', 'environment-partition', { profile: old, result, environment: result.partition.binding });
    if (!record.ok) throw new Error(record.of);
    const [resultRef, recordRef, configRef] = [await store(result), await store(record.record), await store({ ...config, profile: old, profileDigest: oldRef.sha256 })];
    const id = await resealed((s) => ({ ...withOutput(0, oldRef)(withOutput(1, resultRef)(withOutput(2, recordRef)(withConfiguration(configRef)(s)))), profile: { schema: 'stratovigil.fragment-profile/v0.1', digest: oldRef.sha256 } }));
    expect(await check(id)).toMatchObject({ ok: true, value: { status: 'intact-not-current', profileDigest: oldRef.sha256 } });
    expect(brief(await check(id, PROFILE_DIGEST))).toBe('profile-mismatch/expected-profile');
  });

  it('does not trust the store for bytes or for the manifest', async () => {
    const m = await manifestOf(first.runId);
    const lying = (answer: Partial<ArtifactStore>) => using((s) => checkConditionRun({ ...answering(s), ...answer }, first.runId).then(brief));
    expect(await using((s) => checkConditionRun(answering(s, new Map([[m.semantic.outputs[1].ref.sha256, enc('{}')]])), first.runId).then(brief))).toBe('inconsistent/result');
    // A policy that is well formed and is not the one named.
    const swapped = new Map([[base.policies[0]?.sha256 ?? '', enc(JSON.stringify(allow({ StringEquals: { k: 'w' } })))]]);
    expect(brief(await using((s) => runConditions({ store: answering(s, swapped), ...base })))).toBe('inconsistent/policy');
    expect(await lying({ readRun: (runId) => Promise.resolve({ ok: true, value: { runId, manifest: { ...m, execution: { ...m.execution, node: 'x' } } } }) })).toBe('inconsistent/manifest');
    const wrong = { ...m, semanticDigest: 'a'.repeat(64) };
    expect(await using((s) => checkConditionRun({ ...answering(s), readRun: (runId) => Promise.resolve({ ok: true, value: { runId, manifest: wrong } }) }, digest(wrong)).then(brief))).toBe('inconsistent/manifest');
    expect(brief(await check('a'.repeat(64)))).toBe('insufficient-evidence/store');
  });
});

describe('the other manifests', () => {
  it('keep their contracts: neither takes a profile, and an ingest run keeps its id beside a condition run', async () => {
    const ingest = await using((s) => s.readRun(seeds.runId));
    if (!ingest.ok) throw new Error(ingest.error.message);
    const m = ingest.value.manifest;
    expect(digest(m)).toBe(seeds.runId);
    expect(digest(AnyRunManifest.parse(m))).toBe(seeds.runId);
    const profile = { schema: PROFILE.schema, digest: PROFILE_DIGEST };
    expect(RunManifest.safeParse(m).success).toBe(true);
    expect(RunManifest.safeParse({ ...m, semantic: { ...m.semantic, profile } }).success).toBe(false);
    expect(Object.keys(PathRunManifest.shape.semantic.shape)).not.toContain('profile');
    expect(AnyRunManifest.safeParse({ ...(await manifestOf(first.runId)), schema: 'stratovigil.condition-run-manifest/v0.9' }).success).toBe(false);
  });

  it('are not read as condition runs, nor the reverse', async () => {
    expect(brief(await check(seeds.runId))).toBe('unsupported/run-kind');
    const m = await manifestOf(first.runId);
    expect(await using((s) => checkRunIntegrity(s, m))).toMatchObject({ ok: false, issues: [{ code: 'not-an-ingest-run' }] });
    await expect(using((s) => readPathRun(s, first.runId, 'validate'))).rejects.toMatchObject({ issues: [{ code: 'wrong-run-kind' }] });
  });
});
