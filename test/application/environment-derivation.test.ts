// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Derivation of variable environments: the manifest as trust anchor, the
 * overlay history through the ancestry verifier, the assessment recomputed
 * from a named policy, replay of the stored environment, overlay points,
 * parents as prefixes, siblings, unresolved information, and the negative
 * cases: substituted parents, overlays outside the history, variables of
 * another history, request-instance reuse, rebound choices, manipulated
 * declarations, recomputed digests, missing material, unsupported versions
 * and bounds. Synthetic runs only, published by `ingest` into temporary
 * stores; nothing models IAM, an operation or an effect.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { verifyEnvironmentDerivation, type EnvironmentDerivationResult } from '../../src/application/environment-derivation.js';
import { publishOverlayAncestry, type OverlayAncestryPublication } from '../../src/application/overlay-ancestry.js';
import {
  ENVIRONMENT_DERIVATION_LIMITS,
  ENVIRONMENT_DERIVATION_SCHEMA,
  GROUP_OVERLAY_ADAPTER_SCHEMA,
  M1_OVERLAY_ADAPTER_SCHEMA,
  VARIABLE_ENVIRONMENT_CONTRACT_VERSION,
  VARIABLE_ENVIRONMENT_LIMITS,
  VARIABLE_ENVIRONMENT_SCHEMA,
  type CanonicalRef,
  type StateOverlay,
  type VariableEnvironment,
} from '../../src/domain/index.js';
import { applyWriteSet, assessStateFreshness, serializeVariableEnvironment } from '../../src/evidence/index.js';
import { canonicalBytes, canonicalDigest, sha256Hex } from '../../src/foundation/index.js';
import { A, D, U, V, after, created, fact, finite, got, idOf, opening, req, step, val, type EnvWorld } from '../evidence/environment-world.js';
import { policyDoc } from '../evidence/freshness-world.js';
import { POLICY } from '../evidence/m1-adapter-world.js';
import { answering, enc, publishSeeds, put, slot, withStore, writeSet, type Seeds } from './ancestry-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 180_000 });

const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-derivation-'));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

const F1 = fact('f-one');
const F2 = fact('f-two');
const F3 = fact('f-three');
const F4 = fact('f-four');
const F5 = fact('f-five');

interface History {
  readonly ref: CanonicalRef;
  readonly finalRef: CanonicalRef;
  /** Every overlay from the seed to the final one. */
  readonly overlays: readonly StateOverlay[];
}

let seeds: Seeds;
let history: History;
/** Another history from the same seed, with another first write. */
let other: History;
let w: EnvWorld;
let policyRef: CanonicalRef;

const store = (value: unknown): Promise<CanonicalRef> =>
  withStore(seeds.ws, async (s) => {
    const r = await s.putCanonical(value);
    if (!r.ok) throw new Error(r.error.message);
    return r.value;
  });

async function publishHistory(s: Seeds, seed: StateOverlay, names: readonly string[], kind: 'v0.1' | 'v0.2' = 'v0.1', allowUnavailableDocuments = false): Promise<History> {
  const overlays = [seed];
  const writeSets: Record<string, unknown>[] = [];
  for (const name of names) {
    const parent = overlays.at(-1) ?? seed;
    const doc = writeSet(seed, parent.overlayDigest, `ws-${name}`, [put(slot(seed, name), name)]);
    const r = applyWriteSet(parent, doc);
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    writeSets.push(doc);
    overlays.push(r.value);
  }
  const seedRequest: OverlayAncestryPublication['seed'] = kind === 'v0.1' ? { contract: M1_OVERLAY_ADAPTER_SCHEMA, output: s.m1, runId: s.runId } : { contract: GROUP_OVERLAY_ADAPTER_SCHEMA, output: s.group, groupManifest: s.groupManifest };
  const r = await withStore(s.ws, (st) => publishOverlayAncestry({ store: st, seed: seedRequest, writeSets, allowUnavailableDocuments }));
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  const finalRef = await withStore(s.ws, async (st) => {
    const put = await st.putCanonical(r.value.finalOverlay);
    if (!put.ok) throw new Error(put.error.message);
    return put.value;
  });
  return { ref: r.value.ref, finalRef, overlays };
}

/** An environment world over overlays of a verified history: `o0` is the seed. */
function worldOf(h: History, assessed = true): EnvWorld {
  const state = seeds.m1.state;
  const assessment = got2(assessStateFreshness(state, policyDoc({ defaultMaxAgeSeconds: 365 * 86_400 })));
  const [o0, o1] = h.overlays;
  if (o0 === undefined || o1 === undefined) throw new Error('history too short');
  return { state, o0, o1, assessment, support: { state, overlays: h.overlays, assessment: assessed ? assessment : null } };
}

function got2<T>(r: { readonly ok: true; readonly value: T } | { readonly ok: false; readonly issues: unknown }): T {
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
}

const bytesOf = (env: VariableEnvironment): Uint8Array => got(serializeVariableEnvironment(env));
const envRef = (env: VariableEnvironment): Promise<CanonicalRef> => store(JSON.parse(new TextDecoder().decode(bytesOf(env))) as unknown);

interface ManifestParts {
  readonly environment: VariableEnvironment;
  readonly environmentRef?: CanonicalRef;
  readonly parent?: { readonly env: VariableEnvironment; readonly ref?: CanonicalRef; readonly steps?: number; readonly digest?: string } | null;
  readonly history?: History;
  readonly policy?: CanonicalRef | null;
  readonly digest?: string;
}

async function manifestOf(p: ManifestParts): Promise<Record<string, unknown>> {
  const h = p.history ?? history;
  const parent = p.parent ?? null;
  return {
    schema: ENVIRONMENT_DERIVATION_SCHEMA,
    environment: { ref: p.environmentRef ?? (await envRef(p.environment)), environmentDigest: p.digest ?? p.environment.environmentDigest },
    parent: parent === null ? null : { ref: parent.ref ?? (await envRef(parent.env)), environmentDigest: parent.digest ?? parent.env.environmentDigest, steps: parent.steps ?? parent.env.steps.length },
    overlays: { ancestry: h.ref, finalOverlay: h.finalRef },
    policy: p.policy === undefined ? policyRef : p.policy,
  };
}

const derivationOf = async (p: ManifestParts): Promise<CanonicalRef> => store(await manifestOf(p));

const verify = (derivation: CanonicalRef, answers: ReadonlyMap<string, Uint8Array> = new Map(), allowUnavailableDocuments?: boolean): Promise<EnvironmentDerivationResult> =>
  withStore(seeds.ws, (s) => verifyEnvironmentDerivation({ store: answering(s, answers), derivation, ...(allowUnavailableDocuments === undefined ? {} : { allowUnavailableDocuments }) }));

function failure(r: EnvironmentDerivationResult): { status: string; code: string; componentCode: string | null } {
  if (r.ok) throw new Error('expected a failure');
  expect(r.issues).toHaveLength(1);
  const i = r.issues[0];
  return { status: r.status, code: i?.code ?? '', componentCode: i?.componentCode ?? null };
}

function verified(r: EnvironmentDerivationResult): Extract<EnvironmentDerivationResult, { ok: true }>['value'] {
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
}

/** The environment's own digests computed again over changed content: a self-consistent document of another identity. */
function resealed(env: VariableEnvironment, change: (copy: { root: Record<string, unknown>; steps: Record<string, unknown>[] } & Record<string, unknown>) => void): Record<string, unknown> {
  const copy = JSON.parse(JSON.stringify(env)) as { root: Record<string, unknown>; steps: Record<string, unknown>[] } & Record<string, unknown>;
  change(copy);
  const digest = (v: unknown): string => got2(canonicalDigest(v) as { ok: true; value: string });
  let d = digest({ schema: copy['schema'], contractVersion: copy['contractVersion'], root: copy.root });
  copy.steps.forEach((s, i) => {
    d = digest({ schema: copy['schema'], contractVersion: copy['contractVersion'], previous: d, index: i + 1, step: s });
  });
  return { ...copy, environmentDigest: d };
}

/** A canonical value stored under its own reference. */
const raw = (value: unknown): { ref: CanonicalRef; bytes: Uint8Array } => {
  const bytes = got2(canonicalBytes(value) as { ok: true; value: Uint8Array });
  return { ref: { kind: 'canonical', sha256: sha256Hex(bytes), size: bytes.byteLength }, bytes };
};

/** A history of three requests over the three overlays: determined (by assumption, evidence and the modelled state), chosen, conditioned, unknown, open. */
function full(world: EnvWorld): VariableEnvironment {
  const [, , o2] = history.overlays;
  if (o2 === undefined) throw new Error('history');
  const evidenceRecord = world.state.records[0]?.recordId ?? 'none';
  let env = after(world, created(world), opening(world.o0, 'first', [D(F1, val('x')), A(F2, finite([val(1), val(2)])), V(F3, finite([val('p'), val('q')])), U(F4)]));
  env = after(world, env, step(world.o0, { choices: [{ variableId: idOf(world, env, 1, F2), value: val(2) }], conditions: [{ variableId: idOf(world, env, 1, F3), request: req(env, 1), value: val('p'), assumptionId: 'as-c' }] }));
  env = after(world, env, opening(world.o1, 'second', [A(F5, finite([val(1), val(2)])), D(fact('f-ev'), val('red'), { kind: 'evidence', records: [evidenceRecord], assessmentDigest: world.assessment.assessmentDigest }), D({ kind: 'slot', slot: slot(world.o0, 'n1') }, null, { kind: 'state' })]));
  env = after(world, env, opening(o2, 'third', [V(F3, finite([val('p'), val('q')]))]));
  return env;
}

beforeAll(async () => {
  seeds = await publishSeeds(path.join(scratch, 'ws'), path.join(scratch, 'fixture'), 'app', { 'p/a.json': POLICY });
  history = await publishHistory(seeds, seeds.m1.overlay, ['n1', 'n2']);
  other = await publishHistory(seeds, seeds.m1.overlay, ['m1', 'm2']);
  policyRef = await store(policyDoc({ defaultMaxAgeSeconds: 365 * 86_400 }));
  w = worldOf(history);
});

describe('a verified derivation', () => {
  it('reproduces the environment over the verified history and keeps four statements apart', async () => {
    const env = full(w);
    const derivation = await derivationOf({ environment: env });
    const r = verified(await verify(derivation));
    expect(r.statements).toEqual({ structure: 'valid', derivation: 'reproduced', lineage: 'verified', semantics: 'not-established' });
    expect(r.authority).toBe('hypothetical');
    expect(r.environment).toMatchObject({ environmentDigest: env.environmentDigest, steps: 4, requests: 3, variables: 8 });
    expect(r.overlays).toMatchObject({ ancestry: history.ref, finalOverlayDigest: history.overlays[2]?.overlayDigest, generations: 3, seedCoverage: 'complete' });
    expect(r.assessment?.assessmentDigest).toBe(w.assessment.assessmentDigest);
    expect(r.parent).toBeNull();
    expect(Object.isFrozen(r) && Object.isFrozen(r.unresolved)).toBe(true);
    // The same store content gives the same result.
    expect(await verify(derivation)).toEqual({ ok: true, value: r });
  });

  it('counts what stays unresolved and resolves none of it', async () => {
    const r = verified(await verify(await derivationOf({ environment: full(w) })));
    expect(r.unresolved).toEqual({
      requests: 3,
      variables: 8,
      classesInEffect: { D: 3, A: 2, V: 2, U: 1 },
      missingJustification: 0,
      openChoices: 1,
      unconditionedInstances: 1,
      undeterminedEvolutions: 0,
      coverageNotEstablished: 0,
      // At the third request the per-request statements of earlier requests (f-one, f-four, f-ev, the slot) are out of force; choices hold on.
      unknownAtLastRequest: { 'not-declared': 4 },
    });
  });

  it('needs no policy for an environment that reads no evidence or state', async () => {
    const world = worldOf(history, false);
    const env = after(world, created(world), opening(world.o0, 'first', [D(F1, val('x')), U(F4)]));
    const r = verified(await verify(await derivationOf({ environment: env, policy: null })));
    expect(r.assessment).toBeNull();
    expect(r.unresolved.unknownAtLastRequest).toEqual({ 'declared-unknown': 1 });
  });

  it('states the partial coverage of a seed with unretained documents only when the caller accepts it', async () => {
    const partial = await publishSeeds(path.join(scratch, 'ws-partial'), path.join(scratch, 'fixture-partial'), 'app', { 'p/a.json': POLICY }, ['p/missing.json']);
    const h = await publishHistory(partial, partial.m1.overlay, ['n1'], 'v0.1', true);
    const world: EnvWorld = { ...w, state: partial.m1.state, o0: partial.m1.overlay, o1: h.overlays[1] ?? partial.m1.overlay, support: { state: partial.m1.state, overlays: h.overlays, assessment: null } };
    const env = after(world, created(world), opening(h.overlays[1] ?? partial.m1.overlay, 'only', [D(F1, val(1))]));
    const derivation = await withStore(partial.ws, async (s) => {
      const envPut = await s.putCanonical(JSON.parse(new TextDecoder().decode(bytesOf(env))) as unknown);
      if (!envPut.ok) throw new Error(envPut.error.message);
      const put = await s.putCanonical({ schema: ENVIRONMENT_DERIVATION_SCHEMA, environment: { ref: envPut.value, environmentDigest: env.environmentDigest }, parent: null, overlays: { ancestry: h.ref, finalOverlay: h.finalRef }, policy: null });
      if (!put.ok) throw new Error(put.error.message);
      return put.value;
    });
    const check = (allow?: boolean) => withStore(partial.ws, (s) => verifyEnvironmentDerivation({ store: answering(s), derivation, ...(allow === undefined ? {} : { allowUnavailableDocuments: allow }) }));
    expect(failure(await check())).toEqual({ status: 'insufficient-evidence', code: 'overlay-ancestry', componentCode: 'seed-lineage' });
    expect(verified(await check(true)).overlays.seedCoverage).toBe('partial');
    expect(failure(await check('yes' as never))).toMatchObject({ code: 'invalid-request' });
  });

  it('verifies a history from a group adapter output too', async () => {
    const h = await publishHistory(seeds, seeds.group.overlay, ['g1'], 'v0.2');
    const state = seeds.group.state;
    const [o0, o1] = h.overlays;
    if (o0 === undefined || o1 === undefined) throw new Error('history');
    const world: EnvWorld = { ...w, state, o0, o1, support: { state, overlays: h.overlays, assessment: null } };
    const env = after(world, created(world), opening(o1, 'only', [D(F1, val(true))]));
    expect(verified(await verify(await derivationOf({ environment: env, history: h, policy: null }))).overlays.generations).toBe(2);
  });
});

describe('parents and siblings', () => {
  const parentOf = (): VariableEnvironment => after(w, created(w), opening(w.o0, 'first', [A(F2, finite([val(1), val(2)]))]));

  it('verifies two children of one parent apart, and leaves the parent as it was', async () => {
    const parent = parentOf();
    const before = bytesOf(parent);
    const left = after(w, parent, step(w.o0, { choices: [{ variableId: idOf(w, parent, 1, F2), value: val(1) }] }));
    const right = after(w, parent, opening(w.o1, 'second', [D(F1, val('y'))]));
    const l = verified(await verify(await derivationOf({ environment: left, parent: { env: parent } })));
    const r = verified(await verify(await derivationOf({ environment: right, parent: { env: parent } })));
    expect(l.parent?.environmentDigest).toBe(parent.environmentDigest);
    expect(r.parent?.environmentDigest).toBe(parent.environmentDigest);
    expect(l.unresolved.openChoices).toBe(0);
    expect(r.unresolved.openChoices).toBe(1);
    expect(bytesOf(parent)).toEqual(before);
    expect(verified(await verify(await derivationOf({ environment: parent }))).environment.steps).toBe(1);
  });

  it('refuses a sibling named as parent, a parent of another root, a wrong step count and a wrong digest', async () => {
    const parent = parentOf();
    const left = after(w, parent, step(w.o0, { choices: [{ variableId: idOf(w, parent, 1, F2), value: val(1) }] }));
    const right = after(w, parent, opening(w.o1, 'second', [D(F1, val('y'))]));
    const elsewhere = after(w, created(w, 'history-2'), opening(w.o0, 'first', [A(F2, finite([val(1), val(2)]))]));
    expect(failure(await verify(await derivationOf({ environment: left, parent: { env: right } })))).toMatchObject({ status: 'inconsistent', code: 'parent-not-prefix' });
    expect(failure(await verify(await derivationOf({ environment: left, parent: { env: elsewhere } })))).toMatchObject({ status: 'inconsistent', code: 'parent-not-prefix' });
    expect(failure(await verify(await derivationOf({ environment: left, parent: { env: parent, steps: 2 } })))).toMatchObject({ status: 'inconsistent', code: 'parent-not-prefix' });
    expect(failure(await verify(await derivationOf({ environment: left, parent: { env: parent, digest: left.environmentDigest } })))).toMatchObject({ status: 'inconsistent', code: 'parent-digest' });
    expect(failure(await verify(await derivationOf({ environment: parent, parent: { env: left } })))).toMatchObject({ status: 'inconsistent', code: 'parent-not-prefix' });
  });

  it('refuses a missing parent as missing evidence', async () => {
    const parent = parentOf();
    const missing = raw({ ...JSON.parse(new TextDecoder().decode(bytesOf(parent))), note: 'never stored' }).ref;
    expect(failure(await verify(await derivationOf({ environment: after(w, parent, opening(w.o1, 'second')), parent: { env: parent, ref: missing } })))).toMatchObject({ status: 'insufficient-evidence', code: 'parent-unavailable' });
  });
});

describe('prefixes', () => {
  /** Steps that open requests over the history in order, some with a declaration. */
  const grown = (cuts: readonly boolean[]): VariableEnvironment => {
    const [o0, o1, o2] = history.overlays;
    if (o0 === undefined || o1 === undefined || o2 === undefined) throw new Error('history');
    const overlays = [o0, o0, o1, o1, o2, o2];
    return cuts.reduce((env, declare, i) => after(w, env, opening(overlays[i] ?? o2, `r-${String(i)}`, declare ? [D(fact(`f-${String(i)}`), val(i))] : [])), created(w));
  };

  it('verifies a named parent exactly when its log is a prefix of the environment', async () => {
    let prefixes = 0;
    await fc.assert(
      fc.asyncProperty(fc.array(fc.boolean(), { minLength: 1, maxLength: 6 }), fc.array(fc.boolean(), { minLength: 0, maxLength: 6 }), async (child, other) => {
        const env = grown(child);
        const parent = grown(other);
        const isPrefix = other.length <= child.length && other.every((b, i) => b === child[i]);
        const r = await verify(await derivationOf({ environment: env, parent: { env: parent }, policy: null }));
        expect(r.ok).toBe(isPrefix);
        if (r.ok) prefixes += 1;
        else expect(r.issues[0]?.code).toBe('parent-not-prefix');
      }),
      { numRuns: 12, examples: [[[true, false], [true]], [[true], [false]]] },
    );
    expect(prefixes).toBeGreaterThan(0);
  });
});

describe('the overlays and support are those of the verified history', () => {
  it('refuses an environment over an overlay of another history from the same seed', async () => {
    const world = worldOf(other);
    const env = after(world, created(world), opening(world.o1, 'first', [D(F1, val('x'))]));
    expect(failure(await verify(await derivationOf({ environment: env, policy: null })))).toMatchObject({ status: 'inconsistent', code: 'overlay-point' });
  });

  it('refuses an overlay point past the end of the verified history', async () => {
    const short = await publishHistory(seeds, seeds.m1.overlay, ['n1']);
    const env = after(w, created(w), opening(w.o1, 'first'), opening(history.overlays[2] ?? w.o1, 'second'));
    expect(failure(await verify(await derivationOf({ environment: env, history: short })))).toMatchObject({ status: 'inconsistent', code: 'overlay-point' });
  });

  it('refuses an environment over another evidence state', async () => {
    const h = await publishHistory(seeds, seeds.group.overlay, ['g1'], 'v0.2');
    const env = after(w, created(w), opening(w.o0, 'first'));
    const r = failure(await verify(await derivationOf({ environment: env, history: h, policy: null })));
    if (seeds.group.state.stateDigest === seeds.m1.state.stateDigest) throw new Error('the two seeds share a state');
    expect(r).toEqual({ status: 'inconsistent', code: 'environment-invalid', componentCode: 'history-mismatch' });
  });

  it('keeps the status of the overlay ancestry verifier when the history does not verify', async () => {
    const missingWriteSet = await (async () => {
      const m = await withStore(seeds.ws, async (s) => {
        const read = await s.read(history.ref);
        if (!read.ok) throw new Error('read');
        return JSON.parse(new TextDecoder().decode(read.value)) as { steps: { writeSet: CanonicalRef }[] };
      });
      return m.steps[0]?.writeSet;
    })();
    if (missingWriteSet === undefined) throw new Error('steps');
    const env = full(w);
    const derivation = await derivationOf({ environment: env });
    const gone = failure(await withStore(seeds.ws, (s) => verifyEnvironmentDerivation({ store: { ...answering(s), read: (ref) => (ref.sha256 === missingWriteSet.sha256 ? Promise.resolve({ ok: false as const, error: { code: 'missing' as const, message: 'gone' } }) : s.read(ref)) }, derivation })));
    expect(gone).toEqual({ status: 'insufficient-evidence', code: 'overlay-ancestry', componentCode: 'write-set-unavailable' });
    // A final overlay the ancestry does not end with.
    const wrongFinal = failure(await verify(await store({ ...(await manifestOf({ environment: env })), overlays: { ancestry: history.ref, finalOverlay: other.finalRef } })));
    expect(wrongFinal).toMatchObject({ status: 'inconsistent', code: 'overlay-ancestry', componentCode: 'final-mismatch' });
  });

  it('computes the assessment from the named policy, and refuses an environment that names another one', async () => {
    const strict = await store(policyDoc({ defaultMaxAgeSeconds: 60 }));
    expect(failure(await verify(await derivationOf({ environment: full(w), policy: strict })))).toEqual({ status: 'inconsistent', code: 'environment-invalid', componentCode: 'assessment-mismatch' });
    expect(failure(await verify(await derivationOf({ environment: full(w), policy: null })))).toEqual({ status: 'insufficient-evidence', code: 'environment-invalid', componentCode: 'support-missing' });
  });
});

describe('manipulated environments', () => {
  const base = (): VariableEnvironment => after(w, created(w), opening(w.o0, 'first', [A(F2, finite([val(1), val(2)])), V(F3, finite([val('p'), val('q')]))]), opening(w.o1, 'second'));

  it('gives the recomputed digest of an unchanged environment the stored digest', () => {
    const env = base();
    expect(resealed(env, () => undefined)['environmentDigest']).toBe(env.environmentDigest);
  });

  it('refuses a rebound choice, a condition on the instance of another request and a variable of another history, even with every digest recomputed', async () => {
    const env = base();
    const choice = { variableId: idOf(w, env, 1, F2), value: val(1) };
    const again = { variableId: idOf(w, env, 1, F2), value: val(2) };
    const rebound = resealed(env, (c) => c.steps.push({ ...step(w.o1), choices: [choice] }, { ...step(w.o1), choices: [again] }));
    const reused = resealed(env, (c) => c.steps.push({ ...step(w.o1), conditions: [{ variableId: idOf(w, env, 1, F3), request: req(env, 2), value: val('p'), assumptionId: 'as-c' }] }));
    const foreign = after(w, created(w, 'history-2'), opening(w.o0, 'first', [A(F2, finite([val(1), val(2)]))]));
    const crossed = resealed(env, (c) => c.steps.push({ ...step(w.o1), choices: [{ variableId: idOf(w, foreign, 1, F2), value: val(1) }] }));
    for (const [doc, code] of [[rebound, 'already-chosen'], [reused, 'not-a-condition'], [crossed, 'unknown-variable']] as const) {
      const { ref } = raw(doc);
      await store(doc);
      const r = failure(await verify(await derivationOf({ environment: env, environmentRef: ref, digest: doc['environmentDigest'] as string })));
      expect(r).toEqual({ status: 'inconsistent', code: 'environment-invalid', componentCode: code });
    }
  });

  it('accepts a changed declaration with recomputed digests only as another environment, under another manifest', async () => {
    const env = base();
    const changed = resealed(env, (c) => {
      const first = c.steps[0] as { declarations: { name: string }[] };
      const d = first.declarations[0];
      if (d !== undefined) d.name = 'renamed';
    });
    const { ref } = raw(changed);
    await store(changed);
    const original = await derivationOf({ environment: env });
    // The original manifest names the original bytes and digest: the changed document is not them.
    expect(failure(await verify(original, new Map([[(await envRef(env)).sha256, raw(changed).bytes]])))).toMatchObject({ status: 'inconsistent', code: 'environment-mismatch' });
    expect(failure(await verify(await derivationOf({ environment: env, environmentRef: ref })))).toMatchObject({ status: 'inconsistent', code: 'environment-digest' });
    const r = verified(await verify(await derivationOf({ environment: env, environmentRef: ref, digest: changed['environmentDigest'] as string })));
    expect(r.environment.environmentDigest).not.toBe(env.environmentDigest);
    expect(r.derivation.sha256).not.toBe(original.sha256);
    expect(r.statements.semantics).toBe('not-established');
  });

  it('refuses a stored digest that the replay does not give, and an environment that is not canonical', async () => {
    const env = base();
    const json = JSON.parse(new TextDecoder().decode(bytesOf(env))) as Record<string, unknown>;
    const lying = { ...json, environmentDigest: 'a'.repeat(64) };
    await store(lying);
    expect(failure(await verify(await derivationOf({ environment: env, environmentRef: raw(lying).ref, digest: 'a'.repeat(64) })))).toEqual({ status: 'inconsistent', code: 'environment-invalid', componentCode: 'integrity-mismatch' });
    const pretty = enc(JSON.stringify(json, null, 2));
    const prettyRef: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(pretty), size: pretty.byteLength };
    expect(failure(await verify(await derivationOf({ environment: env, environmentRef: prettyRef }), new Map([[prettyRef.sha256, pretty]])))).toMatchObject({ status: 'inconsistent', code: 'environment-invalid' });
  });
});

describe('manifests, material, versions and bounds', () => {
  it('refuses a request that names no canonical reference, and a manifest that is malformed or not canonical', async () => {
    expect(failure(await withStore(seeds.ws, (s) => verifyEnvironmentDerivation({ store: answering(s), derivation: { kind: 'raw', sha256: 'a'.repeat(64), size: 1 } as never })))).toMatchObject({ code: 'invalid-request' });
    const env = full(w);
    const m = await manifestOf({ environment: env });
    expect(failure(await verify(await store({ ...m, extra: true })))).toMatchObject({ status: 'inconsistent', code: 'malformed-manifest' });
    const pretty = enc(JSON.stringify(m, null, 1));
    const ref: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(pretty), size: pretty.byteLength };
    expect(failure(await verify(ref, new Map([[ref.sha256, pretty]])))).toMatchObject({ status: 'inconsistent', code: 'malformed-manifest' });
    // A store that answers the anchor with other bytes.
    const swapped = raw({ ...m, environment: { ...(m['environment'] as Record<string, unknown>), environmentDigest: 'f'.repeat(64) } });
    const anchor = raw(m).ref;
    expect(swapped.bytes.byteLength).toBe(anchor.size);
    expect(failure(await verify(anchor, new Map([[anchor.sha256, swapped.bytes]])))).toMatchObject({ status: 'inconsistent', code: 'manifest-mismatch' });
  });

  it('reports missing material as missing evidence', async () => {
    const env = full(w);
    const absent = (value: unknown): CanonicalRef => raw({ value, note: 'never stored' }).ref;
    expect(failure(await verify(absent('manifest')))).toMatchObject({ status: 'insufficient-evidence', code: 'manifest-unavailable' });
    expect(failure(await verify(await derivationOf({ environment: env, environmentRef: absent('env') })))).toMatchObject({ status: 'insufficient-evidence', code: 'environment-unavailable' });
    expect(failure(await verify(await derivationOf({ environment: env, policy: absent('policy') })))).toMatchObject({ status: 'insufficient-evidence', code: 'policy-unavailable' });
    const m = await manifestOf({ environment: env });
    expect(failure(await verify(await store({ ...m, overlays: { ancestry: history.ref, finalOverlay: absent('final') } })))).toMatchObject({ status: 'insufficient-evidence', code: 'overlay-unavailable' });
    expect(failure(await verify(await store({ ...m, overlays: { ancestry: absent('ancestry'), finalOverlay: history.finalRef } })))).toMatchObject({ status: 'insufficient-evidence', code: 'overlay-ancestry', componentCode: 'manifest-unavailable' });
  });

  it('refuses versions it does not read as unsupported', async () => {
    const env = full(w);
    const m = await manifestOf({ environment: env });
    expect(failure(await verify(await store({ ...m, schema: 'stratovigil.variable-environment-derivation/v0.2' })))).toMatchObject({ status: 'unsupported', code: 'manifest-version' });
    const json = JSON.parse(new TextDecoder().decode(bytesOf(env))) as Record<string, unknown>;
    const later = { ...json, schema: VARIABLE_ENVIRONMENT_SCHEMA.replace('/v0.1', '/v0.2') };
    const newer = { ...json, contractVersion: VARIABLE_ENVIRONMENT_CONTRACT_VERSION.replace(/^0\.1/, '0.2') };
    for (const doc of [later, newer]) {
      await store(doc);
      expect(failure(await verify(await derivationOf({ environment: env, environmentRef: raw(doc).ref })))).toEqual({ status: 'unsupported', code: 'environment-invalid', componentCode: 'unsupported-version' });
    }
    const policy = await store(policyDoc({ contractVersion: '9.0.0' }));
    expect(failure(await verify(await derivationOf({ environment: env, policy })))).toMatchObject({ status: 'unsupported', code: 'assessment', componentCode: 'unsupported-version' });
  });

  it('refuses artifacts over their bounds before reading them', async () => {
    const env = full(w);
    const m = await manifestOf({ environment: env });
    const big = (size: number): CanonicalRef => ({ kind: 'canonical', sha256: 'b'.repeat(64), size });
    const refuse = (r: EnvironmentDerivationResult): void => {
      expect(failure(r)).toMatchObject({ status: 'bounds', code: 'limit' });
    };
    refuse(await verify(big(ENVIRONMENT_DERIVATION_LIMITS.maxManifestBytes + 1)));
    refuse(await verify(await store({ ...m, environment: { ref: big(VARIABLE_ENVIRONMENT_LIMITS.maxSerializedBytes + 1), environmentDigest: env.environmentDigest } })));
    refuse(await verify(await store({ ...m, parent: { ref: big(VARIABLE_ENVIRONMENT_LIMITS.maxSerializedBytes + 1), environmentDigest: env.environmentDigest, steps: 0 } })));
    refuse(await verify(await store({ ...m, policy: big(64 * 1024 + 1) })));
    refuse(await verify(await store({ ...m, overlays: { ancestry: history.ref, finalOverlay: big(8 * 1024 * 1024 + 1) } })));
  });

  it('keeps the bounds status of an environment that exceeds a decoding bound', async () => {
    const env = full(w);
    let deep: unknown = 1;
    for (let i = 0; i < 40; i++) deep = [deep];
    const doc = { ...(JSON.parse(new TextDecoder().decode(bytesOf(env))) as Record<string, unknown>), extra: deep };
    await store(doc);
    expect(failure(await verify(await derivationOf({ environment: env, environmentRef: raw(doc).ref })))).toEqual({ status: 'bounds', code: 'environment-invalid', componentCode: 'bounds' });
  });

  it('never writes to the store', async () => {
    const derivation = await derivationOf({ environment: full(w) });
    // `answering` fails the test on any write; a verified result means none happened.
    expect(verified(await verify(derivation)).status).toBe('verified');
  });
});
