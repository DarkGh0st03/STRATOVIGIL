// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Read-only assessment of stored transitions, end to end: a synthetic run is
 * published by `ingest`, adapted, an overlay history is published, an
 * environment is stored with its derivation manifest, and transitions are
 * stored; the assessment reads only references. Covers applied, unknown,
 * unsupported and undetermined transitions, partial seed coverage, and
 * substituted or missing artifacts. Nothing models IAM or an operation.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { verifyEnvironmentDerivation, verifyEnvironmentWithSupport } from '../../src/application/environment-derivation.js';
import { publishOverlayAncestry } from '../../src/application/overlay-ancestry.js';
import { assessStoredTransition, type TransitionAssessmentResult } from '../../src/application/transition-integration.js';
import { ABSTRACT_TRANSITION_CONTRACT_VERSION, ABSTRACT_TRANSITION_SCHEMA, ENVIRONMENT_DERIVATION_SCHEMA, M1_OVERLAY_ADAPTER_SCHEMA, type CanonicalRef, type SlotRef, type StateOverlay, type VariableEnvironment } from '../../src/domain/index.js';
import { applyWriteSet, serializeVariableEnvironment } from '../../src/evidence/index.js';
import { canonicalBytes, sha256Hex } from '../../src/foundation/index.js';
import type { ArtifactStore } from '../../src/ports/index.js';
import { A, V, after, created, fact, finite, got, idOf, open, opening, point, req, step, val, type EnvWorld } from '../evidence/environment-world.js';
import { POLICY } from '../evidence/m1-adapter-world.js';
import { answering, publishSeeds, put, slot, withStore, writeSet, type Seeds } from './ancestry-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 180_000 });

const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-assessment-'));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

const F1 = fact('f-one');
const F2 = fact('f-two');
const F3 = fact('f-three');

interface World {
  readonly seeds: Seeds;
  readonly overlays: readonly StateOverlay[];
  readonly env: VariableEnvironment;
  readonly derivation: CanonicalRef;
  readonly w: EnvWorld;
  /** The stored environment, the write set of the history and the final overlay the manifest names. */
  readonly refs: { readonly environment: CanonicalRef; readonly writeSet: CanonicalRef; readonly finalOverlay: CanonicalRef };
}

async function storeIn(ws: string, value: unknown): Promise<CanonicalRef> {
  return withStore(ws, async (s) => {
    const r = await s.putCanonical(value);
    if (!r.ok) throw new Error(r.error.message);
    return r.value;
  });
}

/** Seeds, a history of one write set, and an environment over its last overlay: f-one chosen, f-two open, f-three environmental. */
async function worldIn(dir: string, missing: readonly string[] = []): Promise<World> {
  const seeds = await publishSeeds(path.join(dir, 'ws'), path.join(dir, 'fx'), 'app', { 'p/a.json': POLICY }, missing);
  const seed = seeds.m1.overlay;
  const doc = writeSet(seed, seed.overlayDigest, 'ws-1', [put(slot(seed, 'n1'), 'n1')]);
  const o1 = applyWriteSet(seed, doc);
  if (!o1.ok) throw new Error('write set');
  const overlays = [seed, o1.value];
  const h = await withStore(seeds.ws, (s) => publishOverlayAncestry({ store: s, seed: { contract: M1_OVERLAY_ADAPTER_SCHEMA, output: seeds.m1, runId: seeds.runId }, writeSets: [doc], allowUnavailableDocuments: missing.length > 0 }));
  if (!h.ok) throw new Error(JSON.stringify(h.issues));
  const w: EnvWorld = { state: seeds.m1.state, o0: seed, o1: o1.value, assessment: null as never, support: { state: seeds.m1.state, overlays, assessment: null } };
  const env0 = after(w, created(w), opening(o1.value, 'one', [A(F1, finite([val('amber'), val('ochre')])), A(F2, finite([val(1)])), V(F3, open())]));
  const env = after(w, env0, step(o1.value, { choices: [{ variableId: idOf(w, env0, 1, F1), value: val('amber') }] }));
  const envRef = await storeIn(seeds.ws, JSON.parse(new TextDecoder().decode(got(serializeVariableEnvironment(env)))) as unknown);
  const finalRef = await storeIn(seeds.ws, h.value.finalOverlay);
  const derivation = await storeIn(seeds.ws, { schema: ENVIRONMENT_DERIVATION_SCHEMA, environment: { ref: envRef, environmentDigest: env.environmentDigest }, parent: null, overlays: { ancestry: h.value.ref, finalOverlay: finalRef }, policy: null });
  return { seeds, overlays, env, derivation, w, refs: { environment: envRef, writeSet: raw(doc).ref, finalOverlay: finalRef } };
}

let world: World;
beforeAll(async () => {
  world = await worldIn(path.join(scratch, 'main'));
});

const target = (name: string): SlotRef => slot(world.seeds.m1.overlay, name);

/** A transition at the request, over the last overlay; the write set and post-state are those of `writes`. */
function transition(effects: readonly unknown[], writes: readonly unknown[] | null, over: World = world): Record<string, unknown> {
  const pre = over.overlays.at(-1);
  if (pre === undefined) throw new Error('overlay');
  const ws = writes === null ? null : writeSet(over.seeds.m1.overlay, pre.overlayDigest, 'ws-t', writes as never);
  const applied = ws === null ? null : applyWriteSet(pre, ws);
  return {
    schema: ABSTRACT_TRANSITION_SCHEMA,
    contractVersion: ABSTRACT_TRANSITION_CONTRACT_VERSION,
    transitionId: 't-1',
    pre: { environmentDigest: over.env.environmentDigest, request: req(over.env, 1), overlay: point(pre) },
    effects: [...effects],
    writeSet: ws,
    post: applied === null ? null : { overlayDigest: applied.ok ? applied.value.overlayDigest : 'f'.repeat(64) },
  };
}

const assess = async (t: unknown, over: World = world, answers: ReadonlyMap<string, Uint8Array> = new Map(), allow?: boolean): Promise<TransitionAssessmentResult> => {
  const ref = await storeIn(over.seeds.ws, t);
  return withStore(over.seeds.ws, (s) => assessStoredTransition({ store: answering(s, answers), derivation: over.derivation, transition: ref, ...(allow === undefined ? {} : { allowUnavailableDocuments: allow }) }));
};

function assessed(r: TransitionAssessmentResult): Extract<TransitionAssessmentResult, { ok: true }>['value'] {
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
}
function failed(r: TransitionAssessmentResult): { status: string; component: string; code: string; componentCode: string | null } {
  if (r.ok) throw new Error(`expected a failure, got ${r.value.conclusion}`);
  expect(r.issues).toHaveLength(1);
  const i = r.issues[0];
  return { status: r.status, component: i?.component ?? '', code: i?.code ?? '', componentCode: i?.componentCode ?? null };
}
const raw = (value: unknown): { ref: CanonicalRef; bytes: Uint8Array } => {
  const b = canonicalBytes(value);
  if (!b.ok) throw new Error(b.error);
  return { ref: { kind: 'canonical', sha256: sha256Hex(b.value), size: b.value.byteLength }, bytes: b.value };
};

describe('end to end', () => {
  it('reports a modelled change, with the derivation statements and what stays unresolved', async () => {
    const a = idOf(world.w, world.env, 1, F1);
    const t = transition([{ effectId: 'e-1', kind: 'set', target: target('t1'), variableId: a }], [put(target('t1'), 'amber')]);
    const r = assessed(await assess(t));
    expect(r.conclusion).toBe('modelled-change');
    expect(r.authority).toBe('hypothetical');
    expect(r.derivation.statements).toEqual({ structure: 'valid', derivation: 'reproduced', lineage: 'verified', semantics: 'not-established' });
    expect(r.derivation.unresolved).toMatchObject({ openChoices: 1, unconditionedInstances: 1 });
    expect(r.transition).toMatchObject({ transitionId: 't-1', outcome: 'applied', unidentified: [], unsupported: [], undetermined: [] });
    expect(r.transition.post).toMatchObject({ generation: 2, writes: 1, variablesRead: [a] });
    expect(r.transition.post?.overlayDigest).toBe((t['post'] as { overlayDigest: string }).overlayDigest);
    expect(Object.isFrozen(r)).toBe(true);
    expect(await assess(t)).toEqual({ ok: true, value: r });
  });

  it('keeps an unidentified effect, an unsupported kind and a value without a value as such', async () => {
    const unknown = assessed(await assess(transition([{ effectId: 'e-1', kind: 'unidentified', target: null, reason: 'something changes' }, { effectId: 'e-2', kind: 'rotate' }], null)));
    expect(unknown).toMatchObject({ conclusion: 'unknown', transition: { outcome: 'unknown-effect', post: null, unidentified: ['e-1'], unsupported: ['e-2'] } });
    const unsupported = assessed(await assess(transition([{ effectId: 'e-2', kind: 'rotate' }], null)));
    expect(unsupported).toMatchObject({ conclusion: 'unsupported', transition: { outcome: 'unsupported-effect', post: null, unsupported: ['e-2'] } });
    const [open2, env3] = [idOf(world.w, world.env, 1, F2), idOf(world.w, world.env, 1, F3)];
    const undetermined = assessed(await assess(transition([{ effectId: 'e-1', kind: 'set', target: target('t1'), variableId: open2 }, { effectId: 'e-2', kind: 'set', target: target('t2'), variableId: env3 }], null)));
    expect(undetermined).toMatchObject({ conclusion: 'unknown', transition: { outcome: 'value-undetermined', post: null } });
    expect(undetermined.transition.undetermined.map((u) => u.status)).toEqual(['choice-open', 'environmental']);
  });

  it('states partial seed coverage only when the caller accepts it, and never as a full modelled change', async () => {
    const partial = await worldIn(path.join(scratch, 'partial'), ['p/missing.json']);
    const a = idOf(partial.w, partial.env, 1, F1);
    const t = transition([{ effectId: 'e-1', kind: 'set', target: slot(partial.seeds.m1.overlay, 't1'), variableId: a }], [put(slot(partial.seeds.m1.overlay, 't1'), 'amber')], partial);
    expect(failed(await assess(t, partial))).toEqual({ status: 'insufficient-evidence', component: 'derivation', code: 'overlay-ancestry', componentCode: 'seed-lineage' });
    expect(assessed(await assess(t, partial, new Map(), true)).conclusion).toBe('modelled-change-partial-coverage');
  });
});

describe('nothing is taken on trust', () => {
  const ok = () => transition([{ effectId: 'e-1', kind: 'set', target: target('t1'), variableId: idOf(world.w, world.env, 1, F1) }], [put(target('t1'), 'amber')]);

  it('refuses a claimed post-state the write set does not give, and a post-state claimed for an unknown effect', async () => {
    expect(failed(await assess({ ...ok(), post: { overlayDigest: world.overlays[0]?.overlayDigest } }))).toEqual({ status: 'inconsistent', component: 'transition', code: 'transition-invalid', componentCode: 'post-mismatch' });
    const unknownWithPost = { ...ok(), effects: [{ effectId: 'e-1', kind: 'unidentified', target: null, reason: 'x' }] };
    expect(failed(await assess(unknownWithPost))).toMatchObject({ component: 'transition', componentCode: 'post-mismatch' });
  });

  it('refuses a transition against another environment or overlay than the verified ones', async () => {
    expect(failed(await assess({ ...ok(), pre: { ...(ok()['pre'] as Record<string, unknown>), environmentDigest: 'a'.repeat(64) } }))).toMatchObject({ component: 'transition', componentCode: 'pre-mismatch' });
    // An overlay the verified history does not hold is not supplied, whatever the transition claims.
    const stray = applyWriteSet(world.overlays[1] as StateOverlay, writeSet(world.seeds.m1.overlay, world.overlays[1]?.overlayDigest ?? '', 'ws-s', [put(target('s'), 's')]));
    if (!stray.ok) throw new Error('stray');
    expect(failed(await assess({ ...ok(), pre: { ...(ok()['pre'] as Record<string, unknown>), overlay: point(stray.value) } }))).toMatchObject({ component: 'transition', componentCode: 'pre-mismatch' });
  });

  it('keeps the status of a derivation that does not verify', async () => {
    const t = ok();
    const ref = await storeIn(world.seeds.ws, t);
    const missing = raw({ note: 'never stored' }).ref;
    const r = await withStore(world.seeds.ws, (s) => assessStoredTransition({ store: answering(s), derivation: missing, transition: ref }));
    expect(failed(r)).toEqual({ status: 'insufficient-evidence', component: 'derivation', code: 'manifest-unavailable', componentCode: null });
  });

  it('refuses substituted and missing transition bytes, other versions, bounds and invalid requests', async () => {
    const t = ok();
    const { ref } = raw(t);
    await storeIn(world.seeds.ws, t);
    const other = raw({ ...t, transitionId: 't-2' });
    const run = (r: CanonicalRef, answers: ReadonlyMap<string, Uint8Array> = new Map()) => withStore(world.seeds.ws, (s) => assessStoredTransition({ store: answering(s, answers), derivation: world.derivation, transition: r }));
    expect(failed(await run(ref, new Map([[ref.sha256, other.bytes]])))).toMatchObject({ status: 'inconsistent', component: 'transition', code: 'transition-mismatch' });
    expect(failed(await run(raw({ note: 'never stored' }).ref))).toMatchObject({ status: 'insufficient-evidence', component: 'transition', code: 'transition-unavailable' });
    expect(failed(await assess({ ...t, schema: 'stratovigil.abstract-transition/v0.2' }))).toMatchObject({ status: 'unsupported', componentCode: 'unsupported-version' });
    expect(failed(await run({ kind: 'canonical', sha256: 'b'.repeat(64), size: 1024 * 1024 + 1 }))).toMatchObject({ status: 'bounds', component: 'transition', code: 'limit' });
    expect(failed(await run({ kind: 'raw', sha256: 'b'.repeat(64), size: 1 } as never))).toMatchObject({ component: 'request', code: 'invalid-request' });
    let deep: unknown = 1;
    for (let i = 0; i < 20; i++) deep = [deep];
    expect(failed(await assess({ ...t, deep }))).toMatchObject({ status: 'bounds', componentCode: 'bounds' });
  });

  it('refuses a substituted or missing environment, write set and final overlay, naming the derivation', async () => {
    const t = ok();
    const ref = await storeIn(world.seeds.ws, t);
    const junk = raw({ note: 'substituted' }).bytes;
    const hiding = (inner: ArtifactStore, sha: string): ArtifactStore => ({ ...answering(inner), read: (r) => (r.sha256 === sha ? Promise.resolve({ ok: false as const, error: { code: 'missing' as const, message: 'not stored' } }) : inner.read(r)) });
    const run = (store: (s: ArtifactStore) => ArtifactStore) => withStore(world.seeds.ws, (s) => assessStoredTransition({ store: store(s), derivation: world.derivation, transition: ref }));
    const seen: Record<string, unknown> = {};
    for (const [name, r] of Object.entries(world.refs)) {
      seen[`${name} substituted`] = failed(await run((s) => answering(s, new Map([[r.sha256, junk]]))));
      seen[`${name} missing`] = failed(await run((s) => hiding(s, r.sha256)));
    }
    const d = (status: string, code: string, componentCode: string | null = null) => ({ status, component: 'derivation', code, componentCode });
    expect(seen).toEqual({
      'environment substituted': d('inconsistent', 'environment-mismatch'),
      'environment missing': d('insufficient-evidence', 'environment-unavailable'),
      'writeSet substituted': d('inconsistent', 'overlay-ancestry', 'write-set-mismatch'),
      'writeSet missing': d('insufficient-evidence', 'overlay-ancestry', 'write-set-unavailable'),
      'finalOverlay substituted': d('inconsistent', 'overlay-mismatch'),
      'finalOverlay missing': d('insufficient-evidence', 'overlay-unavailable'),
    });
  });

  it('refuses a request that is not an object, and returns the rebuilt support frozen', async () => {
    for (const bad of [null, undefined, 'request', 1]) {
      expect(failed(await assessStoredTransition(bad as never))).toEqual({ status: 'inconsistent', component: 'request', code: 'invalid-request', componentCode: null });
    }
    const v = await withStore(world.seeds.ws, (s) => verifyEnvironmentWithSupport({ store: answering(s), derivation: world.derivation }));
    if (!v.ok) throw new Error(JSON.stringify(v.issues));
    expect(Object.isFrozen(v.value.derivation)).toBe(true);
    expect(Object.isFrozen(v.value.support)).toBe(true);
    expect(Object.isFrozen(v.value.support.overlays)).toBe(true);
    expect(v.value.environment.environmentDigest).toBe(world.env.environmentDigest);
    const plain = await withStore(world.seeds.ws, (s) => verifyEnvironmentDerivation({ store: answering(s), derivation: world.derivation }));
    expect(plain).toEqual({ ok: true, value: v.value.derivation });
  });
});

describe('properties', () => {
  type Kind = 'chosen' | 'open' | 'environmental' | 'unidentified' | 'rotate';
  const conclusionFor = (kinds: readonly Kind[]): string => {
    if (kinds.includes('unidentified')) return 'unknown';
    if (kinds.includes('rotate')) return 'unsupported';
    if (kinds.includes('open') || kinds.includes('environmental')) return 'unknown';
    return 'modelled-change';
  };

  it('concludes from the effects alone, and reports a post-state only for a modelled change', async () => {
    const ids = { chosen: idOf(world.w, world.env, 1, F1), open: idOf(world.w, world.env, 1, F2), environmental: idOf(world.w, world.env, 1, F3) };
    await fc.assert(
      fc.asyncProperty(fc.array(fc.constantFrom<Kind>('chosen', 'chosen', 'open', 'environmental', 'unidentified', 'rotate'), { minLength: 1, maxLength: 5 }), async (kinds) => {
        const effects = kinds.map((k, i) => {
          const effectId = `e-${String(i)}`;
          if (k === 'unidentified') return { effectId, kind: 'unidentified', target: null, reason: 'r' };
          if (k === 'rotate') return { effectId, kind: 'rotate' };
          return { effectId, kind: 'set', target: target(`p${String(i)}`), variableId: ids[k] };
        });
        const applied = kinds.every((k) => k === 'chosen');
        const t = transition(effects, applied ? kinds.map((_, i) => put(target(`p${String(i)}`), 'amber')) : null);
        const r = assessed(await assess(t));
        expect(r.conclusion).toBe(conclusionFor(kinds));
        expect(r.transition.post === null).toBe(!applied);
        if (applied) expect(r.transition.post?.overlayDigest).toBe((t['post'] as { overlayDigest: string }).overlayDigest);
        expect(r.derivation.statements.semantics).toBe('not-established');
      }),
      { numRuns: 12, examples: [[['chosen']], [['chosen', 'unidentified', 'rotate']], [['rotate', 'open']], [['environmental']]] },
    );
  });
});
