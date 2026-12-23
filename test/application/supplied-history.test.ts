// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Stored supplied histories and their verification records (M4c): malformed,
 * substituted, missing and oversized artifacts, records reused under another
 * history, context, profile or build, and forged records. Written before the
 * module. Synthetic histories only; nothing is executed.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { openSuppliedHistory, publishSuppliedHistory, requireVerifiedHistory, verifySuppliedHistory, type SuppliedHistoryResult } from '../../src/application/supplied-history.js';
import { ENVIRONMENT_DERIVATION_SCHEMA, GROUP_OVERLAY_ADAPTER_SCHEMA, M1_OVERLAY_ADAPTER_SCHEMA, SUPPLIED_HISTORY_LIMITS, TRANSITION_HISTORY_LIMITS, type CanonicalRef, type HistoryVerificationRecord, type SuppliedHistoryManifest } from '../../src/domain/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import { recordTransitionHistory } from '../../src/validation/index.js';
import { publishOverlayAncestry } from '../../src/application/overlay-ancestry.js';
import { created, val, D, opening, after } from '../evidence/environment-world.js';
import { BOB, DOC, F, M1, OLD } from '../validation/operation-world.js';
import { CTX, HENV, HW, LONG_TERM, O, S1, SENV, assumeStep, historyDoc, opClaim, opStep, straight } from '../validation/history-world.js';
import { answering, publishSeeds, withStore } from './ancestry-world.js';
import { BUILD, PROFILE, rawOf, storeIn, storedHistoryWorld, type StoredHistoryWorld } from './stored-history-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 180_000 });

const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-supplied-'));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

let w: StoredHistoryWorld;
let supplied: CanonicalRef;
let manifest: SuppliedHistoryManifest;
let verification: CanonicalRef;
let record: HistoryVerificationRecord;

const got = <T>(r: SuppliedHistoryResult<T>): T => {
  if (!r.ok) throw new Error(JSON.stringify(r));
  return r.value;
};
const no = <T>(r: SuppliedHistoryResult<T>): string => (r.ok ? 'ok' : `${r.status}:${r.issue.code}`);
const publish = (history: unknown, over: Record<string, unknown> = {}) => withStore(w.ws, (store) => publishSuppliedHistory({ store, history, derivation: w.derivation, profile: PROFILE, ...over }));
const verify = (ref: CanonicalRef, rec: unknown, build = BUILD) => withStore(w.ws, (store) => verifySuppliedHistory({ store, suppliedHistory: ref, record: rec, build }));
const need = (ref: CanonicalRef, over: Record<string, unknown> = {}, answers: ReadonlyMap<string, Uint8Array> = new Map()) =>
  withStore(w.ws, (s) => requireVerifiedHistory({ store: answering(s, answers), verification: ref, suppliedHistory: supplied, profile: PROFILE, build: BUILD, ...over }));
const open = (ref: CanonicalRef, answers: ReadonlyMap<string, Uint8Array> = new Map()) => withStore(w.ws, (s) => openSuppliedHistory({ store: answering(s, answers), suppliedHistory: ref }));

beforeAll(async () => {
  w = await storedHistoryWorld(path.join(scratch, 'main'));
  const p = got(await publish(straight()));
  [supplied, manifest] = [p.ref, p.manifest];
  const v = got(await verify(supplied, recordTransitionHistory(straight(), CTX)));
  [verification, record] = [v.ref, v.record];
});

/** A one-request environment over a published seed, and a history of it; only its form matters here. */
async function seedWorld(name: string, contract: typeof GROUP_OVERLAY_ADAPTER_SCHEMA | typeof M1_OVERLAY_ADAPTER_SCHEMA, missing: readonly string[] = []) {
  const seeds = await publishSeeds(path.join(scratch, name, 'ws'), path.join(scratch, name, 'fx'), 'app', {}, missing);
  const output = contract === GROUP_OVERLAY_ADAPTER_SCHEMA ? seeds.group : seeds.m1;
  const seed = contract === GROUP_OVERLAY_ADAPTER_SCHEMA ? { contract, output: seeds.group, groupManifest: seeds.groupManifest } : { contract, output: seeds.m1, runId: seeds.runId };
  const h = await withStore(seeds.ws, (store) => publishOverlayAncestry({ store, seed, writeSets: [], allowUnavailableDocuments: missing.length > 0 }));
  if (!h.ok) throw new Error(JSON.stringify(h.issues));
  const world = { ...HW, state: output.state, o0: output.overlay, o1: output.overlay, support: { state: output.state, overlays: [output.overlay], assessment: null } };
  const env = after(world, created(world), opening(output.overlay, 'r1', []));
  const environment = { ref: await storeIn(seeds.ws, JSON.parse(JSON.stringify(env))), environmentDigest: env.environmentDigest };
  const derivation = await storeIn(seeds.ws, { schema: ENVIRONMENT_DERIVATION_SCHEMA, environment, parent: null, overlays: { ancestry: h.value.ref, finalOverlay: await storeIn(seeds.ws, h.value.finalOverlay) }, policy: null });
  return { ws: seeds.ws, derivation, history: historyDoc([assumeStep('s1', LONG_TERM(BOB))], BOB, { pre: { environmentDigest: env.environmentDigest, overlayDigest: output.overlay.overlayDigest } }) };
}

describe('a supplied history in the store', () => {
  it('names the history and every component of its context', () => {
    expect(manifest).toEqual({
      schema: 'stratovigil.supplied-history/v0.1',
      history: rawOf(straight()).ref,
      context: {
        derivation: w.derivation,
        environmentDigest: HENV.environmentDigest,
        stateDigest: M1.state.stateDigest,
        adapterOutput: rawOf(M1).ref,
        startOverlay: { overlayDigest: M1.overlay.overlayDigest, generation: 0 },
        finalOverlayDigest: O[3]?.overlayDigest,
        assessmentDigest: HW.assessment.assessmentDigest,
        seedCoverage: 'complete',
        initialIdentity: BOB,
      },
      profile: PROFILE,
    });
    expect(supplied).toEqual(rawOf(manifest).ref);
    expect(Object.isFrozen(manifest) && Object.isFrozen(manifest.context)).toBe(true);
  });

  it('is opened with a context rebuilt from the store', async () => {
    const o = got(await open(supplied));
    expect(o.manifest).toEqual(manifest);
    expect(o.history).toEqual(straight());
    expect(recordTransitionHistory(o.history, o.context)).toEqual(recordTransitionHistory(straight(), CTX));
    expect(got(await publish(straight())).ref).toEqual(supplied);
  });

  it('is refused when it is not a history, is too large, or is of another context', async () => {
    expect(no(await publish({ ...straight(), extra: 1 }))).toBe('inconsistent:malformed-history');
    expect(no(await publish({ ...straight(), steps: [] }))).toBe('inconsistent:malformed-history');
    expect(no(await publish({ ...straight(), historyId: undefined }))).toBe('inconsistent:malformed-history');
    expect(no(await publish(historyDoc([{ pad: 'x'.repeat(TRANSITION_HISTORY_LIMITS.maxSerializedBytes) }])))).toBe('bounds:limit');
    expect(no(await publish(historyDoc([assumeStep('s1', LONG_TERM(BOB))], BOB, {}, SENV)))).toBe('inconsistent:context-mismatch');
    expect(no(await publish(historyDoc([assumeStep('s1', LONG_TERM(BOB))], BOB, { pre: { environmentDigest: HENV.environmentDigest, overlayDigest: 'f'.repeat(64) } })))).toBe('inconsistent:context-mismatch');
    expect(no(await publish(straight(), { profile: { schema: 'stratovigil.fragment-profile/v9', digest: PROFILE.digest } }))).toBe('inconsistent:invalid-request');
    expect(no(await publish(straight(), { derivation: { ...w.derivation, kind: 'raw' } }))).toBe('inconsistent:invalid-request');
    expect(no(await publish(straight(), { derivation: { ...w.derivation, sha256: 'f'.repeat(64) } }))).toBe('insufficient-evidence:context');
  });

  it('is measured as a whole, before it is decoded', async () => {
    // Every string is within its own bound; only the total is not.
    const pad = Array.from({ length: Math.ceil(TRANSITION_HISTORY_LIMITS.maxSerializedBytes / 4000) }, () => 'x'.repeat(4000));
    const r = await publish(historyDoc([{ pad }]));
    expect(r).toMatchObject({ ok: false, status: 'bounds', issue: { code: 'limit', message: `the history exceeds ${String(TRANSITION_HISTORY_LIMITS.maxSerializedBytes)} bytes` } });
  });

  it('writes nothing when it is refused', async () => {
    const bad = historyDoc([assumeStep('s-none', LONG_TERM(BOB))], BOB, {}, SENV);
    await publish(bad);
    expect((await withStore(w.ws, (s) => s.read(rawOf(bad).ref))).ok).toBe(false);
  });

  it('is refused when the store answers with another reference', async () => {
    const r = await withStore(w.ws, (s) =>
      publishSuppliedHistory({ store: { ...answering(s), putCanonical: () => Promise.resolve({ ok: true as const, value: { kind: 'canonical' as const, sha256: 'f'.repeat(64), size: 1 } }) }, history: straight(), derivation: w.derivation, profile: PROFILE }),
    );
    expect(no(r)).toBe('inconsistent:store');
  });

  it('is refused over a group seed, whose adapter output the history checker does not read', async () => {
    const { ws, derivation, history } = await seedWorld('group', GROUP_OVERLAY_ADAPTER_SCHEMA);
    expect(no(await withStore(ws, (store) => publishSuppliedHistory({ store, history, derivation, profile: PROFILE })))).toBe('unsupported:seed-contract');
  });

  it('records partial coverage of the seed, only when the caller allows it', async () => {
    const { ws, derivation, history } = await seedWorld('partial', M1_OVERLAY_ADAPTER_SCHEMA, ['p/absent.json']);
    const over = { history, derivation, profile: PROFILE };
    expect(no(await withStore(ws, (store) => publishSuppliedHistory({ store, ...over })))).toBe('insufficient-evidence:context');
    const p = got(await withStore(ws, (store) => publishSuppliedHistory({ store, ...over, allowUnavailableDocuments: true })));
    expect([p.manifest.context.seedCoverage, p.manifest.context.assessmentDigest]).toEqual(['partial', null]);
    expect(got(await withStore(ws, (store) => openSuppliedHistory({ store, suppliedHistory: p.ref }))).manifest).toEqual(p.manifest);
    const claimed = await storeIn(ws, { ...p.manifest, context: { ...p.manifest.context, seedCoverage: 'complete' } });
    expect(no(await withStore(ws, (store) => openSuppliedHistory({ store, suppliedHistory: claimed })))).toBe('insufficient-evidence:context');
  });
});

describe('an altered supplied-history manifest', () => {
  const altered = async (change: (m: Record<string, unknown> & { context: Record<string, unknown> }) => void): Promise<string> => {
    const m = JSON.parse(JSON.stringify(manifest)) as Record<string, unknown> & { context: Record<string, unknown> };
    change(m);
    return no(await open(await storeIn(w.ws, m)));
  };

  it.each([
    ['environmentDigest', 'f'.repeat(64)],
    ['stateDigest', 'f'.repeat(64)],
    ['finalOverlayDigest', 'f'.repeat(64)],
    ['assessmentDigest', null],
    ['seedCoverage', 'partial'],
    ['initialIdentity', OLD],
    ['startOverlay', { overlayDigest: 'f'.repeat(64), generation: 0 }],
    ['startOverlay', { overlayDigest: M1.overlay.overlayDigest, generation: 1 }],
    ['adapterOutput', { kind: 'canonical', sha256: 'f'.repeat(64), size: 10 }],
  ])('is refused with another %s', async (field, value) => {
    expect(await altered((m) => (m.context[field] = value))).toBe('inconsistent:context-mismatch');
  });

  it('is refused with another derivation, or with a history of another context', async () => {
    const other = await w.derive(after(HW, created(HW), opening(O[0] as never, 'r1', [D(F.doc, val(DOC))])));
    expect(await altered((m) => (m.context['derivation'] = other))).toBe('inconsistent:context-mismatch');
    const foreign = await storeIn(w.ws, historyDoc([assumeStep('s1', LONG_TERM(BOB))], BOB, {}, SENV));
    expect(await altered((m) => (m['history'] = foreign))).toBe('inconsistent:context-mismatch');
  });

  it('is refused when malformed, of another version, oversized, missing or not the referenced bytes', async () => {
    expect(await altered((m) => (m['extra'] = true))).toBe('inconsistent:malformed-manifest');
    expect(await altered((m) => delete m['profile'])).toBe('inconsistent:malformed-manifest');
    expect(await altered((m) => (m['schema'] = 'stratovigil.supplied-history/v0.9'))).toBe('unsupported:manifest-version');
    expect(await altered((m) => (m['history'] = { kind: 'canonical', sha256: 'e'.repeat(64), size: 12 }))).toBe('insufficient-evidence:history-unavailable');
    expect(await altered((m) => (m['history'] = { kind: 'canonical', sha256: 'e'.repeat(64), size: TRANSITION_HISTORY_LIMITS.maxSerializedBytes + 1 }))).toBe('bounds:limit');
    expect(no(await open({ kind: 'canonical', sha256: 'e'.repeat(64), size: 12 }))).toBe('insufficient-evidence:manifest-unavailable');
    expect(no(await open({ kind: 'canonical', sha256: supplied.sha256, size: SUPPLIED_HISTORY_LIMITS.maxManifestBytes + 1 }))).toBe('bounds:limit');
    expect(no(await open(supplied, new Map([[supplied.sha256, rawOf({ ...manifest, profile: { ...PROFILE, digest: 'f'.repeat(64) } }).bytes]])))).toBe('inconsistent:manifest-mismatch');
    expect(no(await open(supplied, new Map([[manifest.history.sha256, rawOf({ ...straight(), historyId: 'h-9' }).bytes]])))).toBe('inconsistent:history-mismatch');
    const spaced = new TextEncoder().encode(`${new TextDecoder().decode(rawOf(manifest).bytes)}\n`);
    const ref: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(spaced), size: spaced.byteLength };
    expect(no(await open(ref, new Map([[ref.sha256, spaced]])))).toBe('inconsistent:malformed-manifest');
  });
});

describe('a verification record', () => {
  it('binds the supplied history, the engine record, the context, the versions and the build', () => {
    expect(record).toMatchObject({
      suppliedHistory: supplied,
      history: manifest.history,
      engineRecord: rawOf(recordTransitionHistory(straight(), CTX)).ref,
      context: manifest.context,
      profile: PROFILE,
      versions: { engine: { checker: '0.3.0' }, historyVerifier: '0.4.0', environmentDerivationVerifier: '0.1.0' },
      build: BUILD,
      outcome: 'consistent',
      status: 'VERIFIED',
      authorization: 'not-established',
    });
    expect(record.checks.every((c) => c.status === 'pass')).toBe(true);
    expect(verification).toEqual(rawOf(record).ref);
  });

  it('is written also when verification fails, and is then not usable', async () => {
    const good = recordTransitionHistory(straight(), CTX);
    const v = got(await verify(supplied, { ...good, recordDigest: 'f'.repeat(64) }));
    expect(v.record.status).toBe('FAILED');
    expect(no(await need(v.ref))).toBe('inconsistent:not-verified');
    const other = got(await verify(supplied, recordTransitionHistory({ ...straight(), historyId: 'h-2' }, CTX)));
    expect([other.record.status, no(await need(other.ref))]).toEqual(['FAILED', 'inconsistent:not-verified']);
  });

  it('refuses an engine record that is not one', async () => {
    expect(no(await verify(supplied, null))).toBe('inconsistent:malformed-engine-record');
    expect(no(await verify(supplied, { ...recordTransitionHistory(straight(), CTX), extra: 1 }))).toBe('inconsistent:malformed-engine-record');
  });

  it('keeps a verified record that is not consistent as it is', async () => {
    const h = historyDoc([assumeStep('s1', LONG_TERM(BOB), { target: OLD })]);
    const s = got(await publish(h));
    const v = got(await verify(s.ref, recordTransitionHistory(h, CTX)));
    const u = got(await need(v.ref, { suppliedHistory: s.ref }));
    expect([u.record.status, u.record.outcome, u.engineRecord.conclusion.outcome]).toEqual(['VERIFIED', 'unknown', 'unknown']);
  });
});

describe('the use of a verification record', () => {
  it('gives the history, the context and the engine record it was made for', async () => {
    const u = got(await need(verification));
    expect(u.reference).toEqual(verification);
    expect(u.record).toEqual(record);
    expect(u.history).toEqual(straight());
    expect(u.engineRecord).toEqual(recordTransitionHistory(straight(), CTX));
    expect(u.context.environment.environmentDigest).toBe(HENV.environmentDigest);
    expect(Object.isFrozen(u) && Object.isFrozen(u.record)).toBe(true);
  });

  it('is refused under another history, profile or build', async () => {
    const h2 = historyDoc([assumeStep('s1', LONG_TERM(BOB)), opStep('o1', S1, opClaim(1))]);
    const s2 = got(await publish(h2));
    expect(no(await need(verification, { suppliedHistory: s2.ref }))).toBe('inconsistent:other-history');
    expect(no(await need(verification, { profile: { ...PROFILE, digest: 'f'.repeat(64) } }))).toBe('inconsistent:other-profile');
    for (const change of [{ distributionSha256: 'c'.repeat(64) }, { lockfileSha256: 'c'.repeat(64) }, { product: 'other@1' }, { evaluatorIntegrity: 'sha512-x' }, { verifierVersion: '0.2.0' }])
      expect(no(await need(verification, { build: { ...BUILD, ...change } }))).toBe('inconsistent:stale-build');
  });

  it('is refused when forged: another context, versions, outcome, checks, history or engine record', async () => {
    const forged = async (change: (r: Record<string, unknown> & { context: Record<string, unknown> }) => void): Promise<string> => {
      const r = JSON.parse(JSON.stringify(record)) as Record<string, unknown> & { context: Record<string, unknown> };
      change(r);
      return no(await need(await storeIn(w.ws, r)));
    };
    expect(await forged((r) => (r.context['stateDigest'] = 'f'.repeat(64)))).toBe('inconsistent:context-mismatch');
    expect(await forged((r) => (r['history'] = { kind: 'canonical', sha256: 'f'.repeat(64), size: 3 }))).toBe('inconsistent:not-reproduced');
    expect(await forged((r) => (r['versions'] = { ...record.versions, historyVerifier: '0.2.0' }))).toBe('inconsistent:stale-version');
    expect(await forged((r) => (r['versions'] = { ...record.versions, environmentDerivationVerifier: '0.0.9' }))).toBe('inconsistent:stale-version');
    expect(await forged((r) => (r['versions'] = { ...record.versions, engine: { ...record.versions.engine, checker: '0.2.0' } }))).toBe('inconsistent:not-reproduced');
    expect(await forged((r) => (r['outcome'] = 'unknown'))).toBe('inconsistent:not-reproduced');
    expect(await forged((r) => (r['checks'] = record.checks.slice(1)))).toBe('inconsistent:not-reproduced');
    expect(await forged((r) => (r['authorization'] = 'established'))).toBe('inconsistent:malformed-verification');
    expect(await forged((r) => (r['schema'] = 'stratovigil.history-verification-record/v0.9'))).toBe('unsupported:verification-version');
    expect(await forged((r) => (r['engineRecord'] = { kind: 'canonical', sha256: 'f'.repeat(64), size: 9 }))).toBe('insufficient-evidence:engine-record-unavailable');
  });

  it('is refused when a failed verification is rewritten as VERIFIED', async () => {
    const bad = { ...recordTransitionHistory(straight(), CTX), recordDigest: 'f'.repeat(64) };
    const v = got(await verify(supplied, bad));
    const rewritten = { ...v.record, status: 'VERIFIED', checks: v.record.checks.map((c) => ({ ...c, status: 'pass' })) };
    expect(no(await need(await storeIn(w.ws, rewritten)))).toBe('inconsistent:not-reproduced');
  });

  it('is refused when it is missing, oversized or answered with other bytes', async () => {
    expect(no(await need({ kind: 'canonical', sha256: 'e'.repeat(64), size: 5 }))).toBe('insufficient-evidence:verification-unavailable');
    expect(no(await need({ ...verification, size: SUPPLIED_HISTORY_LIMITS.maxVerificationBytes + 1 }))).toBe('bounds:limit');
    expect(no(await need(verification, {}, new Map([[verification.sha256, rawOf({ ...record, outcome: 'unknown' }).bytes]])))).toBe('inconsistent:verification-mismatch');
    expect(no(await need(verification, {}, new Map([[record.engineRecord.sha256, rawOf({}).bytes]])))).toBe('inconsistent:engine-record-mismatch');
    expect(no(await need(null as never))).toBe('inconsistent:invalid-request');
  });
});
