// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * State freshness (M4a) of adapter-derived states, contracts v0.1 and v0.2:
 * the analysis time is that of the adapter input, what an adapter recorded
 * as unavailable stays unavailable, and a structural check is reported as
 * such. Synthetic worlds only.
 */
import { describe, expect, it } from 'vitest';
import { GROUP_OVERLAY_ADAPTER_SCHEMA, M1_OVERLAY_ADAPTER_SCHEMA, type EvidenceState, type GroupOverlayAdapterOutput, type M1OverlayAdapterOutput, type StateOverlay } from '../../src/domain/index.js';
import { adaptGroupEvidence, assessAdapterFreshness, listSlots, listSlotsAsOf, serializeGroupAdapterOutput, serializeM1AdapterOutput, viewSlot, viewSlotAsOf, type AdapterFreshness } from '../../src/evidence/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { got, policyDoc, refused, type PolicyParts } from './freshness-world.js';
import { CONFIG, FRESH, G, STALE, U, World, gid, review, uid } from './group-world.js';
import { AS_OF, obs } from './helpers.js';
import { POLICY, adapted, copy, docSlot, inlineListing, listingContent, roleObs, world } from './m1-adapter-world.js';
import { ok } from './overlay-world.js';

const DAY = 86_400;
const WIDEST = { defaultMaxAgeSeconds: 365 * DAY, futureToleranceSeconds: DAY };

/** One role with a current inline policy `p1`, one whose observation was too old for the snapshot, and a complete listing. */
const M1 = world([roleObs(), docSlot('d1', 'p1', 'a.json'), docSlot('d2', 'old', 'a.json', { at: '2026-11-01T00:00:00Z' }), obs({ id: 'l1', subject: inlineListing(), content: listingContent(['p1', 'old']) })], { 'a.json': POLICY });
const V1: M1OverlayAdapterOutput = adapted(M1);

/** The same M1 evidence with a group whose member listing was too old and whose inline listing was not. */
const V2: GroupOverlayAdapterOutput = (() => {
  const w = new World();
  w.group(G('ops'), gid(1));
  w.user(U('alice'), uid(1));
  w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }], { at: STALE });
  w.inlineListing(G('ops'), ['i1'], { at: FRESH });
  const evidence = review(w).evidence;
  const r = adaptGroupEvidence({ m1: M1, group: { evidence, bundleBytes: new TextEncoder().encode(JSON.stringify(w.bundle())), config: CONFIG, documents: w.documents } });
  if (!r.ok) throw new Error(JSON.stringify(r.issues.slice(0, 3)));
  return r.value;
})();

const policy = (parts: PolicyParts = {}): Record<string, unknown> => policyDoc({ asOf: AS_OF, defaultMaxAgeSeconds: 7 * DAY, ...parts });

/** The output changed and sealed again with its own digest. */
function resealed<T extends { readonly artifactDigest: string }>(o: T, change: (c: T) => void): T {
  const body = copy(o);
  Reflect.deleteProperty(body, 'artifactDigest');
  change(body);
  const d = canonicalDigest(body);
  if (!d.ok) throw new Error(d.error);
  return { ...body, artifactDigest: d.value };
}

const pages = (overlay: StateOverlay, base: EvidenceState): { owner: unknown; slotClass: string; after: null; limit: number }[] => overlay.listings.map((l) => ({ owner: l.owner, slotClass: l.slotClass, after: null, limit: 256 })).filter((q) => listSlots(overlay, base, q).ok);

describe('adapter freshness', () => {
  it.each([
    ['v0.1', V1, M1_OVERLAY_ADAPTER_SCHEMA],
    ['v0.2', V2, GROUP_OVERLAY_ADAPTER_SCHEMA],
  ] as const)('%s: assesses the state of the output at its analysis time, and claims a structural check only', (_name, output, contract) => {
    for (const o of [output, copy(output)]) {
      const f = got(assessAdapterFreshness(o, policy()));
      expect(f.basis).toBe('structurally-validated');
      expect(f.adapter).toEqual({ contract, artifactDigest: output.artifactDigest, analysisAsOf: AS_OF });
      expect(f).not.toHaveProperty('lineage');
      expect(f.assessment.state.stateDigest).toBe(output.state.stateDigest);
      expect(f.assessment.records).toHaveLength(output.state.records.length);
    }
  });

  it.each([
    ['v0.1', V1],
    ['v0.2', V2],
  ] as const)('%s: with the maximum age of the normalization, the views hold what the untimed views hold', (_name, output) => {
    const f = got(assessAdapterFreshness(output, policy()));
    for (const b of f.overlay.bindings) {
      const untimed = ok(viewSlot(f.overlay, f.state, b.slot));
      const timed = got(viewSlotAsOf(f.overlay, f.state, f.assessment, b.slot));
      expect({ status: timed.current.status, value: timed.current.value }).toEqual({ status: untimed.observed.status, value: untimed.observed.value });
      expect(timed.resolved).toEqual(untimed.resolved);
    }
    const queries = pages(f.overlay, f.state);
    expect(queries.length).toBeGreaterThan(0);
    for (const q of queries) expect(got(listSlotsAsOf(f.overlay, f.state, f.assessment, q)).listing.completeness).toBe(ok(listSlots(f.overlay, f.state, q)).completeness);
  });

  it.each([
    ['v0.1', V1],
    ['v0.2', V2],
  ] as const)('%s: no policy makes available what the adapter recorded as unavailable', (_name, output) => {
    const missing = output.state.records.filter((r) => r.observation.status === 'unavailable');
    expect(missing.length).toBeGreaterThan(0);
    const f = got(assessAdapterFreshness(output, policy({ ...WIDEST })));
    // The records are recent enough for this policy, and still hold no value.
    for (const r of missing) expect(f.assessment.records.find((e) => e.recordId === r.recordId)?.freshness).toBe('fresh');
    const attributes = new Set(missing.map((r) => JSON.stringify(r.key)));
    const affected = f.overlay.bindings.filter((b) => attributes.has(JSON.stringify(b.key)));
    expect(affected.length).toBeGreaterThan(0);
    for (const b of affected) {
      const v = got(viewSlotAsOf(f.overlay, f.state, f.assessment, b.slot));
      const ids = new Set(missing.map((r) => r.recordId));
      expect(v.current.key?.records.some((id) => ids.has(id))).toBe(false);
      expect(v.current.status).toBe(v.observed.status);
    }
    for (const q of pages(f.overlay, f.state)) expect(got(listSlotsAsOf(f.overlay, f.state, f.assessment, q)).listing.completeness).toBe(ok(listSlots(f.overlay, f.state, q)).completeness);
  });

  it('v0.2: a shorter maximum age for one source leaves the records of the other source as they are', () => {
    const f = got(assessAdapterFreshness(V2, policy({ perSource: [{ sourceId: 'syn', maxAgeSeconds: 3600 }] })));
    const of = (sourceId: string): Set<string> => new Set(f.assessment.records.filter((r) => r.sourceId === sourceId).map((r) => r.freshness));
    expect(of('syn')).toEqual(new Set(['stale']));
    expect(of('api')).toContain('fresh');
    const declared = f.overlay.listings.filter((l) => l.completeness === 'complete');
    expect(declared.map((l) => l.slotClass).sort()).toEqual(['group-inline-policy', 'identity-inline']);
    for (const l of declared) {
      const page = got(listSlotsAsOf(f.overlay, f.state, f.assessment, { owner: l.owner, slotClass: l.slotClass, after: null, limit: 1 }));
      expect(page.listing.completeness, l.slotClass).toBe(l.slotClass === 'identity-inline' ? 'complete' : 'incomplete');
    }
  });

  it.each([
    ['v0.1', V1],
    ['v0.2', V2],
  ] as const)('%s: refuses another analysis time, earlier or later, and accepts the same instant in another text', (_name, output) => {
    for (const asOf of ['2026-12-01T00:00:00.001Z', '2026-11-30T23:59:59Z', '2027-01-01T00:00:00Z']) {
      const r = assessAdapterFreshness(output, policy({ asOf }));
      expect(refused(r)).toEqual(['analysis-time-mismatch']);
    }
    expect(got(assessAdapterFreshness(output, policy({ asOf: '2026-12-01T00:00:00.000Z' }))).adapter.analysisAsOf).toBe(AS_OF);
  });

  it('v0.2: compares the time of the group evidence and that of the embedded M1 output', () => {
    // A sealed output that names another group time passes the checks of its contract, which do not compare the two.
    const other = '2026-12-02T00:00:00Z';
    const forged = resealed(V2, (c) => {
      (c.input.group as { analysisAsOf: string }).analysisAsOf = other;
    });
    for (const [asOf, pointer] of [[AS_OF, '/input/group/analysisAsOf'], [other, '/m1/input/analysisAsOf']] as const) {
      expect(assessAdapterFreshness(forged, policy({ asOf }))).toMatchObject({ ok: false, issues: [{ code: 'analysis-time-mismatch', pointer }] });
    }
  });

  it('refuses invalid outputs, other contracts, other values and invalid policies', () => {
    expect(refused(assessAdapterFreshness({ ...copy(V1), artifactDigest: '0'.repeat(64) }, policy()))).toEqual(['adapter-rejected']);
    expect(refused(assessAdapterFreshness({ ...copy(V2), artifactDigest: '0'.repeat(64) }, policy()))).toEqual(['adapter-rejected']);
    expect(refused(assessAdapterFreshness({ ...copy(V1), schema: 'stratovigil.m1-overlay-adapter/v9.0' }, policy()))).toEqual(['unsupported-version']);
    for (const v of [null, 'x', V1.state, {}]) expect(refused(assessAdapterFreshness(v, policy()))).toEqual(['unsupported-version']);
    expect(refused(assessAdapterFreshness(V1, policy({ defaultMaxAgeSeconds: -1 })))).toEqual(['malformed']);
    expect(refused(assessAdapterFreshness(V1, policy({ perSource: [{ sourceId: 'syn', maxAgeSeconds: 1 }] })))).toEqual(['unknown-source']);
  });

  it('changes neither output, and gives frozen, equal results', () => {
    const v1 = serializeM1AdapterOutput(V1);
    const v2 = serializeGroupAdapterOutput(V2);
    const results: AdapterFreshness[] = [V1, V2].map((o) => got(assessAdapterFreshness(o, policy())));
    expect([V1, V2].map((o) => got(assessAdapterFreshness(o, policy())))).toEqual(results);
    for (const r of results) for (const part of [r, r.adapter, r.output, r.assessment]) expect(Object.isFrozen(part)).toBe(true);
    expect([serializeM1AdapterOutput(V1), serializeGroupAdapterOutput(V2)]).toEqual([v1, v2]);
  });
});
