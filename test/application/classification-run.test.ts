// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Stored classifications (M4c): what is stored is what was classified, and a
 * stored classification is used only for the consumer's own inputs, profile
 * and build, after it was verified again. Synthetic requests and histories.
 */
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import type { ClassificationRunResult } from '../../src/application/classification-objects.js';
import { publishHistoryClassification, publishRequestClassification, type HistoryClassificationPublication, type RequestClassificationPublication } from '../../src/application/classification-run.js';
import { requireClassification, type ClassificationRequirement } from '../../src/application/classification-use.js';
import { REQUEST_SPEC_SCHEMA, type BuildIdentity, type CanonicalRef, type ClassificationRunManifest, type RequestSpec } from '../../src/domain/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import type { ArtifactStore } from '../../src/ports/index.js';
import { A1 } from '../evidence/helpers.js';
import { LONG_TERM, S1, assumeStep, historyDoc, straight } from '../validation/history-world.js';
import { BOB, M1_EVIDENCE, TWIN } from '../validation/operation-world.js';
import { CALLER, TARGET, allow, assumed, deny, doc, environment, supplied, trusts, type Case } from '../verification/request-world.js';
import { suppliedByUser, type GroupCase } from '../verification/group-request-world.js';
import { withStore } from './ancestry-world.js';
import { BUILD as HISTORY_BUILD, PROFILE, rawOf, storeHistory, storedHistoryWorld, type StoredHistory, type StoredHistoryWorld } from './stored-history-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 180_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
const BUILD: BuildIdentity = { ...HISTORY_BUILD, verifierVersion: '0.1.0/0.1.0' };
const OTHER = 'c'.repeat(64);
const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-classification-'));
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(async () => {
  await evaluator.dispose();
  rmSync(scratch, { recursive: true, force: true });
});

/** The documents of a synthetic world, and a map for what is stored: a test can put any bytes there. */
interface Shelf extends ArtifactStore {
  readonly own: Map<string, Uint8Array>;
}
function shelf(base: ArtifactStore): Shelf {
  const own = new Map<string, Uint8Array>();
  const never = (): never => {
    throw new Error('not used');
  };
  return {
    own,
    read: (ref) => {
      const bytes = own.get(ref.sha256);
      return bytes === undefined ? base.read(ref) : Promise.resolve({ ok: true, value: bytes });
    },
    putCanonical: (value) => {
      const { ref, bytes } = rawOf(value);
      own.set(ref.sha256, bytes);
      return Promise.resolve({ ok: true, value: ref });
    },
    putRaw: never,
    verify: never,
    publishRun: never,
    readRun: never,
    listRuns: never,
    dispose: () => Promise.resolve(),
  };
}

const value = <T,>(r: ClassificationRunResult<T>): T => {
  if (!r.ok) throw new Error(`${r.issue.code}: ${r.issue.message}`);
  return r.value;
};
const code = (r: ClassificationRunResult<unknown>): string => (r.ok ? 'ok' : r.issue.code);

interface Stored {
  readonly store: Shelf;
  readonly ref: CanonicalRef;
  readonly manifest: ClassificationRunManifest;
}
const publication = (c: Case): RequestClassificationPublication & { readonly store: Shelf } => {
  const input = supplied(c, evaluator);
  return { ...input, store: shelf(input.store), build: BUILD };
};
async function publish(c: Case): Promise<Stored> {
  const p = publication(c);
  return { store: p.store, ...value(await publishRequestClassification(p)) };
}
const require_ = (s: Stored, over: Partial<ClassificationRequirement> = {}): ReturnType<typeof requireClassification> => requireClassification({ store: s.store, manifest: s.ref, inputs: s.manifest.inputs, profile: PROFILE, build: BUILD, evaluator, ...over });
/** The same store with another manifest, whose digest is its own. */
const forged = (s: Stored, change: object): Stored => {
  const { ref, bytes } = rawOf({ ...s.manifest, ...change });
  s.store.own.set(ref.sha256, bytes);
  return { store: s.store, ref, manifest: { ...s.manifest, ...change } };
};
const add = (s: Stored, v: unknown): CanonicalRef => {
  const { ref, bytes } = rawOf(v);
  s.store.own.set(ref.sha256, bytes);
  return ref;
};
const object = (s: Stored, ref: CanonicalRef): Record<string, unknown> => JSON.parse(new TextDecoder().decode(s.store.own.get(ref.sha256))) as Record<string, unknown>;

describe('a stored request classification', () => {
  const ip = { IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } };
  const cases: Readonly<Record<string, Case>> = {
    VALIDATED: {},
    REJECTED: { inline: { a: doc(allow(), deny()) } },
    CONDITIONAL: { inline: { a: doc(allow(ip)) }, trust: doc(trusts(ip)), spec: { declaredContext: [environment('aws:SourceIp', 'network')] } },
    UNKNOWN: { inline: { a: doc(allow({ StringEqualsIgnoreCase: { 'aws:PrincipalTag/team': 'x' } })) } },
  };
  it.each(Object.entries(cases))('is given back after it was verified again: %s', async (outcome, c) => {
    const s = await publish(c);
    const r = value(await require_(s));
    expect([s.manifest.outcome, r.outcome, r.exposed.outcome, r.uncertainty.outcome, r.scope]).toEqual([outcome, outcome, outcome, outcome, 'request']);
    expect([r.manifest, r.manifest.authorization]).toEqual([s.manifest, 'not-established']);
    expect(rawOf(r.exposed.classification).ref).toEqual(s.manifest.classification);
  });

  it('keeps in its report which evidence was in conflict', async () => {
    const role = { arn: CALLER, type: 'role', boundary: null } as const;
    const target = { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null } as const;
    const s = await publish({ world: { principals: [{ ...role, inline: { ask: doc(allow()) } }, { ...role, inline: { ask: doc(deny()) } }, target] } });
    expect((object(s, s.manifest.uncertainty) as { entries: { class: string }[] }).entries.map((e) => e.class)).toContain('contradictory-observations');
    expect(value(await require_(s)).outcome).toBe('UNKNOWN');
  });

  it('is about what was supplied when the call was made', async () => {
    const p = publication({});
    const spec = structuredClone(p.spec) as { action: string };
    const before = rawOf(spec).ref;
    const pending = publishRequestClassification({ ...p, spec });
    spec.action = 'sts:TagSession';
    const { manifest } = value(await pending);
    expect([manifest.inputs.scope === 'request' && manifest.inputs.spec, manifest.outcome]).toEqual([before, 'VALIDATED']);
  });

  it('is not used for other inputs, another profile or another build', async () => {
    const s = await publish({});
    const other = await publish({ inline: { a: doc(deny()) } });
    const { inputs } = s.manifest;
    if (inputs.scope !== 'request' || other.manifest.inputs.scope !== 'request') throw new Error('scope');
    for (const k of ['snapshot', 'spec', 'domains'] as const) expect([k, code(await require_(s, { inputs: { ...inputs, [k]: { ...inputs[k], sha256: OTHER } } }))]).toEqual([k, 'other-inputs']);
    expect(code(await require_(s, { inputs: other.manifest.inputs }))).toBe('other-inputs');
    expect(code(await require_(s, { profile: { ...PROFILE, digest: OTHER } }))).toBe('other-profile');
    const profile = { ...PROFILE, digest: OTHER };
    expect(code(await require_(forged(s, { profile }), { profile }))).toBe('other-profile');
    expect(code(await require_(s, { build: { ...BUILD, distributionSha256: OTHER } }))).toBe('other-build');
  });

  it('is refused when an object is missing, replaced or not canonical', async () => {
    const s = await publish({ spec: { declaredContext: [assumed('aws:SourceIp', '203.0.113.1')] } });
    const { inputs } = s.manifest;
    if (inputs.scope !== 'request') throw new Error('scope');
    const refs = { manifest: s.ref, snapshot: inputs.snapshot, spec: inputs.spec, domains: inputs.domains, classification: s.manifest.classification, verification: s.manifest.verification, uncertainty: s.manifest.uncertainty };
    for (const [what, ref] of Object.entries(refs)) {
      const kept = s.store.own.get(ref.sha256);
      if (kept === undefined) throw new Error(what);
      s.store.own.delete(ref.sha256);
      expect([what, code(await require_(s))]).toEqual([what, 'object']);
      const changed = Uint8Array.from(kept);
      changed[changed.length - 1] = 0x20;
      s.store.own.set(ref.sha256, changed);
      expect([what, code(await require_(s))]).toEqual([what, 'object']);
      s.store.own.set(ref.sha256, kept);
    }
    expect(code(await require_(s))).toBe('ok');
    // The same value in as many bytes, with its members in another order: not what the reference names.
    const canonical = s.store.own.get(s.ref.sha256) ?? new Uint8Array();
    const reordered = new TextEncoder().encode(JSON.stringify(Object.fromEntries(Object.entries(object(s, s.ref)).reverse())));
    expect(reordered.byteLength).toBe(canonical.byteLength);
    s.store.own.set(s.ref.sha256, reordered);
    expect(await require_(s)).toMatchObject({ ok: false, issue: { code: 'object', message: 'the manifest is not the referenced object' } });
    s.store.own.set(s.ref.sha256, canonical);
    const spaced = new TextEncoder().encode(` ${new TextDecoder().decode(s.store.own.get(s.ref.sha256))}`);
    const ref: CanonicalRef = { kind: 'canonical', sha256: sha256Hex(spaced), size: spaced.byteLength };
    s.store.own.set(ref.sha256, spaced);
    expect(await require_(s, { manifest: ref })).toMatchObject({ ok: false, issue: { code: 'object', message: 'the manifest is not in canonical form' } });
  });

  it('is refused when the manifest is oversized, of another version or malformed', async () => {
    const s = await publish({});
    expect(code(await require_(s, { manifest: { ...s.ref, size: 64 * 1024 + 1 } }))).toBe('limit');
    expect(code(await require_(forged(s, { schema: 'stratovigil.classification-run/v0.1' })))).toBe('manifest-version');
    expect(code(await require_({ ...forged(s, { schema: 'stratovigil.run-manifest/v0.1' }), manifest: s.manifest }))).toBe('malformed-manifest');
    expect(code(await require_(forged(s, { authorization: 'established' })))).toBe('malformed-manifest');
    expect(code(await require_({ ...s, ref: add(s, null) }))).toBe('malformed-manifest');
    expect(code(await require_(forged(s, { classification: { ...s.manifest.classification, size: 64 * 1024 * 1024 + 1 } })))).toBe('limit');
  });

  it('of a user keeps the evidence about its groups, and is used only with that evidence', async () => {
    const by = async (c: GroupCase): Promise<Stored> => {
      const input = suppliedByUser(c, evaluator);
      const store = shelf(input.store);
      return { store, ...value(await publishRequestClassification({ ...input, store, build: BUILD })) };
    };
    const [granted, denied] = [await by({ ops: { ask: doc(allow()) } }), await by({ ops: { ask: doc(allow()), no: doc(deny()) } })];
    expect([value(await require_(granted)).outcome, value(await require_(denied)).outcome]).toEqual(['VALIDATED', 'REJECTED']);
    const { groups } = granted.manifest.inputs;
    if (groups === null || granted.manifest.inputs.scope !== 'request') throw new Error('no groups');
    for (const other of [null, denied.manifest.inputs.groups, { ...groups, output: { ...groups.output, sha256: OTHER } }]) {
      const inputs = { ...granted.manifest.inputs, groups: other };
      expect(code(await require_(granted, { inputs }))).toBe('other-inputs');
    }
    // A manifest that says so itself: the claim is not one of those inputs.
    const without = { inputs: { ...granted.manifest.inputs, groups: null } };
    expect(code(await require_(forged(granted, without)))).toBe('not-reproduced');
    for (const ref of [groups.evidence, groups.output]) {
      const kept = granted.store.own.get(ref.sha256) ?? new Uint8Array();
      granted.store.own.delete(ref.sha256);
      expect(code(await require_(granted))).toBe('object');
      granted.store.own.set(ref.sha256, kept);
    }
    expect(code(await require_(granted))).toBe('ok');
  });

  it('never believes a stored outcome, record or report', async () => {
    const s = await publish(cases['UNKNOWN'] ?? {});
    expect(code(await require_(forged(s, { outcome: 'VALIDATED' })))).toBe('not-reproduced');
    const record = object(s, s.manifest.verification);
    expect(code(await require_(forged(s, { verification: add(s, { ...record, evaluatorCalls: 7 }) })))).toBe('not-reproduced');
    const report = object(s, s.manifest.uncertainty);
    expect(code(await require_(forged(s, { uncertainty: add(s, { ...report, entries: [] }) })))).toBe('not-reproduced');
  });

  it('a claim of another request is refused, also with a record that says it was verified', async () => {
    const [allowed, denied] = [await publish({}), await publish({ inline: { a: doc(deny()) } })];
    for (const ref of [allowed.manifest.classification, allowed.manifest.verification, allowed.manifest.uncertainty]) add(denied, object(allowed, ref));
    const { classification, verification, uncertainty, outcome } = allowed.manifest;
    expect(code(await require_(forged(denied, { classification, verification, uncertainty, outcome })))).toBe('not-reproduced');
    // Verified honestly, the foreign claim has no outcome but UNKNOWN.
    expect(code(await require_(forged(denied, { classification, outcome: 'UNKNOWN' })))).toBe('not-reproduced');
    expect(code(await require_(forged(denied, { classification: add(denied, { claim: 'allowed' }) })))).toBe('object');
  });

  it('is not published when an input cannot be read or the store does not keep it', async () => {
    const p = publication({});
    expect(code(await publishRequestClassification({ ...p, spec: { action: undefined } }))).toBe('invalid-request');
    expect(code(await publishRequestClassification({ ...p, snapshot: {} as never }))).toBe('invalid-request');
    expect(code(await publishRequestClassification({ ...p, domains: {} as never }))).toBe('invalid-request');
    expect(code(await publishRequestClassification({ ...p, build: {} as never }))).toBe('invalid-request');
    expect(code(await publishRequestClassification({ ...p, spec: { schema: 'x' } }))).toBe('not-classified');
    expect(p.store.own.size).toBe(0);
    expect(code(await publishRequestClassification({ ...p, store: { ...p.store, putCanonical: () => Promise.resolve({ ok: false, error: { code: 'io', message: 'full' } }) } }))).toBe('store');
    expect(code(await publishRequestClassification({ ...p, store: { ...p.store, putCanonical: () => Promise.resolve({ ok: true, value: { kind: 'canonical', sha256: OTHER, size: 1 } }) } }))).toBe('store');
  });

  it('stores the manifest last', async () => {
    const p = publication({});
    const order: string[] = [];
    const store: ArtifactStore = { ...p.store, putCanonical: (v) => (order.push(String((v as { schema?: unknown }).schema)), p.store.putCanonical(v)) };
    value(await publishRequestClassification({ ...p, store }));
    expect([order.length, order.at(-1)]).toEqual([7, 'stratovigil.classification-run/v0.2']);
  });
});

describe('a stored history classification', () => {
  let w: StoredHistoryWorld;
  let plain: StoredHistory;
  let violated: StoredHistory;
  beforeAll(async () => {
    w = await storedHistoryWorld(scratch);
    plain = await storeHistory(w, straight());
    violated = await storeHistory(w, historyDoc([assumeStep('s1', LONG_TERM(BOB), { sourceIdentity: 'alice' }), assumeStep('s2', S1, { target: TWIN, sourceIdentity: 'carol' })]));
  });
  const SPEC: RequestSpec = { schema: REQUEST_SPEC_SCHEMA, requestId: 'req-s1', principalArn: `arn:aws:iam::${A1}:user/bob`, action: 'sts:AssumeRole', resourceArn: `arn:aws:iam::${A1}:role/app`, resourceAccountId: A1, sessionPolicy: { state: 'unknown' }, network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' }, declaredContext: [] };
  const input = (store: ArtifactStore, h: StoredHistory, over: Partial<HistoryClassificationPublication> = {}): HistoryClassificationPublication => ({ store, ...h, profile: PROFILE, build: HISTORY_BUILD, classificationBuild: BUILD, snapshot: M1_EVIDENCE.snapshot, requests: [{ stepId: 's1', spec: SPEC, domains: [] }], documents: [], evaluator, ...over });

  it('is given back after the history and the claim were verified again', async () => {
    await withStore(w.ws, async (store) => {
      for (const [h, requests, outcome] of [
        [plain, undefined, 'UNKNOWN'],
        [violated, [], 'REJECTED'],
      ] as const) {
        const { ref, manifest } = value(await publishHistoryClassification(input(store, h, requests === undefined ? {} : { requests })));
        const need: ClassificationRequirement = { store, manifest: ref, inputs: manifest.inputs, profile: PROFILE, build: BUILD, evaluator };
        const r = value(await requireClassification(need));
        expect([r.scope, r.outcome, manifest.outcome, r.uncertainty.scope]).toEqual(['history', outcome, outcome, 'history']);
        expect(rawOf(r.exposed.classification).ref).toEqual(manifest.classification);
        if (manifest.inputs.scope !== 'history') throw new Error('scope');
        for (const k of ['snapshot', 'suppliedHistory', 'historyVerification', 'requests', 'documents'] as const) expect([k, code(await requireClassification({ ...need, inputs: { ...manifest.inputs, [k]: { ...manifest.inputs[k], sha256: OTHER } } }))]).toEqual([k, 'other-inputs']);
        const historyBuild = { ...HISTORY_BUILD, distributionSha256: OTHER };
        expect(code(await requireClassification({ ...need, inputs: { ...manifest.inputs, historyBuild } }))).toBe('other-inputs');
        // A manifest that names a record of the history made by another build: the record itself is refused.
        const stale = await store.putCanonical({ ...manifest, inputs: { ...manifest.inputs, historyBuild } });
        if (!stale.ok) throw new Error('store');
        expect(code(await requireClassification({ ...need, manifest: stale.value, inputs: { ...manifest.inputs, historyBuild } }))).toBe('not-classified');
      }
    });
  });

  it('is refused under another history, and not published without a verified one', async () => {
    await withStore(w.ws, async (store) => {
      const a = value(await publishHistoryClassification(input(store, plain, { requests: [] })));
      const b = value(await publishHistoryClassification(input(store, violated, { requests: [] })));
      const mixed = await store.putCanonical({ ...a.manifest, classification: b.manifest.classification, verification: b.manifest.verification, uncertainty: b.manifest.uncertainty, outcome: b.manifest.outcome });
      if (!mixed.ok) throw new Error('store');
      expect(code(await requireClassification({ store, manifest: mixed.value, inputs: a.manifest.inputs, profile: PROFILE, build: BUILD, evaluator }))).toBe('not-reproduced');
      expect(code(await publishHistoryClassification(input(store, { ...plain, verification: violated.verification })))).toBe('not-classified');
      expect(code(await publishHistoryClassification(input(store, { ...plain, verification: {} as never })))).toBe('invalid-request');
      expect(code(await publishHistoryClassification(input(store, plain, { classificationBuild: {} as never })))).toBe('invalid-request');
      expect(code(await publishHistoryClassification(input(store, plain, { requests: {} as never })))).toBe('invalid-request');
      expect(code(await publishHistoryClassification(input(store, plain, { documents: {} as never })))).toBe('invalid-request');
    });
  });
});
