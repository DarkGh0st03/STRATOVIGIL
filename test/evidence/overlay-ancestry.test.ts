// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Generic part of overlay ancestry: replay of write sets over abstract
 * overlays, with no adapter and no store. Example tests, then properties over
 * random histories (determinism, binding of every step, immutability, the
 * cost bound).
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { OVERLAY_ANCESTRY_SCHEMA, type AncestryStep, type CanonicalRef, type SlotWrite, type StateOverlay } from '../../src/domain/index.js';
import { OVERLAY_REPLAY_LIMITS, applyWriteSetBytes, readFinalOverlay, readOverlayAncestry, replayCost, replayStep, type ReplayResult } from '../../src/evidence/index.js';
import { canonicalBytes, sha256Hex } from '../../src/foundation/index.js';
import { SCOPE, baseState, named, overlayOn, put, remove, single, writeSetDoc } from './overlay-world.js';

const bytesOf = (v: unknown): Uint8Array => {
  const c = canonicalBytes(v);
  if (!c.ok) throw new Error(c.error);
  return c.value;
};
const refOf = (bytes: Uint8Array): CanonicalRef => ({ kind: 'canonical', sha256: sha256Hex(bytes), size: bytes.byteLength });
function value<T>(r: ReplayResult<T>): T {
  if (!r.ok) throw new Error(`${r.code}: ${r.message}`);
  return r.value;
}
const code = <T>(r: ReplayResult<T>): string => (r.ok ? 'ok' : `${r.status}/${r.code}`);
function at<T>(list: readonly T[], i: number): T {
  const x = list.at(i);
  if (x === undefined) throw new Error(`no element ${String(i)}`);
  return x;
}

interface Recorded {
  readonly steps: readonly AncestryStep[];
  readonly bytes: readonly Uint8Array[];
  readonly overlays: readonly StateOverlay[];
}

/** Records a history: each list of writes is one write set, applied to the overlay before it. */
function record(seed: StateOverlay, writes: readonly (readonly SlotWrite[])[], prefix = 'w'): Recorded {
  const overlays = [seed];
  const steps: AncestryStep[] = [];
  const bytes: Uint8Array[] = [];
  writes.forEach((w, i) => {
    const parent = at(overlays, -1);
    const doc = bytesOf(writeSetDoc(parent.overlayDigest, `${prefix}${String(i)}`, [...w]));
    const child = value(applyWriteSetBytes(parent, doc));
    steps.push({ writeSet: refOf(doc), parent: parent.overlayDigest, child: child.overlayDigest });
    bytes.push(doc);
    overlays.push(child);
  });
  return { steps, bytes, overlays };
}

/** Replays steps over `seed`: the final overlay, or the first failing step with its code. */
function replay(seed: StateOverlay, steps: readonly AncestryStep[], bytes: readonly Uint8Array[]): StateOverlay | string {
  let overlay = seed;
  for (const [i, step] of steps.entries()) {
    const r = replayStep(overlay, step, at(bytes, i));
    if (!r.ok) return `${String(i)}: ${r.code}`;
    overlay = r.value;
  }
  return overlay;
}

const X = named('a', 'label', 'x');
const P = single('a');

describe('replay over an abstract overlay', () => {
  it('gives the recorded overlays again, with parent, generation and evidence state of the chain', () => {
    const base = baseState();
    const seed = overlayOn(base);
    const h = record(seed, [[put(X, 'one')], [remove(X), put(P, 'p')], [put(X, 'three')]]);
    const last = at(h.overlays, -1);
    expect(replay(seed, h.steps, h.bytes)).toEqual(last);
    h.overlays.slice(1).forEach((o, i) => {
      expect([o.parent, o.generation, o.base, o.layers.length]).toEqual([at(h.overlays, i).overlayDigest, i + 1, seed.base, i + 1]);
    });
    expect(value(readFinalOverlay(bytesOf(last), base))).toEqual(last);
    expect(replay(seed, [], [])).toBe(seed);
  });

  it('checks the claimed parent, the base of the write set and the claimed child apart', () => {
    const seed = overlayOn(baseState());
    const h = record(seed, [[put(X, 'one')], [put(X, 'two')]]);
    const [s0, s1, b0, b1, first] = [at(h.steps, 0), at(h.steps, 1), at(h.bytes, 0), at(h.bytes, 1), at(h.overlays, 1)];
    const zero = '0'.repeat(64);
    expect(code(replayStep(seed, s0, b0))).toBe('ok');
    expect(code(replayStep(seed, { ...s0, parent: zero }, b0))).toBe('inconsistent/parent-mismatch');
    expect(code(replayStep(seed, { ...s0, child: zero }, b0))).toBe('inconsistent/child-mismatch');
    // The step claims the right parent; its write set names another overlay.
    expect(code(replayStep(seed, { ...s1, parent: seed.overlayDigest }, b1))).toBe('inconsistent/parent-mismatch');
    expect(code(replayStep(first, { ...s0, parent: first.overlayDigest }, b0))).toBe('inconsistent/parent-mismatch');
  });

  it('reads write sets strictly, and rejects an unvalidated parent', () => {
    const seed = overlayOn(baseState());
    const doc = writeSetDoc(seed.overlayDigest, 'w', [put(X, 'one')]);
    const cases: [Uint8Array, string][] = [
      [new TextEncoder().encode('{'), 'inconsistent/write-set-mismatch'],
      [new TextEncoder().encode(JSON.stringify(doc)), 'inconsistent/write-set-mismatch'],
      [bytesOf([doc]), 'inconsistent/write-set-rejected'],
      [bytesOf({ ...doc, schema: 'stratovigil.state-write-set/v1.0' }), 'unsupported/write-set-version'],
      [bytesOf({ ...doc, base: 'x' }), 'inconsistent/write-set-rejected'],
      [bytesOf({ ...doc, writes: [] }), 'inconsistent/write-set-rejected'],
      [bytesOf({ ...doc, writes: [put(X, 'one'), put(X, 'two')] }), 'inconsistent/write-set-rejected'],
      [bytesOf({ ...doc, writes: Array.from({ length: 257 }, (_, i) => put(named('a', 'label', `n${String(i)}`), 1)) }), 'bounds/limit'],
      [new Uint8Array(OVERLAY_REPLAY_LIMITS.maxWriteSetBytes + 1).fill(0x20), 'bounds/limit'],
    ];
    expect(JSON.stringify(doc)).not.toBe(new TextDecoder().decode(bytesOf(doc)));
    expect(cases.map(([b]) => code(applyWriteSetBytes(seed, b)))).toEqual(cases.map(([, c]) => c));
    expect(code(applyWriteSetBytes(structuredClone(seed), bytesOf(doc)))).toBe('inconsistent/write-set-rejected');
  });

  it('refuses a write set whose overlay would exceed the serialized bound', () => {
    const seed = overlayOn(baseState());
    const text = 'x'.repeat(1024);
    let overlay = seed;
    let result = '';
    for (let i = 0; i < 64 && result === ''; i += 1) {
      const doc = bytesOf({ ...writeSetDoc(overlay.overlayDigest, `w${String(i)}`, Array.from({ length: 256 }, (_, j) => put(named('a', 'label', `n${String(i)}-${String(j)}`), text))) });
      const r = applyWriteSetBytes(overlay, doc);
      if (r.ok) overlay = r.value;
      else result = code(r);
    }
    expect(result).toBe('bounds/limit');
  }, 120_000);

  it('reads a manifest only in its own version, form and bounds', () => {
    const seed = overlayOn(baseState());
    const h = record(seed, [[put(X, 'one')]]);
    const hex = 'a'.repeat(64);
    const manifest = {
      schema: OVERLAY_ANCESTRY_SCHEMA,
      seed: { contract: 'stratovigil.m1-overlay-adapter/v0.1', output: { kind: 'canonical', sha256: hex, size: 1 }, artifactDigest: hex, overlayDigest: seed.overlayDigest, lineage: { anchor: 'ingest-run', runId: hex, documentSelection: null as string[] | null } },
      base: seed.base,
      steps: h.steps,
      final: { overlayDigest: at(h.overlays, 1).overlayDigest, generation: 1 },
    };
    const step = at(h.steps, 0);
    const select = (documentSelection: string[]) => ({ ...manifest, seed: { ...manifest.seed, lineage: { ...manifest.seed.lineage, documentSelection } } });
    const cases: [Uint8Array, string][] = [
      [bytesOf(manifest), 'ok'],
      [bytesOf(select([])), 'ok'],
      [bytesOf(select(['a', 'b'])), 'ok'],
      [bytesOf(select(['b', 'a'])), 'inconsistent/manifest-mismatch'],
      [bytesOf(select(['a', 'a'])), 'inconsistent/manifest-mismatch'],
      [bytesOf({ ...manifest, steps: [{ ...step, writeSet: { ...step.writeSet, kind: 'raw' } }] }), 'inconsistent/manifest-mismatch'],
      [bytesOf({ ...manifest, steps: [] }), 'inconsistent/manifest-mismatch'],
      [bytesOf({ ...manifest, steps: Array.from({ length: 1025 }, () => step), final: { ...manifest.final, generation: 1024 } }), 'bounds/limit'],
      [bytesOf({ ...manifest, final: { ...manifest.final, generation: 1025 } }), 'bounds/limit'],
      [bytesOf(null), 'inconsistent/manifest-mismatch'],
      [new TextEncoder().encode('{'), 'inconsistent/manifest-mismatch'],
      [new Uint8Array(4 * 1024 * 1024 + 1).fill(0x20), 'bounds/limit'],
      [new TextEncoder().encode(`${new TextDecoder().decode(bytesOf(manifest))} `), 'inconsistent/manifest-mismatch'],
      [new TextEncoder().encode('['.repeat(9) + ']'.repeat(9)), 'bounds/limit'],
    ];
    expect(cases.map(([b]) => code(readOverlayAncestry(b)))).toEqual(cases.map(([, c]) => c));
  });

  it('computes the cost from sizes alone', () => {
    expect([replayCost(10, []), replayCost(10, [1]), replayCost(10, [1, 2, 3])]).toEqual([0, 11, 11 + 13 + 16]);
  });

  it('estimates every overlay above its size, by the exact margin of the layer envelope', () => {
    // Maximum-length identifiers, subjects and rationale; texts whose canonical form is longer than their length.
    // 30 steps use every combination of text, operation and slot; the limits test covers the later digits of the generation.
    const long = 'n'.repeat(128);
    const texts = ['', '\u0001'.repeat(1024), '\u20ac'.repeat(1024), '\u{1f600}'.repeat(512), '"\\'.repeat(512)];
    const writer = 'w'.repeat(128);
    const scope = { ...SCOPE, writers: [writer] };
    const base = baseState();
    const seed = overlayOn(base, { scope });
    const size = (o: StateOverlay): number => bytesOf(o).byteLength;
    let overlay = seed;
    let estimate = size(seed);
    for (let i = 1; i <= 30; i += 1) {
      const rationale = texts[i % texts.length] ?? '';
      const slot = i % 3 === 0 ? { ...named('a', 'label', `${long.slice(0, 124)}${String(i)}`), subject: '~'.repeat(256) } : named('a', 'label', 'x');
      const id = `${'i'.repeat(124)}${String(i)}`;
      const doc = bytesOf({ ...writeSetDoc(overlay.overlayDigest, id, [i % 2 === 0 ? remove(slot) : put(slot, rationale)], writer), rationale });
      overlay = value(applyWriteSetBytes(overlay, doc));
      estimate += doc.byteLength;
      expect([i, estimate - size(overlay)]).toEqual([i, 117 * i - 60 - String(i).length]);
    }
  }, 60_000);
});

describe('replay: properties', () => {
  const slots = [X, named('a', 'label', 'y'), named('b', 'label', 'q'), P, named('s1', 'tag', 'q', 'service')];
  const write = fc.oneof(
    fc.record({ slot: fc.integer({ min: 0, max: slots.length - 1 }), v: fc.oneof(fc.string({ maxLength: 12 }), fc.integer(), fc.boolean()) }),
    fc.record({ slot: fc.integer({ min: 0, max: slots.length - 1 }), v: fc.constant(null) }),
  );
  const writes = fc
    .array(fc.uniqueArray(write, { minLength: 1, maxLength: 4, selector: (w) => w.slot }), { minLength: 1, maxLength: 6 })
    .map((sets) => sets.map((set) => set.map(({ slot, v }) => (v === null ? remove(at(slots, slot)) : put(at(slots, slot), v)))));

  it('is deterministic and changes nothing it is given', () => {
    fc.assert(
      fc.property(writes, (w) => {
        const seed = overlayOn(baseState());
        const h = record(seed, w);
        const before = JSON.stringify([seed, h.steps, h.overlays]);
        const copies = h.bytes.map((b) => Uint8Array.from(b));
        const first = replay(seed, h.steps, h.bytes);
        expect(first).toEqual(replay(overlayOn(baseState()), h.steps, h.bytes));
        expect(first).toEqual(at(h.overlays, -1));
        expect(JSON.stringify([seed, h.steps, h.overlays])).toBe(before);
        expect(h.bytes).toEqual(copies);
      }),
      { numRuns: 60 },
    );
  });

  it('binds every step: a changed, moved or foreign step fails at that step', () => {
    fc.assert(
      fc.property(writes, fc.nat(), fc.nat(), fc.constantFrom('rationale', 'parent', 'child', 'swap', 'foreign'), (w, i0, j0, kind) => {
        const seed = overlayOn(baseState());
        const h = record(seed, w);
        const i = i0 % h.steps.length;
        const j = j0 % h.steps.length;
        const steps = h.steps.map((s) => ({ ...s }));
        const bytes = [...h.bytes];
        const step = at(steps, i);
        if (kind === 'rationale') bytes[i] = bytesOf({ ...(JSON.parse(new TextDecoder().decode(at(bytes, i))) as object), rationale: 'changed' });
        else if (kind === 'parent') step.parent = 'f'.repeat(64);
        else if (kind === 'child') step.child = 'f'.repeat(64);
        else if (kind === 'swap') {
          fc.pre(i !== j);
          [bytes[i], bytes[j]] = [at(bytes, j), at(bytes, i)];
        } else {
          // The same writes recorded on another branch.
          const other = record(value(applyWriteSetBytes(seed, bytesOf(writeSetDoc(seed.overlayDigest, 'other', [put(X, 'other')])))), w);
          bytes[i] = at(other.bytes, i);
        }
        const expected = kind === 'rationale' || kind === 'child' ? `${String(i)}: child-mismatch` : `${String(kind === 'swap' ? Math.min(i, j) : i)}: parent-mismatch`;
        expect(replay(seed, steps, bytes)).toBe(expected);
      }),
      { numRuns: 150 },
    );
  });

  it('never builds more bytes than the cost it computes before the first step', () => {
    fc.assert(
      fc.property(writes, (w) => {
        const seed = overlayOn(baseState());
        const h = record(seed, w);
        const built = h.overlays.slice(1).map((o) => bytesOf(o).byteLength);
        const sizes = h.bytes.map((b) => b.byteLength);
        built.forEach((size, i) => { expect(size).toBeLessThanOrEqual(bytesOf(seed).byteLength + sizes.slice(0, i + 1).reduce((n, x) => n + x, 0)); });
        expect(built.reduce((n, x) => n + x, 0)).toBeLessThanOrEqual(replayCost(bytesOf(seed).byteLength, sizes));
      }),
      { numRuns: 60 },
    );
  });
});
