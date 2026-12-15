// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M4a state foundation: fast-check properties of the evidence state
 * over generic synthetic records: order independence, preservation of every
 * observation, conflict iff disagreement, hypotheses without authority,
 * isolation of copies, atomic rejection and checked round trip.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { EvidenceState, ObservedRecord, ObservedValue } from '../../src/domain/index.js';
import { applyStateUpdate, readEvidenceState, serializeEvidenceState, viewKey } from '../../src/evidence/index.js';
import { absent, ann, must, present, rec, seed, unavailable, updateDoc } from './state-world.js';

const text = (s: EvidenceState): string => new TextDecoder().decode(must(serializeEvidenceState(s)));
const SUBJECTS = ['a', 'b', 'c'];
const ATTRIBUTES = ['colour', 'size'];

const observation: fc.Arbitrary<ObservedValue> = fc.oneof(
  fc.constantFrom<ObservedValue>(absent, unavailable(), present('red'), present('blue'), present(1), present(true), present(null)),
);

/** Records with unique ids over a small key space, so that agreements and conflicts are frequent. */
const records = (prefix: string, max = 12): fc.Arbitrary<ObservedRecord[]> =>
  fc.array(fc.tuple(fc.constantFrom(...SUBJECTS), fc.constantFrom(...ATTRIBUTES), observation, fc.constantFrom('src-a', 'src-b')), { maxLength: max }).map((xs) => xs.map(([s, a, o, src], i) => rec(`${prefix}${String(i)}`, s, a, o, { source: src })));

const keys = SUBJECTS.flatMap((subject) => ATTRIBUTES.map((attribute) => ({ subjectKind: 'item', subject, attribute })));
const viewOf = (s: EvidenceState, k: (typeof keys)[number]) => must(viewKey(s, k));
const definite = (rs: readonly ObservedRecord[], k: (typeof keys)[number]) => rs.filter((r) => r.key.subject === k.subject && r.key.attribute === k.attribute && r.observation.status !== 'unavailable');

describe('properties of the evidence state', () => {
  it('order independence: any permutation of the input lists gives identical bytes', () => {
    fc.assert(
      fc.property(records('r'), fc.integer(), (rs, seedValue) => {
        const shuffled = fc.sample(fc.shuffledSubarray(rs, { minLength: rs.length, maxLength: rs.length }), { numRuns: 1, seed: seedValue })[0] ?? rs;
        expect(text(seed(shuffled))).toBe(text(seed(rs)));
      }),
    );
  });

  it('every observation is kept: each record appears exactly once in the view of its key', () => {
    fc.assert(
      fc.property(records('r', 20), (rs) => {
        const s = seed(rs);
        const listed = keys.flatMap((k) => {
          const v = viewOf(s, k);
          return [...v.records, ...v.unavailable];
        });
        expect(listed.sort()).toEqual(rs.map((r) => r.recordId).sort());
      }),
    );
  });

  it('a key conflicts exactly when its present/absent observations differ; unavailable never conflicts', () => {
    fc.assert(
      fc.property(records('r', 20), (rs) => {
        const s = seed(rs);
        for (const k of keys) {
          const distinct = new Set(definite(rs, k).map((r) => JSON.stringify(r.observation))).size;
          const v = viewOf(s, k);
          expect(v.status).toBe(distinct === 0 ? 'unknown' : distinct === 1 ? 'observed' : 'conflicting');
          expect(s.conflicts.some((c) => c.key.subject === k.subject && c.key.attribute === k.attribute)).toBe(distinct > 1);
        }
      }),
    );
  });

  it('hypotheses never change an observed status, value, record list, conflict or the observed digest', () => {
    const proposition = fc.constantFrom(absent, present('red'), present('green'), present(2));
    fc.assert(
      fc.property(records('r'), fc.array(fc.tuple(fc.constantFrom(...SUBJECTS), fc.constantFrom(...ATTRIBUTES), proposition), { maxLength: 8 }), (rs, hs) => {
        const plain = seed(rs);
        const annotated = seed(
          rs,
          hs.map(([s, a, p], i) => ann(`h${String(i)}`, s, a, p, rs.slice(0, 2).map((r) => r.recordId))),
        );
        expect(annotated.observedDigest).toBe(plain.observedDigest);
        expect(annotated.conflicts).toEqual(plain.conflicts);
        for (const k of keys) {
          expect({ ...viewOf(annotated, k), hypotheses: [] }).toEqual({ ...viewOf(plain, k), hypotheses: [] });
        }
      }),
    );
  });

  it('isolation: two updates of one parent leave the parent unchanged and see only their own records', () => {
    fc.assert(
      fc.property(records('p'), records('a', 6), records('b', 6), (ps, as, bs) => {
        const parent = seed(ps);
        const before = text(parent);
        const a = must(applyStateUpdate(parent, updateDoc(parent.stateDigest, { records: as })));
        const b = must(applyStateUpdate(parent, updateDoc(parent.stateDigest, { records: bs })));
        expect(text(parent)).toBe(before);
        expect(a.records.map((r) => r.recordId).sort()).toEqual([...ps, ...as].map((r) => r.recordId).sort());
        expect(b.records.map((r) => r.recordId).sort()).toEqual([...ps, ...bs].map((r) => r.recordId).sort());
        expect(a.records.filter((r) => r.recordId.startsWith('b'))).toEqual([]);
      }),
    );
  });

  it('atomicity: one invalid element anywhere rejects the update; the valid part alone is accepted', () => {
    fc.assert(
      fc.property(records('p'), records('n', 8), fc.nat(), fc.constantFrom('source', 'kind', 'exists'), (ps, ns, pos, bad) => {
        const parent = seed(ps);
        const before = text(parent);
        const invalid =
          bad === 'source' ? rec('zz', 'a', 'size', absent, { source: 'src-z' }) : bad === 'kind' ? rec('zz', 'a', 'size', absent, { kind: 'widget' }) : (ps[0] ?? rec('zz', 'a', 'size', absent, { source: 'src-z' }));
        const mixed = [...ns.slice(0, pos % (ns.length + 1)), invalid, ...ns.slice(pos % (ns.length + 1))];
        expect(applyStateUpdate(parent, updateDoc(parent.stateDigest, { records: mixed })).ok).toBe(false);
        expect(text(parent)).toBe(before);
        expect(applyStateUpdate(parent, updateDoc(parent.stateDigest, { records: ns })).ok).toBe(true);
      }),
    );
  });

  it('round trip: read(serialize(s)) is s; a changed record value without new digests is rejected', () => {
    fc.assert(
      fc.property(records('r', 10).filter((rs) => rs.length > 0), fc.nat(), (rs, i) => {
        const s = seed(rs);
        const bytes = must(serializeEvidenceState(s));
        expect(text(must(readEvidenceState(bytes)))).toBe(text(s));
        const v = JSON.parse(new TextDecoder().decode(bytes)) as { records: { observation: ObservedValue }[] };
        const target = v.records[i % v.records.length];
        if (target === undefined) return;
        target.observation = target.observation.status === 'absent' ? present('changed') : absent;
        const read = readEvidenceState(new TextEncoder().encode(JSON.stringify(v)));
        expect(read.ok).toBe(false);
      }),
    );
  });
});
