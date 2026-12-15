// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * IAM group evidence corrections (IAM-G-R1, IAM-G-R2): regressions for
 * order-independent default-version reconciliation and exact document
 * provenance. Expected outcomes follow
 * docs/phase-08/iam-group/IAM_GROUP_EVIDENCE_MODEL.md (v0.2) and are written
 * from the rule, not from observed output.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { sha256Hex } from '../../src/foundation/index.js';
import type { DocumentEvidence, GroupEvidence } from '../../src/domain/index.js';
import { FRESH, G, P, POLICY_DOC, STALE, World, gid, groupReview, pid, review } from './group-world.js';

const blockerCodes = (g: { blockers: readonly { code: string }[] }): string[] => [...new Set(g.blockers.map((b) => b.code))].sort();

type Claim = { readonly kind: 'get-policy' | 'version-true' | 'version-false'; readonly versionId: string };

/** A group with one attached managed policy `m` whose unique id is known from a GetPolicy observation. */
function managedWorld(getPolicyDefault: string, o: { at?: string } = {}): World {
  const w = new World();
  w.group(G('g'), gid(1));
  w.managedListing(G('g'), [P('m')]);
  w.policy(P('m'), pid(1), getPolicyDefault, { id: 'm-getpolicy', ...o });
  return w;
}

/** Adds claims with explicit ids; `order` decides the processing (= id) order. */
function addClaims(w: World, claims: readonly Claim[], order: readonly number[]): void {
  order.forEach((index, position) => {
    const c = claims[index];
    if (c === undefined) return;
    const id = `c${String(position).padStart(2, '0')}`;
    if (c.kind === 'get-policy') w.policy(P('m'), pid(1), c.versionId, { id });
    else w.version(P('m'), c.versionId, c.kind === 'version-true', null, { id });
  });
}

const managedEntry = (e: GroupEvidence) => e.policyInventories.find((p) => p.policyClass === 'group-managed-attachment')?.managed[0];

/** The reconciliation rule of IAM-G-R1, written independently of the implementation. */
function expectedDefault(claims: readonly Claim[]): { state: 'known' | 'unknown' | 'conflicting'; versionId: string | null } {
  const positive = new Set(claims.filter((c) => c.kind !== 'version-false').map((c) => c.versionId));
  const negative = new Set(claims.filter((c) => c.kind === 'version-false').map((c) => c.versionId));
  if (positive.size > 1 || [...positive].some((v) => negative.has(v))) return { state: 'conflicting', versionId: null };
  const only = [...positive][0];
  return only === undefined ? { state: 'unknown', versionId: null } : { state: 'known', versionId: only };
}

describe('IAM-G-R1: default-version reconciliation is order-independent', () => {
  const cases: { name: string; getPolicy: string; claims: Claim[]; expected: 'known' | 'unknown' | 'conflicting' }[] = [
    { name: 'GetPolicyVersion asserts and denies v2 (no GetPolicy default)', getPolicy: 'unknown', claims: [{ kind: 'version-true', versionId: 'v2' }, { kind: 'version-false', versionId: 'v2' }], expected: 'conflicting' },
    { name: 'GetPolicyVersion asserts v1 and v2 as default (no GetPolicy default)', getPolicy: 'unknown', claims: [{ kind: 'version-true', versionId: 'v1' }, { kind: 'version-true', versionId: 'v2' }], expected: 'conflicting' },
    { name: 'GetPolicyVersion asserts v1 and denies v2 (consistent)', getPolicy: 'unknown', claims: [{ kind: 'version-true', versionId: 'v1' }, { kind: 'version-false', versionId: 'v2' }], expected: 'known' },
    { name: 'GetPolicyVersion only denies (no positive evidence)', getPolicy: 'unknown', claims: [{ kind: 'version-false', versionId: 'v1' }, { kind: 'version-false', versionId: 'v2' }], expected: 'unknown' },
    { name: 'GetPolicy names v1, one GetPolicyVersion asserts and one denies v1', getPolicy: 'v1', claims: [{ kind: 'version-false', versionId: 'v1' }, { kind: 'version-true', versionId: 'v1' }], expected: 'conflicting' },
    { name: 'GetPolicy names v1, GetPolicyVersion asserts v2', getPolicy: 'v1', claims: [{ kind: 'version-true', versionId: 'v2' }, { kind: 'version-false', versionId: 'v3' }], expected: 'conflicting' },
  ];

  for (const c of cases) {
    for (const order of [[0, 1], [1, 0]]) {
      it(`${c.name}, order ${order.join(',')}: ${c.expected}`, () => {
        const w = managedWorld(c.getPolicy);
        addClaims(w, c.claims, order);
        const r = review(w);
        const m = managedEntry(r.evidence);
        expect(m?.defaultVersion.state).toBe(c.expected);
        const conflicts = r.evidence.conflicts.filter((x) => x.predicate === 'default-version');
        expect(conflicts).toHaveLength(c.expected === 'conflicting' ? 1 : 0);
        if (c.expected === 'conflicting') {
          // Every claim is kept as evidence, positive and negative.
          const ids = conflicts.flatMap((x) => x.values.flatMap((v) => v.evidence));
          for (const id of ['c00', 'c01']) expect(m?.defaultVersion.evidence).toContain(id);
          expect(ids.length).toBeGreaterThanOrEqual(2);
          expect(blockerCodes(groupReview(r, G('g')))).toContain('default-version-unknown');
          expect(groupReview(r, G('g')).policies.documentsComplete).toBe(false);
        }
        // Every GetPolicyVersion observation is kept with its own provenance.
        expect(r.evidence.policyVersions.map((v) => v.observationId).sort()).toEqual(
          c.claims.flatMap((x, i) => (x.kind === 'get-policy' ? [] : [`c0${String(order.indexOf(i))}`])).sort(),
        );
      });
    }
  }

  it('both orders give the same default version, conflict and evidence once ids are mapped back to claims', () => {
    const claims: Claim[] = [{ kind: 'version-true', versionId: 'v2' }, { kind: 'version-false', versionId: 'v2' }];
    const run = (order: number[]): unknown => {
      const w = managedWorld('unknown');
      addClaims(w, claims, order);
      const r = review(w);
      // Map each observation id back to the claim it carries.
      const label = (id: string): string => (id.startsWith('c') ? `claim${String(order[Number(id.slice(1))])}` : id);
      const m = managedEntry(r.evidence);
      return {
        dv: { ...m?.defaultVersion, evidence: m?.defaultVersion.evidence.map(label).sort() },
        conflicts: r.evidence.conflicts.map((c) => ({ ...c, values: c.values.map((v) => ({ value: v.value, evidence: v.evidence.map(label).sort() })) })),
        blockers: r.evidence.blockers.map((b) => ({ ...b, evidence: b.evidence.map(label).sort() })),
      };
    };
    expect(run([1, 0])).toEqual(run([0, 1]));
  });

  it('a stale GetPolicy default is not authoritative; fresh GetPolicyVersion claims are still reconciled', () => {
    const w = managedWorld('v1', { at: STALE });
    addClaims(w, [{ kind: 'version-false', versionId: 'v2' }, { kind: 'version-true', versionId: 'v2' }], [0, 1]);
    const m = managedEntry(review(w).evidence);
    expect(m?.defaultVersion.state).toBe('conflicting');
  });

  it('property: for any claims in any order, the state follows the reconciliation rule', () => {
    const claim = fc.record({ kind: fc.constantFrom<Claim['kind']>('get-policy', 'version-true', 'version-false'), versionId: fc.constantFrom('v1', 'v2', 'v3') });
    fc.assert(
      fc.property(
        fc.array(claim, { minLength: 1, maxLength: 5 }).chain((claims) => fc.tuple(fc.constant(claims), fc.shuffledSubarray(claims.map((_, i) => i), { minLength: claims.length, maxLength: claims.length }))),
        ([claims, order]) => {
          const w = managedWorld('unknown');
          addClaims(w, claims, order);
          const r = review(w);
          const m = managedEntry(r.evidence);
          const expected = expectedDefault(claims);
          expect(m?.defaultVersion.state).toBe(expected.state);
          expect(m?.defaultVersion.versionId).toBe(expected.versionId);
          expect(r.evidence.conflicts.filter((x) => x.predicate === 'default-version')).toHaveLength(expected.state === 'conflicting' ? 1 : 0);
        },
      ),
      { numRuns: 200 },
    );
  });
});

const A_COMPACT = POLICY_DOC('s3:GetObject');
const A_SPACED = JSON.stringify(JSON.parse(A_COMPACT), null, 2);
const A_REORDERED = `{"Statement":[{"Resource":"*","Action":"s3:GetObject","Effect":"Allow"}],"Version":"2012-10-17"}`;
const B = POLICY_DOC('s3:PutObject');
const DUP = '{"Version":"2012-10-17","Version":"2008-10-17","Statement":[]}';
const bytesOf = (t: string): string => sha256Hex(new TextEncoder().encode(t));

/** A group with a complete membership, a complete inline listing [p] and an empty managed listing. */
function inlineWorld(): World {
  const w = new World();
  w.group(G('g'), gid(1));
  w.members(G('g'), []);
  w.inlineListing(G('g'), ['p']);
  w.managedListing(G('g'), []);
  return w;
}

const inlineDoc = (e: GroupEvidence): DocumentEvidence | undefined => e.policyInventories.find((p) => p.policyClass === 'group-inline')?.inline.find((i) => i.policyName === 'p')?.document;

/** No raw variant names an observation whose file holds other bytes. */
function expectExactRaw(w: World, e: GroupEvidence): void {
  const fileOf = new Map(w.observations.map((o) => [o['observationId'] as string, ((o['content'] as { documentFile?: string | null } | null)?.documentFile ?? null)]));
  const doc = inlineDoc(e);
  for (const v of doc?.raw ?? []) {
    for (const id of v.evidence) {
      const file = fileOf.get(id) ?? null;
      const bytes = file === null ? undefined : w.documents.get(file);
      expect(bytes === undefined ? null : sha256Hex(bytes)).toBe(v.raw.sha256);
    }
  }
}

describe('IAM-G-R2: exact document provenance', () => {
  it('canonically equal documents with different bytes: one canonical content, one raw variant per byte sequence', () => {
    const w = inlineWorld();
    w.inlinePolicy(G('g'), 'p', w.doc('a1.json', A_COMPACT), { id: 'd1' });
    w.inlinePolicy(G('g'), 'p', w.doc('a2.json', A_SPACED), { id: 'd2' });
    w.inlinePolicy(G('g'), 'p', w.doc('a3.json', A_REORDERED), { id: 'd3' });
    const r = review(w);
    const doc = inlineDoc(r.evidence);
    expect(doc?.state).toBe('accepted');
    expect(doc?.canonicalEvidence).toEqual(['d1', 'd2', 'd3']);
    expect(doc?.raw.map((v) => [v.raw.sha256, v.files, v.evidence])).toEqual(
      [
        [bytesOf(A_COMPACT), ['a1.json'], ['d1']],
        [bytesOf(A_SPACED), ['a2.json'], ['d2']],
        [bytesOf(A_REORDERED), ['a3.json'], ['d3']],
      ].sort((a, b) => String(a[0]).localeCompare(String(b[0]))),
    );
    expectExactRaw(w, r.evidence);
    const g = groupReview(r, G('g'));
    expect(g.policies.inline.items[0]?.raw).toHaveLength(3);
    expect(g.policies.documentsComplete).toBe(true);
    expect(r.evidence.conflicts).toEqual([]);
  });

  it('identical bytes in two files are one raw variant supported by both observations', () => {
    const w = inlineWorld();
    w.inlinePolicy(G('g'), 'p', w.doc('x.json', A_COMPACT), { id: 'd1' });
    w.inlinePolicy(G('g'), 'p', w.doc('y.json', A_COMPACT), { id: 'd2' });
    const doc = inlineDoc(review(w).evidence);
    expect(doc?.raw).toEqual([{ raw: { kind: 'raw', sha256: bytesOf(A_COMPACT), size: new TextEncoder().encode(A_COMPACT).byteLength }, files: ['x.json', 'y.json'], evidence: ['d1', 'd2'] }]);
  });

  it('the result does not depend on which observation comes first', () => {
    const run = (first: string, second: string): DocumentEvidence | undefined => {
      const w = inlineWorld();
      w.inlinePolicy(G('g'), 'p', w.doc(`${first}.json`, first === 'a' ? A_COMPACT : A_SPACED), { id: first === 'a' ? 'd1' : 'd2' });
      w.inlinePolicy(G('g'), 'p', w.doc(`${second}.json`, second === 'a' ? A_COMPACT : A_SPACED), { id: second === 'a' ? 'd1' : 'd2' });
      return inlineDoc(review(w).evidence);
    };
    expect(run('a', 'b')).toEqual(run('b', 'a'));
  });

  const mixed: { name: string; second: (w: World) => void; disposition: string }[] = [
    { name: 'rejected', second: (w) => w.inlinePolicy(G('g'), 'p', w.doc('dup.json', DUP), { id: 'd2' }), disposition: 'rejected' },
    { name: 'not retained', second: (w) => w.inlinePolicy(G('g'), 'p', 'missing.json', { id: 'd2' }), disposition: 'not-retained' },
    { name: 'recorded without its document', second: (w) => w.inlinePolicy(G('g'), 'p', null, { id: 'd2' }), disposition: 'no-document' },
  ];
  for (const m of mixed) {
    it(`an accepted and a ${m.name} fresh observation are mixed, never accepted`, () => {
      const w = inlineWorld();
      w.inlinePolicy(G('g'), 'p', w.doc('a.json', A_COMPACT), { id: 'd1' });
      m.second(w);
      const r = review(w);
      const doc = inlineDoc(r.evidence);
      expect(doc?.state).toBe('mixed');
      expect(doc?.canonical).toBeNull();
      expect(doc?.canonicalEvidence).toEqual([]);
      expect(doc?.observations.map((o) => [o.observationId, o.disposition])).toEqual([['d1', 'accepted'], ['d2', m.disposition]]);
      expectExactRaw(w, r.evidence);
      const g = groupReview(r, G('g'));
      expect(g.policies.inline.items[0]).toMatchObject({ document: 'mixed', canonical: null });
      expect(blockerCodes(g)).toEqual(['document-dispositions-mixed']);
      expect(g.policies.documentsComplete).toBe(false);
      expect(r.summary.evidenceCoverage.policyEvidenceComplete).toBe(0);
    });
  }

  it('non-current and failed observations are kept with their dispositions and do not change a current accepted document', () => {
    const w = inlineWorld();
    w.inlinePolicy(G('g'), 'p', w.doc('a.json', A_COMPACT), { id: 'd1' });
    w.inlinePolicy(G('g'), 'p', w.doc('old.json', DUP), { id: 'd2', at: STALE });
    w.inlinePolicy(G('g'), 'p', null, { id: 'd3', outcome: 'access-denied' });
    const doc = inlineDoc(review(w).evidence);
    expect(doc?.state).toBe('accepted');
    expect(doc?.observations.map((o) => [o.observationId, o.freshness, o.status, o.disposition])).toEqual([
      ['d1', 'fresh', 'ok', 'accepted'],
      ['d2', 'stale', 'ok', 'rejected'],
      ['d3', 'fresh', 'access-denied', 'not-obtained'],
    ]);
    expect(doc?.observations[1]?.raw?.sha256).toBe(bytesOf(DUP));
    // Only current, successful observations support the canonical content or a raw variant.
    expect(doc?.canonicalEvidence).toEqual(['d1']);
    expect(doc?.raw.flatMap((v) => v.evidence)).toEqual(['d1']);
  });

  it('different canonical documents with different bytes stay conflicting; each raw variant keeps its own observation', () => {
    const w = inlineWorld();
    w.inlinePolicy(G('g'), 'p', w.doc('a.json', A_COMPACT), { id: 'd1' });
    w.inlinePolicy(G('g'), 'p', w.doc('b.json', B), { id: 'd2' });
    const r = review(w);
    const doc = inlineDoc(r.evidence);
    expect(doc?.state).toBe('conflicting');
    expect(doc?.canonical).toBeNull();
    expect(doc?.raw.map((v) => v.evidence).sort()).toEqual([['d1'], ['d2']]);
    expectExactRaw(w, r.evidence);
    expect(r.evidence.conflicts.map((c) => c.predicate)).toContain('inline-document');
  });

  it('managed default version documents: equal canonical content, different bytes; each version record keeps its own raw reference', () => {
    const w = new World();
    w.group(G('g'), gid(1));
    w.managedListing(G('g'), [P('m')]);
    w.policy(P('m'), pid(1), 'v1');
    w.version(P('m'), 'v1', true, w.doc('v1-a.json', A_COMPACT), { id: 'v-a' });
    w.version(P('m'), 'v1', true, w.doc('v1-b.json', A_SPACED), { id: 'v-b' });
    const r = review(w);
    const m = managedEntry(r.evidence);
    expect(m?.document.state).toBe('accepted');
    expect(m?.document.raw.map((v) => v.evidence)).toEqual(
      [[bytesOf(A_COMPACT), ['v-a']], [bytesOf(A_SPACED), ['v-b']]].sort((a, b) => String(a[0]).localeCompare(String(b[0]))).map((x) => x[1]),
    );
    for (const v of r.evidence.policyVersions) {
      const file = v.document?.file ?? '';
      const bytes = w.documents.get(file);
      expect(v.document?.state === 'accepted' ? v.document.raw.sha256 : null).toBe(bytes === undefined ? null : sha256Hex(bytes));
    }
  });

  it('property: accepted only when every current observation is accepted with one canonical content; raw variants are exact', () => {
    const pool = [
      { file: 'a1.json', text: A_COMPACT },
      { file: 'a2.json', text: A_SPACED },
      { file: 'b.json', text: B },
      { file: 'dup.json', text: DUP },
      { file: 'missing.json', text: null },
      { file: null, text: null },
    ] as const;
    fc.assert(
      fc.property(fc.array(fc.integer({ min: 0, max: pool.length - 1 }), { minLength: 1, maxLength: 5 }), (picks) => {
        const w = inlineWorld();
        picks.forEach((k, i) => {
          const p = pool[k];
          if (p === undefined) return;
          const file = p.file === null ? null : p.text === null ? p.file : w.doc(p.file, p.text);
          w.inlinePolicy(G('g'), 'p', file, { id: `d${String(i)}`, at: FRESH });
        });
        const r = review(w);
        const doc = inlineDoc(r.evidence);
        // Accepted exactly when every pick is an accepted document and all have one canonical content (A in any form, or B alone).
        const allA = picks.every((k) => k === 0 || k === 1) || picks.every((k) => k === 2);
        expect(doc?.state === 'accepted').toBe(allA);
        expect(groupReview(r, G('g')).policies.documentsComplete).toBe(allA);
        expect(doc?.observations).toHaveLength(picks.length);
        expectExactRaw(w, r.evidence);
      }),
      { numRuns: 200 },
    );
  });
});
