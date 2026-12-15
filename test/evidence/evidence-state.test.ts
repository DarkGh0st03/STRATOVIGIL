// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M4a state foundation: unit tests of the evidence-state contracts and
 * operations on generic synthetic records. Expected outcomes follow
 * docs/phase-08/m4a/EVIDENCE_STATE_MODEL.md and were written from it.
 */
import { describe, expect, it } from 'vitest';
import {
  EVIDENCE_STATE_CONTRACT_VERSION,
  EVIDENCE_STATE_LIMITS,
  EVIDENCE_STATE_SCHEMA,
  EVIDENCE_STATE_SEED_SCHEMA,
  EVIDENCE_STATE_UPDATE_SCHEMA,
  EvidenceState,
  PATH_STATE_SCHEMA,
  PathState,
  type EvidenceStateBody,
} from '../../src/domain/index.js';
import { EVIDENCE_STATE_VERSION, applyStateUpdate, createEvidenceState, readEvidenceState, serializeEvidenceState, viewKey } from '../../src/evidence/index.js';
import { canonicalDigest, checkEnvelope, parseSchemaId } from '../../src/foundation/index.js';
import { SCOPE, absent, ann, codesOf, must, present, rawRef, rec, seed, seedDoc, unavailable, update, updateDoc } from './state-world.js';

const text = (b: Uint8Array): string => new TextDecoder().decode(b);
const bytesOf = (s: EvidenceState): string => text(must(serializeEvidenceState(s)));
const view = (s: EvidenceState, subject: string, attribute: string, subjectKind = 'item') => must(viewKey(s, { subjectKind, subject, attribute }));
const body = (s: EvidenceState): EvidenceStateBody => ({ schema: s.schema, contractVersion: s.contractVersion, scope: s.scope, parent: s.parent, generation: s.generation, records: s.records, annotations: s.annotations });
const tamper = (s: EvidenceState, edit: (v: Record<string, unknown>) => void): Uint8Array => {
  const v = JSON.parse(bytesOf(s)) as Record<string, unknown>;
  edit(v);
  return new TextEncoder().encode(JSON.stringify(v));
};

const BASE = [rec('r1', 'alpha', 'colour', present('red')), rec('r2', 'alpha', 'size', present(3)), rec('r3', 'beta', 'colour', absent, { source: 'src-b' })];

describe('contracts and versions', () => {
  it('schema ids are well formed; contract 0.1.1 and rules 0.2.0 (M4A-S-R1/R2)', () => {
    for (const id of [EVIDENCE_STATE_SCHEMA, EVIDENCE_STATE_SEED_SCHEMA, EVIDENCE_STATE_UPDATE_SCHEMA]) expect(parseSchemaId(id).ok).toBe(true);
    expect([EVIDENCE_STATE_CONTRACT_VERSION, EVIDENCE_STATE_VERSION]).toEqual(['0.1.1', '0.2.0']);
  });

  it('a state passes the foundation envelope check for its own schema id only', () => {
    const s = seed(BASE);
    const own = parseSchemaId(EVIDENCE_STATE_SCHEMA);
    const other = parseSchemaId(PATH_STATE_SCHEMA);
    if (!own.ok || !other.ok) throw new Error('schema ids');
    expect(checkEnvelope(JSON.parse(bytesOf(s)), own.value).ok).toBe(true);
    expect(checkEnvelope(JSON.parse(bytesOf(s)), other.value).ok).toBe(false);
  });

  it('the state digest is the foundation canonical digest of the body; the observed digest excludes annotations', () => {
    const s = seed(BASE, [ann('h1', 'alpha', 'colour', present('blue'), ['r1'])]);
    expect(canonicalDigest(body(s))).toEqual({ ok: true, value: s.stateDigest });
    expect(canonicalDigest({ schema: s.schema, scope: s.scope, records: s.records })).toEqual({ ok: true, value: s.observedDigest });
  });

  it('evidence-state and path-state schemas do not accept each other', () => {
    const s = JSON.parse(bytesOf(seed(BASE))) as unknown;
    expect(PathState.safeParse(s).success).toBe(false);
    const pathLike = { schema: PATH_STATE_SCHEMA, stateId: 's0', step: 0, snapshot: { kind: 'canonical', sha256: '0'.repeat(64), size: 1 }, analysisAsOf: AT_ISO, sessions: [], assumptions: [] };
    expect(EvidenceState.safeParse(pathLike).success).toBe(false);
    expect(codesOf(readEvidenceState(new TextEncoder().encode(JSON.stringify(pathLike))))).toEqual(['malformed']);
  });

  it('the evidence references are the existing RawRef and CanonicalRef contracts, kept unchanged', () => {
    const canonical = { kind: 'canonical' as const, sha256: 'a'.repeat(64), size: 10 };
    const r = { ...rec('r9', 'gamma', 'size', present(1)), provenance: { sourceId: 'src-a', observedAt: 'unknown', evidence: canonical } };
    const s = seed([...BASE, r]);
    expect(s.records.find((x) => x.recordId === 'r9')?.provenance.evidence).toEqual(canonical);
    expect(s.records.find((x) => x.recordId === 'r1')?.provenance.evidence).toEqual(rawRef('r1'));
    expect(codesOf(createEvidenceState(seedDoc([{ ...r, provenance: { ...r.provenance, evidence: { kind: 'other', sha256: 'a'.repeat(64), size: 1 } } }])))).toEqual(['malformed']);
  });
});
const AT_ISO = '2026-12-01T00:00:00Z';

describe('seed state', () => {
  it('is generation 0 without parent, in canonical order, with derived content', () => {
    const s = seed([...BASE].reverse());
    expect(s).toMatchObject({ schema: EVIDENCE_STATE_SCHEMA, parent: null, generation: 0, conflicts: [] });
    expect(s.records.map((r) => r.recordId)).toEqual(['r1', 'r2', 'r3']);
    expect(s.stateDigest).toMatch(/^[0-9a-f]{64}$/);
  });

  it('is deeply frozen: no member can be changed', () => {
    const s = seed(BASE);
    expect(Object.isFrozen(s) && Object.isFrozen(s.records) && Object.isFrozen(s.records[0]?.provenance.evidence) && Object.isFrozen(s.scope.sources)).toBe(true);
    expect(() => {
      (s.records as unknown as unknown[]).push(rec('rx', 'x', 'colour', absent));
    }).toThrow(TypeError);
    expect(() => {
      (s.records[0]?.observation as { status: string }).status = 'absent';
    }).toThrow(TypeError);
  });
});

describe('immutability of original evidence', () => {
  it('changing the input after construction does not change the state', () => {
    const records = BASE.map((r) => structuredClone(r));
    const doc = seedDoc(records, [], structuredClone(SCOPE));
    const s = must(createEvidenceState(doc));
    const before = bytesOf(s);
    (records[0]?.observation as { value: unknown }).value = 'green';
    (doc['scope'] as { sources: string[] }).sources.push('src-z');
    records.push(rec('r4', 'x', 'colour', absent));
    expect(bytesOf(s)).toBe(before);
  });

  it('an update keeps every record of the parent byte for byte, with its evidence reference', () => {
    const s0 = seed(BASE);
    const s1 = update(s0, { records: [rec('r4', 'alpha', 'colour', present('blue'), { source: 'src-b' })] });
    for (const r of s0.records) expect(JSON.stringify(s1.records.find((x) => x.recordId === r.recordId))).toBe(JSON.stringify(r));
    expect(s1).toMatchObject({ parent: s0.stateDigest, generation: 1 });
  });

  it('an observed record cannot be replaced, re-added or withdrawn', () => {
    const s0 = seed(BASE);
    const same = BASE[0];
    expect(codesOf(applyStateUpdate(s0, updateDoc(s0.stateDigest, { records: [same] })))).toEqual(['record-exists']);
    expect(codesOf(applyStateUpdate(s0, updateDoc(s0.stateDigest, { records: [rec('r1', 'alpha', 'colour', present('blue'))] })))).toEqual(['record-exists']);
    const w = applyStateUpdate(s0, updateDoc(s0.stateDigest, { withdraw: ['r1'] }));
    expect(codesOf(w)).toEqual(['unknown-annotation']);
    expect(!w.ok && w.issues[0]?.message).toContain('records cannot be withdrawn');
  });
});

describe('isolation between copies', () => {
  it('two states derived from one parent are independent and leave the parent unchanged', () => {
    const s0 = seed(BASE);
    const parent = bytesOf(s0);
    const a = update(s0, { records: [rec('ra', 'gamma', 'colour', present('red'))] });
    const b = update(s0, { records: [rec('rb', 'delta', 'colour', present('red'))] });
    expect(bytesOf(s0)).toBe(parent);
    expect([a.parent, b.parent]).toEqual([s0.stateDigest, s0.stateDigest]);
    expect(a.stateDigest).not.toBe(b.stateDigest);
    expect(view(a, 'delta', 'colour').status).toBe('unknown');
    expect(view(b, 'gamma', 'colour').status).toBe('unknown');
    expect(view(a, 'gamma', 'colour').status).toBe('observed');
  });

  it('a later update of one copy does not reach its sibling', () => {
    const s0 = seed(BASE);
    const a1 = update(s0, {});
    const b1 = update(s0, {});
    const sibling = bytesOf(b1);
    update(a1, { records: [rec('ra', 'alpha', 'colour', present('blue'))] });
    expect(bytesOf(b1)).toBe(sibling);
    expect(view(b1, 'alpha', 'colour').status).toBe('observed');
  });
});

describe('determinism', () => {
  it('list order does not change bytes or digests', () => {
    const shuffledScope = { ...SCOPE, sources: ['src-b', 'src-a'], subjectKinds: ['service', 'item'], reviewers: ['rev-2', 'rev-1'] };
    const annotations = [ann('h2', 'beta', 'colour', present('x'), ['r3', 'r1']), ann('h1', 'alpha', 'colour', absent, ['r1'])];
    const a = seed(BASE, annotations);
    const b = seed([...BASE].reverse(), [...annotations].reverse().map((h) => ({ ...h, basis: [...h.basis].reverse() })), shuffledScope);
    expect(bytesOf(b)).toBe(bytesOf(a));
  });

  it('repeating a construction or an update gives identical results', () => {
    expect(bytesOf(seed(BASE))).toBe(bytesOf(seed(BASE)));
    const s0 = seed(BASE);
    const u = { records: [rec('r4', 'x', 'size', present(2))] };
    expect(bytesOf(update(s0, u))).toBe(bytesOf(update(s0, u)));
  });
});

describe('rejection of malformed input', () => {
  const r = rec('r1', 'alpha', 'colour', present('red'));
  it.each([
    ['unknown member', seedDoc([{ ...r, extra: 1 }])],
    ['prototype key', JSON.parse(`{"schema":"${EVIDENCE_STATE_SEED_SCHEMA}","scope":${JSON.stringify(SCOPE)},"records":[],"annotations":[],"__proto__":{"x":1}}`) as unknown],
    ['wrong schema id', { ...seedDoc([r]), schema: EVIDENCE_STATE_SCHEMA }],
    ['invalid identifier', seedDoc([{ ...r, recordId: 'bad id' }])],
    ['non-finite number', seedDoc([rec('r1', 'a', 'size', present(Number.NaN))])],
    ['infinite number', seedDoc([rec('r1', 'a', 'size', present(Number.POSITIVE_INFINITY))])],
    ['control character in subject', seedDoc([rec('r1', 'a\nb', 'size', absent)])],
    ['object value', seedDoc([rec('r1', 'a', 'size', { status: 'present', value: { nested: true } } as never)])],
    ['unavailable without reason', seedDoc([rec('r1', 'a', 'size', { status: 'unavailable', reason: '' })])],
    ['missing observedAt', seedDoc([{ ...r, provenance: { sourceId: 'src-a', evidence: rawRef('r1') } }])],
    ['annotation with observed authority', seedDoc([r], [{ ...ann('h1', 'alpha', 'colour', absent), authority: 'observed' }])],
    ['annotation proposing unavailable', seedDoc([r], [{ ...ann('h1', 'alpha', 'colour', absent), proposition: { status: 'unavailable', reason: 'x' } }])],
    ['empty scope sources', seedDoc([r], [], { ...SCOPE, sources: [] })],
  ])('%s is malformed', (_name, doc) => {
    expect(codesOf(createEvidenceState(doc))).toEqual(['malformed']);
  });

  it('an update document that is not an update is malformed; nothing is derived', () => {
    const s0 = seed(BASE);
    expect(codesOf(applyStateUpdate(s0, seedDoc([])))).toEqual(['malformed']);
    expect(codesOf(applyStateUpdate(s0, { ...updateDoc(s0.stateDigest), withdrawAnnotations: undefined }))).toEqual(['malformed']);
  });
});

describe('rejection of out-of-scope and dangling references', () => {
  it.each([
    ['undeclared source', [rec('r1', 'a', 'size', absent, { source: 'src-z' })], [], SCOPE, 'out-of-scope-source'],
    ['undeclared subject kind', [rec('r1', 'a', 'size', absent, { kind: 'widget' })], [], SCOPE, 'out-of-scope-subject-kind'],
    ['undeclared reviewer', [rec('r1', 'a', 'size', absent)], [ann('h1', 'a', 'size', absent, [], { author: 'rev-9' })], SCOPE, 'out-of-scope-reviewer'],
    ['annotation on an undeclared subject kind', [rec('r1', 'a', 'size', absent)], [ann('h1', 'a', 'size', absent, [], { kind: 'widget' })], SCOPE, 'out-of-scope-subject-kind'],
    ['a reviewer that is also a source', [], [], { ...SCOPE, reviewers: ['src-a'] }, 'scope-overlap'],
    ['basis not observed', [rec('r1', 'a', 'size', absent)], [ann('h1', 'a', 'size', absent, ['r9'])], SCOPE, 'unknown-basis'],
    ['basis citing an annotation', [rec('r1', 'a', 'size', absent)], [ann('h1', 'a', 'size', absent, ['r1']), ann('h2', 'a', 'size', absent, ['h1'])], SCOPE, 'unknown-basis'],
    ['duplicate record id', [rec('r1', 'a', 'size', absent), rec('r1', 'b', 'size', absent)], [], SCOPE, 'duplicate-id'],
    ['annotation id equal to a record id', [rec('r1', 'a', 'size', absent)], [ann('r1', 'a', 'size', absent)], SCOPE, 'duplicate-id'],
    ['duplicate scope entry', [], [], { ...SCOPE, sources: ['src-a', 'src-a'] }, 'duplicate-id'],
  ] as const)('%s', (_name, records, annotations, scope, code) => {
    expect(codesOf(createEvidenceState(seedDoc([...records], [...annotations], scope)))).toEqual([code]);
  });

  it('every issue is reported with its location, not only the first', () => {
    const r = createEvidenceState(seedDoc([rec('r1', 'a', 'size', absent, { source: 'src-z' }), rec('r2', 'a', 'size', absent, { kind: 'widget' })]));
    expect(!r.ok && r.issues.map((i) => [i.code, i.pointer])).toEqual([
      ['out-of-scope-source', '/records/0/provenance/sourceId'],
      ['out-of-scope-subject-kind', '/records/1/key/subjectKind'],
    ]);
  });
});

describe('atomic updates', () => {
  it('a stale base is rejected', () => {
    const s0 = seed(BASE);
    const s1 = update(s0, {});
    expect(codesOf(applyStateUpdate(s1, updateDoc(s0.stateDigest)))).toEqual(['base-mismatch']);
  });

  it('one invalid element rejects the whole update and the state is unchanged', () => {
    const s0 = seed(BASE);
    const before = bytesOf(s0);
    const r = applyStateUpdate(s0, updateDoc(s0.stateDigest, { records: [rec('r4', 'x', 'size', present(1)), rec('r5', 'x', 'size', present(2), { source: 'src-z' })] }));
    expect(codesOf(r)).toEqual(['out-of-scope-source']);
    expect(bytesOf(s0)).toBe(before);
    expect(view(s0, 'x', 'size').status).toBe('unknown');
  });

  it('annotation ids are unique across updates; unknown withdrawals are rejected', () => {
    const s0 = seed(BASE, [ann('h1', 'alpha', 'colour', absent, ['r1'])]);
    expect(codesOf(applyStateUpdate(s0, updateDoc(s0.stateDigest, { annotations: [ann('h1', 'alpha', 'size', absent)] })))).toEqual(['annotation-exists']);
    expect(codesOf(applyStateUpdate(s0, updateDoc(s0.stateDigest, { withdraw: ['h9'] })))).toEqual(['unknown-annotation']);
    expect(codesOf(applyStateUpdate(s0, updateDoc(s0.stateDigest, { withdraw: ['h1', 'h1'] })))).toEqual(['duplicate-id']);
  });

  it('the generation is bounded', () => {
    let s = seed([]);
    for (let i = 0; i < EVIDENCE_STATE_LIMITS.maxGeneration; i++) s = update(s, {});
    expect(s.generation).toBe(EVIDENCE_STATE_LIMITS.maxGeneration);
    expect(codesOf(applyStateUpdate(s, updateDoc(s.stateDigest)))).toEqual(['generation-limit']);
  });
});

describe('missing and conflicting data', () => {
  it('a key without records is unknown (no-observation), never absent', () => {
    expect(view(seed(BASE), 'nothing', 'colour')).toMatchObject({ status: 'unknown', value: null, unknownReason: 'no-observation', records: [] });
  });

  it('only unavailable records: unknown (unavailable), not a contradiction', () => {
    const s = seed([rec('u1', 'a', 'size', unavailable()), rec('u2', 'a', 'size', unavailable('denied'), { source: 'src-b' })]);
    expect(view(s, 'a', 'size')).toMatchObject({ status: 'unknown', unknownReason: 'unavailable', unavailable: ['u1', 'u2'] });
    expect(s.conflicts).toEqual([]);
  });

  it('unavailable beside a present value: observed, with the unavailable record listed', () => {
    const s = seed([rec('u1', 'a', 'size', unavailable()), rec('p1', 'a', 'size', present(4), { source: 'src-b' })]);
    expect(view(s, 'a', 'size')).toMatchObject({ status: 'observed', value: { status: 'present', value: 4 }, records: ['p1'], unavailable: ['u1'] });
  });

  it('agreeing records of two sources: observed, both kept', () => {
    const s = seed([rec('p1', 'a', 'size', present(4)), rec('p2', 'a', 'size', present(4), { source: 'src-b' })]);
    expect(view(s, 'a', 'size')).toMatchObject({ status: 'observed', records: ['p1', 'p2'] });
  });

  it.each([
    ['two present values', present('red'), present('blue')],
    ['present and absent', present('red'), absent],
    ['number and string of the same text', present(1), present('1')],
  ])('%s conflict and both observations are kept with their records', (_n, x, y) => {
    const s = seed([rec('c1', 'a', 'colour', x), rec('c2', 'a', 'colour', y, { source: 'src-b' })]);
    expect(view(s, 'a', 'colour')).toMatchObject({ status: 'conflicting', value: null, records: ['c1', 'c2'] });
    expect(s.conflicts).toHaveLength(1);
    expect(s.conflicts[0]?.values.flatMap((v) => v.records).sort()).toEqual(['c1', 'c2']);
  });

  it('a conflict is retained by later updates, even when agreeing records are added', () => {
    const s0 = seed([rec('c1', 'a', 'colour', present('red')), rec('c2', 'a', 'colour', present('blue'))]);
    const s1 = update(s0, { records: [rec('c3', 'a', 'colour', present('red')), rec('c4', 'a', 'colour', present('red'))] });
    expect(view(s1, 'a', 'colour').status).toBe('conflicting');
    expect(s1.conflicts[0]?.values).toEqual([
      { observation: { status: 'present', value: 'blue' }, records: ['c2'] },
      { observation: { status: 'present', value: 'red' }, records: ['c1', 'c3', 'c4'] },
    ]);
  });

  it('an update can turn an observed key into a conflicting one, never the reverse', () => {
    const s0 = seed([rec('c1', 'a', 'colour', present('red'))]);
    const s1 = update(s0, { records: [rec('c2', 'a', 'colour', absent)] });
    expect([view(s0, 'a', 'colour').status, view(s1, 'a', 'colour').status]).toEqual(['observed', 'conflicting']);
  });
});

describe('review annotations are hypotheses, never observations', () => {
  it('a hypothesis on an unknown key leaves it unknown', () => {
    const s = seed(BASE, [ann('h1', 'nothing', 'colour', present('red'))]);
    expect(view(s, 'nothing', 'colour')).toMatchObject({ status: 'unknown', value: null, hypotheses: [{ annotationId: 'h1', authority: 'hypothetical', proposition: { status: 'present', value: 'red' } }] });
  });

  it('a hypothesis contradicting an observation is not a conflict and does not change the value', () => {
    const s = seed(BASE, [ann('h1', 'alpha', 'colour', absent, ['r1'])]);
    expect(view(s, 'alpha', 'colour')).toMatchObject({ status: 'observed', value: { status: 'present', value: 'red' }, records: ['r1'] });
    expect(s.conflicts).toEqual([]);
  });

  it('adding and withdrawing hypotheses changes the state digest but never the observed digest or any observed record', () => {
    const s0 = seed(BASE);
    const s1 = update(s0, { annotations: [ann('h1', 'alpha', 'colour', absent, ['r1']), ann('h2', 'beta', 'colour', present('red'), ['r3'], { author: 'rev-2' })] });
    const s2 = update(s1, { withdraw: ['h1'] });
    expect(new Set([s0.observedDigest, s1.observedDigest, s2.observedDigest]).size).toBe(1);
    expect(new Set([s0.stateDigest, s1.stateDigest, s2.stateDigest]).size).toBe(3);
    expect(JSON.stringify(s2.records)).toBe(JSON.stringify(s0.records));
    expect(view(s2, 'alpha', 'colour').hypotheses).toEqual([]);
    expect(view(s2, 'beta', 'colour').hypotheses.map((h) => h.annotationId)).toEqual(['h2']);
  });

  it('a record added after a hypothesis can be cited by a later hypothesis; the earlier one keeps its basis', () => {
    const s0 = seed(BASE, [ann('h1', 'alpha', 'colour', absent, ['r1'])]);
    const s1 = update(s0, { records: [rec('r4', 'alpha', 'colour', present('red'), { source: 'src-b' })], annotations: [ann('h2', 'alpha', 'colour', absent, ['r4', 'r1'])] });
    expect(s1.annotations.map((a) => [a.annotationId, a.basis])).toEqual([
      ['h1', ['r1']],
      ['h2', ['r1', 'r4']],
    ]);
  });
});

describe('input and output bounds', () => {
  const many = (n: number, prefix = 'r', subject = (i: number) => `s${String(i)}`) => Array.from({ length: n }, (_, i) => rec(`${prefix}${String(i)}`, subject(i), 'size', present(i)));

  it('more records than the limit is a bounds issue', () => {
    expect(codesOf(createEvidenceState(seedDoc(many(EVIDENCE_STATE_LIMITS.maxRecords + 1))))).toEqual(['bounds']);
  });

  it('an update that would exceed the record limit is rejected', () => {
    const s0 = seed(many(EVIDENCE_STATE_LIMITS.maxRecords - 1));
    expect(codesOf(applyStateUpdate(s0, updateDoc(s0.stateDigest, { records: many(2, 'n') })))).toEqual(['bounds']);
  });

  it.each([
    ['text value', seedDoc([rec('r1', 'a', 'size', present('x'.repeat(EVIDENCE_STATE_LIMITS.maxTextLength + 1)))])],
    ['subject', seedDoc([rec('r1', 'x'.repeat(EVIDENCE_STATE_LIMITS.maxSubjectLength + 1), 'size', absent)])],
    ['basis', seedDoc([rec('r1', 'a', 'size', absent)], [ann('h1', 'a', 'size', absent, Array.from({ length: EVIDENCE_STATE_LIMITS.maxBasis + 1 }, (_, i) => `b${String(i)}`))])],
  ])('an oversized %s is rejected', (name, doc) => {
    expect(codesOf(createEvidenceState(doc))).toEqual([name === 'subject' ? 'malformed' : 'bounds']);
  });

  it('the issue list is bounded', () => {
    const r = createEvidenceState(seedDoc(Array.from({ length: 200 }, (_, i) => rec(`r${String(i)}`, 'a', 'size', absent, { source: 'src-z' }))));
    expect(!r.ok && r.issues.length).toBe(EVIDENCE_STATE_LIMITS.maxIssues);
    expect(!r.ok && r.issues.at(-1)?.code).toBe('bounds');
  });

  it('a view lists at most maxViewRecords records and says so', () => {
    const s = seed(many(EVIDENCE_STATE_LIMITS.maxViewRecords + 10, 'r', () => 'same'));
    const v = view(s, 'same', 'size');
    expect(v).toMatchObject({ status: 'conflicting', truncated: true });
    expect(v.records).toHaveLength(EVIDENCE_STATE_LIMITS.maxViewRecords);
  });

  it('a state above the serialized size bound is rejected, never truncated', () => {
    const records = many(64);
    const basis = records.map((r) => r.recordId);
    const big = Array.from({ length: EVIDENCE_STATE_LIMITS.maxAnnotations }, (_, i) => ({
      ...ann(`h${String(i)}`, 'a', 'size', present('v'.repeat(EVIDENCE_STATE_LIMITS.maxTextLength)), basis),
      key: { subjectKind: 'item', subject: 'k'.repeat(256), attribute: 'size' },
      rationale: 'x'.repeat(EVIDENCE_STATE_LIMITS.maxTextLength),
    }));
    const prefixed = records.map((r) => ({ ...r, recordId: `${'p'.repeat(100)}${r.recordId}` }));
    const r = createEvidenceState(seedDoc(prefixed, big.map((a) => ({ ...a, basis: prefixed.map((p) => p.recordId) }))));
    expect(codesOf(r)).toEqual(['bounds']);
  });
});

describe('serialization and checked read', () => {
  const sample = (): EvidenceState => update(seed([...BASE, rec('c1', 'alpha', 'colour', present('blue'), { source: 'src-b' })], [ann('h1', 'alpha', 'colour', absent, ['r1'])]), { records: [rec('r4', 'beta', 'size', unavailable())] });

  it('round trip: reading the serialized bytes gives the identical state', () => {
    const s = sample();
    const read = must(readEvidenceState(must(serializeEvidenceState(s))));
    expect(bytesOf(read)).toBe(bytesOf(s));
    expect(Object.isFrozen(read.records)).toBe(true);
  });

  it.each([
    [
      'a record value',
      (v: Record<string, unknown>) => {
        const first = (v['records'] as { observation: { value?: unknown } }[])[0];
        if (first !== undefined) first.observation.value = 'green';
      },
    ],
    ['the state digest', (v: Record<string, unknown>) => (v['stateDigest'] = 'f'.repeat(64))],
    ['the observed digest', (v: Record<string, unknown>) => (v['observedDigest'] = 'f'.repeat(64))],
    ['the stored conflicts', (v: Record<string, unknown>) => (v['conflicts'] = [])],
    ['the record order', (v: Record<string, unknown>) => (v['records'] as unknown[]).reverse()],
    ['the generation of a derived state', (v: Record<string, unknown>) => (v['generation'] = 0)],
  ])('changing %s is an integrity error', (_n, edit) => {
    expect(codesOf(readEvidenceState(tamper(sample(), edit)))).toEqual(['integrity-mismatch']);
  });

  it('a stored state is checked for scope and references like a new one', () => {
    expect(codesOf(readEvidenceState(tamper(sample(), (v) => ((v['scope'] as { sources: string[] }).sources = ['src-a']))))).toEqual(['out-of-scope-source']);
  });

  it.each([
    ['invalid JSON', new TextEncoder().encode('{"schema":'), 'decode'],
    ['duplicate member', new TextEncoder().encode('{"schema":"a","schema":"b"}'), 'decode'],
    ['oversized input', new Uint8Array(EVIDENCE_STATE_LIMITS.maxSerializedBytes + 1).fill(0x20), 'bounds'],
  ])('%s is rejected before any schema check', (_n, bytes, code) => {
    expect(codesOf(readEvidenceState(bytes))).toEqual([code]);
  });
});
