// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M4a state foundation, targeted corrections (M4A-S-R1, M4A-S-R2): regression
 * tests on generic synthetic records. Expected outcomes follow
 * docs/phase-08/m4a/EVIDENCE_STATE_MODEL.md (rules 10 and 11, section 7) and
 * were written from it before the correction, and were run against the
 * uncorrected implementation first (fail-before).
 *
 * R1: content that the foundation cannot canonicalize (RFC 8785) or decode
 * (bounded decoder: I-JSON) is a structured `malformed` issue at construction
 * and update, never an exception and never normalized.
 * R2: the public operations accept only states validated by this module;
 * a structurally typed object is not evidence of validation.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { EVIDENCE_STATE_LIMITS, type EvidenceState, type ObservedValue } from '../../src/domain/index.js';
import {
  applyStateUpdate,
  createEvidenceState,
  isValidatedEvidenceState,
  readEvidenceState,
  serializeEvidenceState,
  validateEvidenceState,
  viewKey,
  type StateResult,
} from '../../src/evidence/index.js';
import { canonicalDigest, canonicalize, decodeJson } from '../../src/foundation/index.js';
import { absent, ann, codesOf, must, present, rec, seed, seedDoc, unavailable, update, updateDoc } from './state-world.js';

const UTF8 = new TextEncoder();
const text = (b: Uint8Array): string => new TextDecoder().decode(b);
/** Serialized bytes of a validated state. Also accepts the 0.1.0 return type (bare bytes), so that the fail-before run isolates behaviour. */
const bytesOf = (s: EvidenceState): Uint8Array => {
  const r = serializeEvidenceState(s) as unknown;
  return r instanceof Uint8Array ? r : must(r as StateResult<Uint8Array>);
};
const plainCopy = (s: EvidenceState): EvidenceState => JSON.parse(text(bytesOf(s))) as EvidenceState;
const KEY = { subjectKind: 'item', subject: 'alpha', attribute: 'colour' };

/** Runs `f` and reports an exception as a value, so that a test can assert that none occurred. */
function noThrow<T>(f: () => StateResult<T>): StateResult<T> | { thrown: string } {
  try {
    return f();
  } catch (caught) {
    return { thrown: caught instanceof Error ? caught.message : String(caught) };
  }
}

function issuesOf<T>(r: StateResult<T> | { thrown: string }): { code: string; pointer: string }[] {
  if ('thrown' in r) throw new Error(`unexpected exception: ${r.thrown}`);
  if (r.ok) throw new Error('expected a rejection');
  return r.issues.map((i) => ({ code: i.code, pointer: i.pointer }));
}

/** Whether the foundation accepts `value` as a JSON string: canonicalizable (RFC 8785) and decodable (bounded decoder, I-JSON). */
function foundationAccepts(value: string): boolean {
  if (!canonicalize(value).ok) return false;
  return decodeJson(UTF8.encode(JSON.stringify(value)), { maxBytes: 1 << 20, maxDepth: 4, maxStringLength: 1 << 20, maxMembers: 4, maxElements: 4, maxNodes: 4, maxNumberLength: 64 }).ok;
}

const LONE_HIGH = 'x\ud800y';
const LONE_LOW = 'x\udc00y';
const REVERSED_PAIR = '\ude00\ud83d';
const TRAILING_HIGH = 'red\ud83d';

describe('M4A-S-R1: invalid Unicode is a structured issue, never an exception', () => {
  it('a lone surrogate in a present value is rejected at construction with a located issue', () => {
    for (const bad of [LONE_HIGH, LONE_LOW, REVERSED_PAIR, TRAILING_HIGH]) {
      const r = noThrow(() => createEvidenceState(seedDoc([rec('r1', 'alpha', 'colour', present(bad))])));
      expect(issuesOf(r)).toEqual([{ code: 'malformed', pointer: '/records/0/observation/value' }]);
    }
  });

  it('a lone surrogate in an unavailable reason or an annotation rationale is rejected with a located issue', () => {
    const r1 = noThrow(() => createEvidenceState(seedDoc([rec('r1', 'alpha', 'colour', unavailable(LONE_HIGH))])));
    expect(issuesOf(r1)).toEqual([{ code: 'malformed', pointer: '/records/0/observation/reason' }]);
    const a = { ...ann('h1', 'alpha', 'colour', present('red')), rationale: LONE_LOW };
    const r2 = noThrow(() => createEvidenceState(seedDoc([rec('r1', 'alpha', 'colour', present('red'))], [a])));
    expect(issuesOf(r2)).toEqual([{ code: 'malformed', pointer: '/annotations/0/rationale' }]);
    const p = { ...ann('h2', 'alpha', 'colour', present(LONE_HIGH)) };
    const r3 = noThrow(() => createEvidenceState(seedDoc([], [p])));
    expect(issuesOf(r3)).toEqual([{ code: 'malformed', pointer: '/annotations/0/proposition/value' }]);
  });

  it('an update carrying a lone surrogate is rejected as a whole; the parent is unchanged', () => {
    const s = seed([rec('r1', 'alpha', 'colour', present('red'))]);
    const before = text(bytesOf(s));
    const r = noThrow(() => applyStateUpdate(s, updateDoc(s.stateDigest, { records: [rec('r2', 'alpha', 'size', present(1)), rec('r3', 'beta', 'colour', present(LONE_LOW))] })));
    expect(issuesOf(r)).toEqual([{ code: 'malformed', pointer: '/records/1/observation/value' }]);
    expect(text(bytesOf(s))).toBe(before);
  });

  it('noncharacters (outside I-JSON) are rejected at construction, as the reader would reject them', () => {
    for (const bad of ['￾', '￿', '﷐', '﷯', 'a􏿿b' /* U+10FFFF */, '🿾' /* U+1FFFE */]) {
      const r = noThrow(() => createEvidenceState(seedDoc([rec('r1', 'alpha', 'colour', present(bad))])));
      expect(issuesOf(r)).toEqual([{ code: 'malformed', pointer: '/records/0/observation/value' }]);
      expect(foundationAccepts(bad)).toBe(false);
    }
  });

  it('negative zero is rejected, not normalized to 0 by the canonical form', () => {
    const r = noThrow(() => createEvidenceState(seedDoc([rec('r1', 'alpha', 'size', present(-0))])));
    expect(issuesOf(r)).toEqual([{ code: 'malformed', pointer: '/records/0/observation/value' }]);
    expect(seed([rec('r1', 'alpha', 'size', present(0))]).records[0]?.observation).toEqual(present(0));
  });

  it('every issue of a document is listed; nothing is partially accepted', () => {
    const r = noThrow(() => createEvidenceState(seedDoc([rec('r1', 'alpha', 'colour', present(LONE_HIGH)), rec('r2', 'alpha', 'size', present(-0)), rec('r3', 'beta', 'colour', present('￿'))])));
    expect(issuesOf(r).map((i) => i.pointer)).toEqual(['/records/0/observation/value', '/records/1/observation/value', '/records/2/observation/value']);
  });
});

describe('M4A-S-R1: valid Unicode is kept exactly, without normalization', () => {
  const VALID = ['é', 'é', '中文', '😀', '\u0000\u001f\u007f', 'tab\tnew\nline', '  ', '﻿', '�', '𐀀', '􏿽'];

  it('well-formed strings are accepted, survive the checked round trip and keep their code units', () => {
    for (const v of VALID) {
      expect(foundationAccepts(v)).toBe(true);
      const s = seed([rec('r1', 'alpha', 'colour', present(v))], [{ ...ann('h1', 'alpha', 'colour', present(v), ['r1']), rationale: v }]);
      const read = must(readEvidenceState(bytesOf(s)));
      expect(read.records[0]?.observation).toEqual(present(v));
      expect(read.annotations[0]?.rationale).toBe(v);
      expect(read.stateDigest).toBe(s.stateDigest);
    }
  });

  it('canonically different spellings stay different values: NFC and NFD of one letter are a conflict', () => {
    const s = seed([rec('r1', 'alpha', 'colour', present('é')), rec('r2', 'alpha', 'colour', present('é'), { source: 'src-b' })]);
    expect(must(viewKey(s, KEY)).status).toBe('conflicting');
    expect(s.conflicts).toHaveLength(1);
  });

  it('the text bound counts UTF-16 code units, as the bounded decoder does', () => {
    const max = '😀'.repeat(EVIDENCE_STATE_LIMITS.maxTextLength / 2);
    const s = seed([rec('r1', 'alpha', 'colour', present(max))]);
    expect(must(readEvidenceState(bytesOf(s))).stateDigest).toBe(s.stateDigest);
    expect(codesOf(createEvidenceState(seedDoc([rec('r1', 'alpha', 'colour', present(`${max}x`))])))).toEqual(['bounds']);
  });
});

describe('M4A-S-R1: construction agrees with the foundation canonicalization and decoder', () => {
  const SURROGATES = ['\ud800', '\udbff', '\udc00', '\udfff', '\ud83d', '\ude00'];
  const NONCHARS = ['﷐', '﷯', '￾', '￿', '🿿'];
  const piece = fc.oneof(fc.string({ unit: 'binary', maxLength: 6 }), fc.constantFrom(...SURROGATES, ...NONCHARS, 'é', '😀', '\u0000'));
  const candidate = fc.array(piece, { maxLength: 4 }).map((xs) => xs.join('').slice(0, EVIDENCE_STATE_LIMITS.maxTextLength));

  it('a string is accepted iff the foundation can canonicalize and decode it; no input throws', () => {
    fc.assert(
      fc.property(candidate, (v) => {
        const r = noThrow(() => createEvidenceState(seedDoc([rec('r1', 'alpha', 'colour', present(v))])));
        if ('thrown' in r) throw new Error(`unexpected exception: ${r.thrown}`);
        expect(r.ok).toBe(foundationAccepts(v));
        if (r.ok) expect(must(readEvidenceState(bytesOf(r.value))).records[0]?.observation).toEqual(present(v));
        else expect(r.issues.map((i) => i.code)).toEqual(['malformed']);
      }),
      { numRuns: 300 },
    );
  });

  it('every finite number other than negative zero is accepted and round-trips exactly', () => {
    fc.assert(
      fc.property(fc.double({ noNaN: true, noDefaultInfinity: true }), (n) => {
        const r = noThrow(() => createEvidenceState(seedDoc([rec('r1', 'alpha', 'size', present(n))])));
        if ('thrown' in r) throw new Error(`unexpected exception: ${r.thrown}`);
        expect(r.ok).toBe(!Object.is(n, -0));
        if (!r.ok) return;
        const o = must(readEvidenceState(bytesOf(r.value))).records[0]?.observation;
        expect(o?.status === 'present' && Object.is(o.value, n)).toBe(true);
      }),
      { numRuns: 300 },
    );
  });
});

describe('M4A-S-R2: the public operations accept only validated states', () => {
  const BASE = [rec('r1', 'alpha', 'colour', present('red')), rec('r2', 'alpha', 'size', present(3))];

  it('states returned by create, update and read are validated; copies of them are not', () => {
    const s0 = seed(BASE);
    const s1 = update(s0, { records: [rec('r3', 'beta', 'colour', absent)] });
    const s2 = must(readEvidenceState(bytesOf(s1)));
    for (const s of [s0, s1, s2]) expect(isValidatedEvidenceState(s)).toBe(true);
    for (const x of [plainCopy(s0), { ...s0 }, structuredClone(s0), new Proxy(s0, {}), Object.create(s0) as unknown, null, undefined, 'state', 42]) {
      expect(isValidatedEvidenceState(x)).toBe(false);
    }
  });

  it('a structurally identical copy is refused by update, view and serialization, without exception', () => {
    const s = seed(BASE);
    for (const copy of [plainCopy(s), { ...s }, structuredClone(s), new Proxy(s, {})]) {
      expect(issuesOf(noThrow(() => applyStateUpdate(copy, updateDoc(s.stateDigest))))).toEqual([{ code: 'unvalidated-state', pointer: '' }]);
      expect(issuesOf(noThrow(() => viewKey(copy, KEY)))).toEqual([{ code: 'unvalidated-state', pointer: '' }]);
      expect(issuesOf(noThrow(() => serializeEvidenceState(copy)))).toEqual([{ code: 'unvalidated-state', pointer: '' }]);
    }
  });

  it('a forged state (out-of-scope source, stale digests) cannot be extended, viewed or serialized', () => {
    const s = seed(BASE);
    const forged = plainCopy(s) as unknown as { records: { provenance: { sourceId: string }; observation: ObservedValue }[] };
    const r0 = forged.records[0];
    if (r0 === undefined) throw new Error('fixture');
    r0.provenance.sourceId = 'src-undeclared';
    r0.observation = present('green');
    const asState = forged as unknown as EvidenceState;
    const snapshot = JSON.stringify(forged);
    expect(codesOf(applyStateUpdate(asState, updateDoc(asState.stateDigest, { records: [rec('r9', 'beta', 'size', present(1))] })))).toEqual(['unvalidated-state']);
    expect(codesOf(viewKey(asState, KEY))).toEqual(['unvalidated-state']);
    expect(codesOf(serializeEvidenceState(asState))).toEqual(['unvalidated-state']);
    expect(JSON.stringify(forged)).toBe(snapshot);
    expect(codesOf(validateEvidenceState(forged))).toEqual(['out-of-scope-source']);
    expect(JSON.stringify(forged)).toBe(snapshot);
  });

  it('a mutable copy whose content changes after a check cannot reach the operations', () => {
    const s = seed(BASE);
    const copy = plainCopy(s) as unknown as { generation: number };
    const v = must(validateEvidenceState(copy));
    copy.generation = 99;
    expect(v.generation).toBe(0);
    expect(Object.isFrozen(v) && Object.isFrozen(v.records) && Object.isFrozen(v.records[0]?.provenance.evidence)).toBe(true);
    expect(codesOf(applyStateUpdate(copy as unknown as EvidenceState, updateDoc(s.stateDigest)))).toEqual(['unvalidated-state']);
    expect(must(applyStateUpdate(v, updateDoc(v.stateDigest))).parent).toBe(s.stateDigest);
  });

  it('validation of a validated state returns it unchanged; of a consistent copy, a new validated state with identical bytes', () => {
    const s = update(seed(BASE, [ann('h1', 'alpha', 'colour', absent, ['r1'])]), { records: [rec('r3', 'alpha', 'colour', present('blue'), { source: 'src-b' })] });
    expect(must(validateEvidenceState(s))).toBe(s);
    const copy = plainCopy(s);
    const snapshot = JSON.stringify(copy);
    const v = must(validateEvidenceState(copy));
    expect(v).not.toBe(copy);
    expect(isValidatedEvidenceState(v)).toBe(true);
    expect(isValidatedEvidenceState(copy)).toBe(false);
    expect(text(bytesOf(v))).toBe(text(bytesOf(s)));
    expect(JSON.stringify(copy)).toBe(snapshot);
    expect(Object.isFrozen(copy)).toBe(false);
  });

  it('validation rejects a copy with inconsistent derived content and leaves it unchanged', () => {
    const s = seed([...BASE, rec('r3', 'alpha', 'colour', absent, { source: 'src-b' })]);
    type Editable = { conflicts: unknown[]; observedDigest: string; generation: number; records: unknown[] };
    const tampered = [
      (v: Editable) => (v.conflicts = []),
      (v: Editable) => (v.observedDigest = '0'.repeat(64)),
      (v: Editable) => (v.generation = 1),
      (v: Editable) => (v.records = [...v.records].reverse()),
    ];
    for (const edit of tampered) {
      const copy = plainCopy(s) as unknown as Editable;
      edit(copy);
      const snapshot = JSON.stringify(copy);
      expect(codesOf(validateEvidenceState(copy))).toEqual(['integrity-mismatch']);
      expect(JSON.stringify(copy)).toBe(snapshot);
    }
    expect(codesOf(validateEvidenceState({ schema: 'stratovigil.evidence-state/v0.1' }))).toEqual(['malformed']);
    expect(codesOf(validateEvidenceState(null))).toEqual(['malformed']);
  });

  it('original evidence is preserved through validation, update and read: every record keeps its evidence reference', () => {
    const s0 = seed(BASE);
    const v = must(validateEvidenceState(plainCopy(s0)));
    const s1 = update(v, { records: [rec('r3', 'beta', 'colour', absent)] });
    const s2 = must(readEvidenceState(bytesOf(s1)));
    for (const r of s0.records) {
      const kept = s2.records.find((x) => x.recordId === r.recordId);
      expect(kept).toEqual(r);
      expect(kept?.provenance.evidence).toEqual(r.provenance.evidence);
    }
  });

  it('the brand survives no mutation: validated states are deeply frozen', () => {
    const s = seed(BASE, [ann('h1', 'alpha', 'colour', absent, ['r1'])]);
    expect(() => {
      (s as unknown as { generation: number }).generation = 5;
    }).toThrow(TypeError);
    expect(() => {
      (s.records as unknown as unknown[]).push(rec('r9', 'beta', 'size', present(1)));
    }).toThrow(TypeError);
    expect(() => {
      (s.annotations[0]?.basis as unknown as string[]).push('r2');
    }).toThrow(TypeError);
    expect(s.generation).toBe(0);
    expect(must(viewKey(s, KEY)).records).toEqual(['r1']);
  });
});

describe('M4A-S-R2: what validation does not establish (documented limits)', () => {
  it('a consistent state with a parent digest that names no known state is accepted: ancestry is not established', () => {
    const s = seed([rec('r1', 'alpha', 'colour', present('red'))]);
    const body = { schema: s.schema, contractVersion: s.contractVersion, scope: s.scope, parent: 'a'.repeat(64), generation: 7, records: s.records, annotations: s.annotations };
    const stateDigest = canonicalDigest(body);
    if (!stateDigest.ok) throw new Error('fixture');
    const orphan = { ...body, conflicts: [], observedDigest: s.observedDigest, stateDigest: stateDigest.value };
    const v = must(validateEvidenceState(orphan));
    expect([v.parent, v.generation]).toEqual(['a'.repeat(64), 7]);
  });

  it('an evidence reference is kept, not authenticated: a reference to bytes that were never seen is accepted', () => {
    const r = rec('r1', 'alpha', 'colour', present('red'));
    const unseen = { ...r, provenance: { ...r.provenance, evidence: { kind: 'raw' as const, sha256: 'f'.repeat(64), size: 1 } } };
    const s = seed([unseen]);
    expect(s.records[0]?.provenance.evidence).toEqual({ kind: 'raw', sha256: 'f'.repeat(64), size: 1 });
    expect(isValidatedEvidenceState(s)).toBe(true);
  });
});
