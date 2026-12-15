// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M4a second increment: state overlays over a validated evidence state.
 * Unit tests of the contracts and operations on generic synthetic records:
 * base preservation, observed/modelled separation, write sets, singleton
 * slots, bounded deterministic listings, branch isolation, atomic rejection,
 * validated boundary, checked read and bounds. Negative cases cover
 * malformed records, conflicting updates, state contamination,
 * nondeterminism and resource bounds.
 */
import { describe, expect, it } from 'vitest';
import {
  STATE_OVERLAY_CONTRACT_VERSION,
  STATE_OVERLAY_LIMITS,
  STATE_OVERLAY_SCHEMA,
  StateOverlay,
  StateWriteSet,
  type EvidenceState,
  type StateOverlay as StateOverlayType,
} from '../../src/domain/index.js';
import {
  STATE_OVERLAY_VERSION,
  applyWriteSet,
  createStateOverlay,
  isValidatedStateOverlay,
  listSlots,
  readStateOverlay,
  serializeEvidenceState,
  serializeStateOverlay,
  validateEvidenceState,
  validateStateOverlay,
  viewSlot,
} from '../../src/evidence/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { BINDINGS, LISTINGS, SCOPE, baseState, codes, issuesOf, key, named, ok, overlayOn, put, remove, seedDoc, single, write, writeSetDoc } from './overlay-world.js';
import { must, present, rec, seed } from './state-world.js';

const L = STATE_OVERLAY_LIMITS;
const bytesOf = (o: StateOverlayType): string => new TextDecoder().decode(ok(serializeStateOverlay(o)));
const baseBytes = (b: EvidenceState): string => new TextDecoder().decode(must(serializeEvidenceState(b)));
const view = (o: StateOverlayType, b: EvidenceState, slot: unknown) => ok(viewSlot(o, b, slot));
const page = (o: StateOverlayType, b: EvidenceState, subject: string, slotClass = 'label', after: string | null = null, limit: number = L.maxPage, subjectKind = 'item') =>
  ok(listSlots(o, b, { owner: { subjectKind, subject }, slotClass, after, limit }));
const reversed = <T>(xs: readonly T[]): T[] => [...xs].reverse();

describe('contracts', () => {
  it('names its schemas and versions and binds the base by digest', () => {
    const b = baseState();
    const o = overlayOn(b);
    expect(o.schema).toBe(STATE_OVERLAY_SCHEMA);
    expect(o.contractVersion).toBe(STATE_OVERLAY_CONTRACT_VERSION);
    expect([STATE_OVERLAY_CONTRACT_VERSION, STATE_OVERLAY_VERSION]).toEqual(['0.1.0', '0.1.0']);
    expect(o.base).toEqual({ stateDigest: b.stateDigest, observedDigest: b.observedDigest });
    expect(o.parent).toBeNull();
    expect(o.generation).toBe(0);
    expect(StateOverlay.safeParse(o).success).toBe(true);
  });

  it('the overlay digest is the foundation canonical digest of the body', () => {
    const o = overlayOn(baseState());
    const { overlayDigest, ...body } = o;
    const d = canonicalDigest(body);
    expect(d.ok && d.value).toBe(overlayDigest);
  });

  it('the write-set schema refuses a non-hypothetical authority and unknown members', () => {
    const doc = writeSetDoc('0'.repeat(64), 'w1', [put(named('a', 'label', 'x'), 'v')]);
    expect(StateWriteSet.safeParse(doc).success).toBe(true);
    expect(StateWriteSet.safeParse({ ...doc, authority: 'observed' }).success).toBe(false);
    expect(StateWriteSet.safeParse({ ...doc, extra: 1 }).success).toBe(false);
  });
});

describe('seed overlay', () => {
  it('is canonical: input order of classes, writers, bindings, listings and basis does not matter', () => {
    const b = baseState();
    const shuffled = overlayOn(b, { scope: { ...SCOPE, slotClasses: reversed(SCOPE.slotClasses), writers: reversed(SCOPE.writers) }, bindings: reversed(BINDINGS), listings: reversed(LISTINGS) });
    expect(bytesOf(shuffled)).toBe(bytesOf(overlayOn(b)));
  });

  it('is deeply frozen and does not share objects with its input', () => {
    const b = baseState();
    const bindings = structuredClone(BINDINGS);
    const o = ok(createStateOverlay(b, seedDoc(b, { bindings })));
    expect(Object.isFrozen(o) && Object.isFrozen(o.bindings) && Object.isFrozen(o.bindings[0]?.slot.slotKey)).toBe(true);
    const before = bytesOf(o);
    const first = bindings[0];
    if (first !== undefined) first.key.attribute = 'changed';
    expect(bytesOf(o)).toBe(before);
    expect(() => {
      o.scope.writers.push('intruder');
    }).toThrow(TypeError);
  });

  it('repeated construction gives identical bytes and digests', () => {
    const runs = [0, 1, 2].map(() => {
      const b = baseState();
      return bytesOf(write(overlayOn(b), 'w1', [put(named('a', 'label', 'x'), 'v'), remove(single('a'))]));
    });
    expect(new Set(runs).size).toBe(1);
  });
});

describe('observed content comes from the base and the base is never changed', () => {
  it('views of bound, listed and unknown slots', () => {
    const b = baseState();
    const o = overlayOn(b);
    expect(view(o, b, named('a', 'label', 'x')).observed).toEqual({ status: 'present', origin: 'binding', value: present('red'), records: ['r1'], truncated: false });
    expect(view(o, b, named('a', 'label', 'y')).observed.status).toBe('known-absent');
    expect(view(o, b, named('a', 'label', 'z')).observed).toMatchObject({ status: 'conflicting', records: ['r3', 'r4'] });
    expect(view(o, b, named('b', 'label', 'x')).observed).toMatchObject({ status: 'unknown', origin: 'binding', records: [] });
    // Unbound slot of a complete listing: known absent from the observed listing.
    expect(view(o, b, named('a', 'label', 'w')).observed).toEqual({ status: 'known-absent', origin: 'listing', value: null, records: [], truncated: false });
    // Unbound slot of an incomplete or undeclared listing: unknown, never absent.
    expect(view(o, b, named('b', 'label', 'w')).resolved).toEqual({ status: 'unknown', value: null, origin: 'none' });
    expect(view(o, b, named('c', 'label', 'w')).resolved.status).toBe('unknown');
    expect(view(o, b, single('b')).resolved.status).toBe('unknown');
    expect(view(o, b, single('a')).resolved).toEqual({ status: 'present', value: 'p1', origin: 'observed' });
  });

  it('the base evidence state is byte-identical after creating overlays and applying write sets', () => {
    const b = baseState();
    const before = baseBytes(b);
    const o = overlayOn(b);
    write(write(o, 'w1', [put(named('a', 'label', 'x'), 'modelled'), remove(named('a', 'label', 'y'))]), 'w2', [put(single('a'), 'p2')]);
    expect(baseBytes(b)).toBe(before);
  });
});

describe('write sets: modelled content apart from observed content', () => {
  it('a put models present content; the observed content stays visible', () => {
    const b = baseState();
    const o = write(overlayOn(b), 'w1', [put(named('a', 'label', 'x'), 'modelled')]);
    const v = view(o, b, named('a', 'label', 'x'));
    expect(v.observed.value).toEqual(present('red'));
    expect(v.modelled).toEqual({ status: 'present', value: 'modelled', authority: 'hypothetical', writeSetId: 'w1', generation: 1 });
    expect(v.resolved).toEqual({ status: 'present', value: 'modelled', origin: 'modelled' });
  });

  it('a removal of a slot with unknown content models known-absent (MC6), without asserting what was there', () => {
    const b = baseState();
    const o = write(overlayOn(b), 'w1', [remove(named('b', 'label', 'x'))]);
    const v = view(o, b, named('b', 'label', 'x'));
    expect(v.observed.status).toBe('unknown');
    expect(v.modelled?.status).toBe('known-absent');
    expect(v.resolved).toEqual({ status: 'known-absent', value: null, origin: 'modelled' });
  });

  it('the last write set that writes a slot determines its modelled content', () => {
    const b = baseState();
    const o = write(write(overlayOn(b), 'w1', [put(named('a', 'label', 'x'), 1)]), 'w2', [remove(named('a', 'label', 'x'))], 'model-2');
    expect(o.generation).toBe(2);
    expect(view(o, b, named('a', 'label', 'x')).modelled).toMatchObject({ status: 'known-absent', writeSetId: 'w2', generation: 2 });
  });

  it('frame: slots that a write set does not name keep their view, and listing completeness is unchanged', () => {
    const b = baseState();
    const parent = overlayOn(b);
    const child = write(parent, 'w1', [put(named('a', 'label', 'new'), true), remove(named('a', 'label', 'x'))]);
    for (const s of [named('a', 'label', 'y'), named('a', 'label', 'z'), single('a'), named('b', 'label', 'x'), named('s1', 'tag', 'q', 'service')]) expect(view(child, b, s)).toEqual(view(parent, b, s));
    expect(page(child, b, 'a').completeness).toBe('complete');
    expect(page(child, b, 'b').completeness).toBe('incomplete');
  });

  it('a modelled write never changes the observed digest of the base or the overlay base binding', () => {
    const b = baseState();
    const o = write(overlayOn(b), 'w1', [put(named('a', 'label', 'x'), 'm')]);
    expect(o.base).toEqual({ stateDigest: b.stateDigest, observedDigest: b.observedDigest });
  });
});

describe('branch isolation', () => {
  it('two write sets on one parent give independent branches and leave the parent unchanged', () => {
    const b = baseState();
    const parent = overlayOn(b);
    const before = bytesOf(parent);
    const left = write(parent, 'left', [put(named('a', 'label', 'x'), 'L')]);
    const right = write(parent, 'right', [remove(named('a', 'label', 'x'))]);
    expect(bytesOf(parent)).toBe(before);
    expect(left.parent).toBe(parent.overlayDigest);
    expect(right.parent).toBe(parent.overlayDigest);
    expect(view(left, b, named('a', 'label', 'x')).resolved.value).toBe('L');
    expect(view(right, b, named('a', 'label', 'x')).resolved.status).toBe('known-absent');
    expect(view(parent, b, named('a', 'label', 'x')).modelled).toBeNull();
  });

  it('a write set prepared on one branch is rejected on another (conflicting update)', () => {
    const b = baseState();
    const parent = overlayOn(b);
    const left = write(parent, 'left', [put(named('a', 'label', 'x'), 'L')]);
    const right = write(parent, 'right', [put(named('a', 'label', 'x'), 'R')]);
    expect(codes(applyWriteSet(right, writeSetDoc(left.overlayDigest, 'next', [put(named('a', 'label', 'y'), 1)])))).toEqual(['base-mismatch']);
    expect(codes(applyWriteSet(left, writeSetDoc(parent.overlayDigest, 'stale', [put(named('a', 'label', 'y'), 1)])))).toEqual(['base-mismatch']);
  });
});

describe('singleton slots', () => {
  it('a singleton class has one position: the singleton key only, complete as a listing', () => {
    const b = baseState();
    const o = overlayOn(b);
    expect(codes(viewSlot(o, b, named('a', 'primary', 'other')))).toEqual(['singleton-violation']);
    expect(codes(viewSlot(o, b, single('a', 'label')))).toEqual(['singleton-violation']);
    const p = page(o, b, 'a', 'primary');
    expect(p).toMatchObject({ cardinality: 'singleton', completeness: 'complete', completenessOrigin: 'singleton', total: 1, nextAfter: null });
    expect(p.entries.map((e) => e.slot.slotKey)).toEqual([{ by: 'singleton' }]);
  });

  it('a second position in a singleton class is rejected in bindings, listings and writes', () => {
    const b = baseState();
    expect(codes(createStateOverlay(b, seedDoc(b, { bindings: [{ slot: named('a', 'primary', 'second'), key: key('a', 'primary') }] })))).toEqual(['singleton-violation']);
    expect(codes(createStateOverlay(b, seedDoc(b, { listings: [{ owner: { subjectKind: 'item', subject: 'a' }, slotClass: 'primary', completeness: 'incomplete', basis: [] }] })))).toEqual(['singleton-violation']);
    const o = overlayOn(b);
    expect(codes(applyWriteSet(o, writeSetDoc(o.overlayDigest, 'w1', [put(named('a', 'primary', 'second'), 'p2')])))).toEqual(['singleton-violation']);
  });

  it('a modelled removal of the singleton makes its content known-absent', () => {
    const b = baseState();
    const o = write(overlayOn(b), 'w1', [remove(single('a'))]);
    expect(page(o, b, 'a', 'primary').entries[0]?.resolved).toEqual({ status: 'known-absent', value: null, origin: 'modelled' });
  });
});

describe('listings: deterministic, bounded, paged', () => {
  it('lists bound and written slots sorted by key, with observed completeness', () => {
    const b = baseState();
    const o = write(overlayOn(b), 'w1', [put(named('a', 'label', 'a0'), 0), put(named('a', 'label', 'zz'), 1)]);
    const p = page(o, b, 'a');
    expect(p.entries.map((e) => e.slot.slotKey)).toEqual(['a0', 'x', 'y', 'z', 'zz'].map((name) => ({ by: 'name', name })));
    expect(p).toMatchObject({ completeness: 'complete', completenessOrigin: 'declared', basis: ['r6'], total: 5, nextAfter: null });
    expect(page(o, b, 'c')).toMatchObject({ completeness: 'incomplete', completenessOrigin: 'undeclared', total: 0, entries: [] });
  });

  it('pages with an exclusive cursor reconstruct the whole listing exactly once', () => {
    const b = baseState();
    const names = Array.from({ length: 40 }, (_, i) => `n${String(i).padStart(2, '0')}`);
    const o = write(overlayOn(b), 'w1', names.map((n) => put(named('c', 'label', n), n)));
    const seen: string[] = [];
    let after: string | null = null;
    for (let i = 0; i < 20; i++) {
      const p = page(o, b, 'c', 'label', after, 7);
      expect(p.entries.length).toBeLessThanOrEqual(7);
      expect(p.total).toBe(40);
      seen.push(...p.entries.map((e) => (e.slot.slotKey.by === 'name' ? e.slot.slotKey.name : '')));
      after = p.nextAfter;
      if (after === null) break;
    }
    expect(seen).toEqual(names);
  });

  it('rejects an out-of-bound page size, an undeclared class and an owner of another kind', () => {
    const b = baseState();
    const o = overlayOn(b);
    expect(codes(listSlots(o, b, { owner: { subjectKind: 'item', subject: 'a' }, slotClass: 'label', after: null, limit: L.maxPage + 1 }))).toEqual(['bounds']);
    expect(codes(listSlots(o, b, { owner: { subjectKind: 'item', subject: 'a' }, slotClass: 'label', after: null, limit: 0 }))).toEqual(['malformed']);
    expect(codes(listSlots(o, b, { owner: { subjectKind: 'item', subject: 'a' }, slotClass: 'nope', after: null, limit: 1 }))).toEqual(['out-of-scope-slot-class']);
    expect(codes(listSlots(o, b, { owner: { subjectKind: 'service', subject: 'a' }, slotClass: 'label', after: null, limit: 1 }))).toEqual(['out-of-scope-subject-kind']);
  });
});

describe('atomic rejection of malformed or conflicting write sets', () => {
  it('one invalid write rejects the whole write set and lists every issue; the overlay is unchanged', () => {
    const b = baseState();
    const o = overlayOn(b);
    const before = bytesOf(o);
    const r = applyWriteSet(o, writeSetDoc(o.overlayDigest, 'w1', [put(named('a', 'label', 'x'), 1), put(named('a', 'nope', 'x'), 2), put(named('a', 'primary', 'p'), 3), put(named('a', 'label', 'x'), 4)]));
    expect(codes(r)).toEqual(['conflicting-write', 'out-of-scope-slot-class', 'singleton-violation']);
    expect(issuesOf(r).map((i) => i.pointer)).toEqual(['/writes/1/slot/slotClass', '/writes/2/slot/slotKey', '/writes/3/slot']);
    expect(bytesOf(o)).toBe(before);
  });

  it('rejects an undeclared writer, a reused write-set id and an empty write set', () => {
    const b = baseState();
    const o = write(overlayOn(b), 'w1', [put(named('a', 'label', 'x'), 1)]);
    expect(codes(applyWriteSet(o, writeSetDoc(o.overlayDigest, 'w2', [put(named('a', 'label', 'y'), 1)], 'stranger')))).toEqual(['out-of-scope-writer']);
    expect(codes(applyWriteSet(o, writeSetDoc(o.overlayDigest, 'w1', [put(named('a', 'label', 'y'), 1)])))).toEqual(['write-set-exists']);
    expect(codes(applyWriteSet(o, writeSetDoc(o.overlayDigest, 'w3', [])))).toEqual(['malformed']);
  });

  it('malformed values are located issues, never exceptions, and never normalized', () => {
    const b = baseState();
    const o = overlayOn(b);
    const x = named('a', 'label', 'x');
    for (const value of [-0, Number.NaN, '\ud800', '﷐', 'a'.repeat(1025), { nested: true }]) {
      const r = applyWriteSet(o, writeSetDoc(o.overlayDigest, 'w1', [put(x, value as never)]));
      expect(r.ok).toBe(false);
      expect(issuesOf(r)[0]?.pointer.startsWith('/writes/0/value')).toBe(true);
    }
    expect(codes(applyWriteSet(o, { ...writeSetDoc(o.overlayDigest, 'w1', [put(x, 1)]), extra: true }))).toEqual(['malformed']);
    expect(codes(applyWriteSet(o, writeSetDoc(o.overlayDigest, 'w1', [{ op: 'replace', slot: x }])))).toEqual(['malformed']);
  });
});

describe('seed rejection', () => {
  const b = baseState();
  const owner = (subject: string) => ({ subjectKind: 'item', subject });

  it.each([
    ['a binding to a key of another owner', { bindings: [{ slot: named('a', 'label', 'x'), key: key('b', 'label-x') }] }, ['binding-mismatch']],
    ['a slot bound twice', { bindings: [{ slot: named('a', 'label', 'x'), key: key('a', 'label-x') }, { slot: named('a', 'label', 'x'), key: key('a', 'label-y') }] }, ['duplicate-id']],
    ['a key bound to two slots', { bindings: [{ slot: named('a', 'label', 'x'), key: key('a', 'label-x') }, { slot: named('a', 'label', 'w'), key: key('a', 'label-x') }] }, ['duplicate-id']],
    ['an undeclared slot class', { bindings: [{ slot: named('a', 'other', 'x'), key: key('a', 'label-x') }] }, ['out-of-scope-slot-class']],
    ['a complete listing without basis', { listings: [{ owner: owner('a'), slotClass: 'label', completeness: 'complete', basis: [] }] }, ['unknown-basis']],
    ['a listing basis that is not a record', { listings: [{ owner: owner('a'), slotClass: 'label', completeness: 'complete', basis: ['r99'] }] }, ['unknown-basis']],
    ['a listing basis that is unavailable data', { listings: [{ owner: owner('b'), slotClass: 'label', completeness: 'complete', basis: ['r7'] }] }, ['unknown-basis']],
    ['a listing basis about another owner', { listings: [{ owner: owner('b'), slotClass: 'label', completeness: 'complete', basis: ['r6'] }] }, ['unknown-basis']],
    ['a listing declared twice', { listings: [...LISTINGS, LISTINGS[1]] }, ['duplicate-id']],
    ['a writer that is a source of the base', { scope: { ...SCOPE, writers: ['src-a'] } }, ['writer-is-source']],
    ['a class of a subject kind outside the base scope', { scope: { ...SCOPE, slotClasses: [...SCOPE.slotClasses, { slotClass: 'other', subjectKind: 'ghost', cardinality: 'multi' }] } }, ['out-of-scope-subject-kind']],
    ['a class declared twice', { scope: { ...SCOPE, slotClasses: [...SCOPE.slotClasses, SCOPE.slotClasses[0]] } }, ['duplicate-id']],
    ['a seed that names another evidence state', { baseRef: { stateDigest: 'f'.repeat(64), observedDigest: b.observedDigest } }, ['base-mismatch']],
  ])('rejects %s', (_, parts, expected) => {
    expect(codes(createStateOverlay(b, seedDoc(b, parts as Parameters<typeof seedDoc>[1])))).toEqual(expected);
  });

  it('rejects a base that the evidence-state module did not validate (a copy)', () => {
    const copy = structuredClone(b);
    expect(codes(createStateOverlay(copy, seedDoc(b)))).toEqual(['unvalidated-base']);
    const validated = must(validateEvidenceState(copy));
    expect(ok(createStateOverlay(validated, seedDoc(b))).base.stateDigest).toBe(b.stateDigest);
  });
});

describe('validated boundary', () => {
  it('copies, spreads and clones of an overlay are refused by every operation', () => {
    const b = baseState();
    const o = overlayOn(b);
    for (const fake of [{ ...o }, structuredClone(o), JSON.parse(JSON.stringify(o)) as StateOverlayType]) {
      expect(isValidatedStateOverlay(fake)).toBe(false);
      expect(codes(applyWriteSet(fake, writeSetDoc(o.overlayDigest, 'w1', [put(named('a', 'label', 'x'), 1)])))).toEqual(['unvalidated-state']);
      expect(codes(viewSlot(fake, b, named('a', 'label', 'x')))).toEqual(['unvalidated-state']);
      expect(codes(listSlots(fake, b, { owner: { subjectKind: 'item', subject: 'a' }, slotClass: 'label', after: null, limit: 1 }))).toEqual(['unvalidated-state']);
      expect(codes(serializeStateOverlay(fake))).toEqual(['unvalidated-state']);
    }
  });

  it('views need the exact validated base of the overlay', () => {
    const b = baseState();
    const o = overlayOn(b);
    const other = seed([rec('q1', 'a', 'label-x', present('other'))]);
    expect(codes(viewSlot(o, other, named('a', 'label', 'x')))).toEqual(['base-mismatch']);
    expect(codes(viewSlot(o, structuredClone(b), named('a', 'label', 'x')))).toEqual(['unvalidated-base']);
  });

  it('validation returns a validated overlay as is, and a new frozen overlay for a valid copy', () => {
    const b = baseState();
    const o = write(overlayOn(b), 'w1', [put(named('a', 'label', 'x'), 1)]);
    expect(ok(validateStateOverlay(o, b))).toBe(o);
    const copy = structuredClone(o);
    const v = ok(validateStateOverlay(copy, b));
    expect(v).not.toBe(copy);
    expect(Object.isFrozen(copy)).toBe(false);
    expect(bytesOf(v)).toBe(bytesOf(o));
    expect(codes(validateStateOverlay(o, seed([rec('q1', 'a', 'x', present(1))])))).toEqual(['base-mismatch']);
  });
});

describe('serialization and checked read', () => {
  const b = baseState();
  const o = write(write(overlayOn(b), 'w1', [put(named('a', 'label', 'x'), 'm'), remove(single('a'))]), 'w2', [put(named('s1', 'tag', 'r', 'service'), 2)], 'model-2');
  const json = (): Record<string, unknown> => JSON.parse(bytesOf(o)) as Record<string, unknown>;
  const read = (doc: unknown) => readStateOverlay(new TextEncoder().encode(JSON.stringify(doc)), b);

  it('round trip gives identical bytes', () => {
    expect(bytesOf(ok(readStateOverlay(ok(serializeStateOverlay(o)), b)))).toBe(bytesOf(o));
  });

  it.each([
    ['a changed digest', (d: Record<string, unknown>) => ({ ...d, overlayDigest: 'a'.repeat(64) })],
    ['bindings out of canonical order', (d: Record<string, unknown>) => ({ ...d, bindings: reversed(d['bindings'] as unknown[]) })],
    ['a changed layer', (d: Record<string, unknown>) => ({ ...d, layers: [...(d['layers'] as Record<string, unknown>[])].reverse() })],
    ['a generation that does not match the layers', (d: Record<string, unknown>) => ({ ...d, generation: 1 })],
    ['a derived overlay without parent', (d: Record<string, unknown>) => ({ ...d, parent: null })],
  ])('rejects %s as integrity-mismatch', (_, tamper) => {
    expect(codes(read(tamper(json())))).toEqual(['integrity-mismatch']);
  });

  it('rejects undecodable, oversized and foreign-base input', () => {
    expect(codes(readStateOverlay(new TextEncoder().encode('{"a":'), b))).toEqual(['decode']);
    expect(codes(readStateOverlay(new Uint8Array(L.maxSerializedBytes + 1).fill(0x20), b))).toEqual(['bounds']);
    expect(codes(readStateOverlay(ok(serializeStateOverlay(o)), seed([rec('q1', 'a', 'x', present(1))])))).toEqual(['base-mismatch']);
  });
});

describe('resource bounds', () => {
  it('a write set above maxWritesPerSet is a bounds issue', () => {
    const b = baseState();
    const o = overlayOn(b);
    const writes = Array.from({ length: L.maxWritesPerSet + 1 }, (_, i) => put(named('c', 'label', `n${String(i)}`), i));
    expect(codes(applyWriteSet(o, writeSetDoc(o.overlayDigest, 'w1', writes)))).toEqual(['bounds']);
  });

  it('the total number of writes is bounded over all write sets', () => {
    const b = baseState();
    let o = overlayOn(b);
    const sets = L.maxWrites / L.maxWritesPerSet;
    for (let s = 0; s < sets; s++) o = write(o, `w${String(s)}`, Array.from({ length: L.maxWritesPerSet }, (_, i) => put(named('c', 'label', `s${String(s)}-${String(i)}`), i)));
    expect(codes(applyWriteSet(o, writeSetDoc(o.overlayDigest, 'over', [put(named('c', 'label', 'last'), 0)])))).toEqual(['bounds']);
  });

  it('an overlay at the generation limit takes no further write set', () => {
    const b = baseState();
    const seedOverlay = overlayOn(b);
    const seedBody = Object.fromEntries(Object.entries(seedOverlay).filter(([k]) => k !== 'overlayDigest'));
    const layers = Array.from({ length: L.maxGeneration }, (_x, i) => ({ writeSetId: `w${String(i)}`, writer: 'model-1', authority: 'hypothetical', rationale: 'r', writes: [put(named('c', 'label', 'n'), i)] }));
    const body = { ...seedBody, parent: 'e'.repeat(64), generation: L.maxGeneration, layers };
    const digest = canonicalDigest(body);
    if (!digest.ok) throw new Error(digest.error);
    const full = ok(validateStateOverlay({ ...body, overlayDigest: digest.value }, b));
    expect(codes(applyWriteSet(full, writeSetDoc(full.overlayDigest, 'one-more', [put(named('c', 'label', 'n'), 0)])))).toEqual(['generation-limit']);
  });

  it('the issue list is bounded and says that more issues exist', () => {
    const b = baseState();
    const o = overlayOn(b);
    const writes = Array.from({ length: 200 }, (_, i) => put(named('a', 'nope', `n${String(i)}`), i));
    const issues = issuesOf(applyWriteSet(o, writeSetDoc(o.overlayDigest, 'w1', writes)));
    expect(issues).toHaveLength(L.maxIssues);
    expect(issues.at(-1)?.code).toBe('bounds');
  });
});
