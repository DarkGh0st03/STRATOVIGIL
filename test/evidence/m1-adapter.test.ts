// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M4a: the defensive M1 → overlay adapter. Evidence binding, observed
 * completeness vs current applicability, existence and content apart,
 * listing membership, provenance and bounds, subject and slot-key
 * encodings, non-current evidence, correspondence-table
 * integrity and the validated boundary. Synthetic evidence only.
 */
import { describe, expect, it } from 'vitest';
import { M1_ADAPTER_LIMITS, M1_ADAPTER_WRITER, MAX_RETAINED_DOCUMENT_BYTES, type M1OverlayAdapterOutput, type Snapshot } from '../../src/domain/index.js';
import {
  adaptM1Snapshot,
  encodeM1SlotKey,
  encodeM1Subject,
  inspectM1Slot,
  isValidatedM1AdapterOutput,
  m1ListingOf,
  readM1AdapterOutput,
  serializeM1AdapterOutput,
  validateM1AdapterOutput,
  viewKey,
} from '../../src/evidence/index.js';
import { canonicalBytes, canonicalDigest, sha256Hex } from '../../src/foundation/index.js';
import { A1, SOURCES, T0, config, obs, roleOwner, roleSubject } from './helpers.js';
import {
  DUPLICATE_KEY,
  NEW,
  OLD,
  POLICY,
  POLICY_B,
  adapted,
  copy,
  docSlot,
  inlineListing,
  inlineSlot,
  issuesOf,
  listingContent,
  roleId,
  roleObs,
  world,
  type World,
} from './m1-adapter-world.js';

const ID = roleId();
const name = (n: string) => ({ by: 'name' as const, name: n });
const inspect = (out: M1OverlayAdapterOutput, slot: string, owner = ID) => {
  const r = inspectM1Slot(out, owner, 'identity-inline', name(slot));
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
};
const codes = (w: World | Parameters<typeof adaptM1Snapshot>[0]): string[] => issuesOf(adaptM1Snapshot(w)).map((i) => i.code);
const tampered = (w: World, change: (s: Snapshot) => void): World => {
  const s = copy(w.snapshot);
  change(s);
  return { ...w, snapshot: s };
};
const bytesOf = (out: M1OverlayAdapterOutput): Uint8Array => {
  const r = serializeM1AdapterOutput(out);
  if (!r.ok) throw new Error('serialize');
  return r.value;
};
const reread = (value: unknown) => readM1AdapterOutput(new TextEncoder().encode(JSON.stringify(value)));

/** A complete listing of a and b, a with a document, b listed only, zz unlisted with access denied. */
const BASIC = (): World =>
  world(
    [
      roleObs(),
      obs({ id: 'list-1', subject: inlineListing(), content: listingContent(['a', 'b']) }),
      docSlot('s-a', 'a', 'a.json'),
      obs({ id: 's-zz', subject: inlineSlot('zz'), outcome: 'access-denied' }),
    ],
    { 'a.json': POLICY },
  );

describe('translation of a basic world', () => {
  const W = BASIC();
  const out = adapted(W);

  it('one subject per owner, one bound slot per M1 slot, one record per observation and role', () => {
    expect(out.subjects).toEqual([{ subject: encodeM1Subject(ID), owner: ID, existence: 'current' }]);
    expect(out.slots.map((s) => [s.slotKey, s.m1Status, s.listed])).toEqual(
      expect.arrayContaining([
        [name('a'), 'present', 'current'],
        [name('b'), 'present-content-unknown', 'current'],
        [name('zz'), 'known-absent', 'no'],
      ]),
    );
    expect(out.overlay.bindings).toHaveLength(3);
    expect(out.state.records).toHaveLength(out.records.length);
    expect(out.input.documents).toEqual({ named: 1, verified: 1 });
    expect(isValidatedM1AdapterOutput(out)).toBe(true);
    expect(Object.isFrozen(out) && Object.isFrozen(out.slots[0])).toBe(true);
  });

  it('views: existence from the bound key, content apart, unlisted slots of a complete current listing absent', () => {
    const a = inspect(out, 'a');
    expect(a.existence.observed).toMatchObject({ status: 'present', origin: 'binding' });
    expect(a.content?.status).toBe('observed');
    expect(String(a.content?.value?.status === 'present' ? a.content.value.value : '')).toMatch(/^document-accepted:sha256:[0-9a-f]{64}$/);
    expect(inspect(out, 'b').existence.observed.status).toBe('present');
    expect(inspect(out, 'b').content?.status).toBe('unknown');
    expect(inspect(out, 'zz').existence.observed).toMatchObject({ status: 'known-absent', origin: 'binding' });
    const never = inspect(out, 'never-seen');
    expect(never.entry).toBeNull();
    expect(never.existence.observed).toMatchObject({ status: 'known-absent', origin: 'listing' });
  });

  it('the listing table keeps the observed membership; the overlay declaration cites the complete part', () => {
    const l = m1ListingOf(out, ID, 'identity-inline');
    if (!l.ok || l.value === null) throw new Error('listing');
    expect(l.value).toMatchObject({ observedCompleteness: 'complete', declared: 'complete', members: [name('a'), name('b')] });
    expect(l.value.basis).toEqual([l.value.parts[0]?.recordId]);
    expect(out.overlay.listings).toEqual([{ owner: { subjectKind: 'm1-owner', subject: encodeM1Subject(ID) }, slotClass: 'identity-inline', completeness: 'complete', basis: l.value.basis }]);
  });

  it('provenance: M1 source, observation time and the bundle reference, with the bundle pointer in the table', () => {
    const w = W;
    for (const r of out.state.records) {
      const t = out.records.find((e) => e.recordId === r.recordId);
      const o = w.snapshot.observations.find((x) => x.observationId === t?.observationId);
      expect(r.provenance).toEqual({ sourceId: o?.sourceId, observedAt: o?.observedAt, evidence: w.snapshot.bundleRaw });
      expect(t?.rawPointer).toBe(o?.rawPointer);
    }
  });
});

describe('subject and slot-key encodings', () => {
  it('subjects are digests of the complete identity id, whatever its length', () => {
    expect(encodeM1Subject(ID)).toMatch(/^id-[0-9a-f]{64}$/);
    expect(encodeM1Subject('x'.repeat(4096))).toHaveLength(67);
    expect(encodeM1Subject(roleId(OLD))).not.toBe(encodeM1Subject(roleId(NEW)));
    expect(encodeM1Subject(ID)).toBe(encodeM1Subject(roleId()));
  });

  it('slot keys: singleton stays singleton; other forms are tagged digests of the typed key', () => {
    expect(encodeM1SlotKey({ by: 'singleton' })).toEqual({ by: 'singleton' });
    const n = encodeM1SlotKey(name('a b/c'));
    expect(n).toEqual({ by: 'name', name: expect.stringMatching(/^n-[0-9a-f]{64}$/) as unknown });
    expect(encodeM1SlotKey({ by: 'policy-arn', policyArn: 'arn:aws:iam::aws:policy/X' })).toEqual({ by: 'name', name: expect.stringMatching(/^p-[0-9a-f]{64}$/) as unknown });
    expect(encodeM1SlotKey({ by: 'org-policy-id', policyId: 'p-abcdefgh' })).toEqual({ by: 'name', name: expect.stringMatching(/^o-[0-9a-f]{64}$/) as unknown });
    // Same text, different typed key: different encodings.
    const asName = encodeM1SlotKey(name('p-abcdefgh'));
    const asId = encodeM1SlotKey({ by: 'org-policy-id', policyId: 'p-abcdefgh' });
    expect(asName.by === 'name' && asId.by === 'name' && asName.name.slice(2) !== asId.name.slice(2)).toBe(true);
  });

  it('incarnations stay distinct: one ARN, two identities, two subjects, two slots of the same name', () => {
    const w = world(
      [
        roleObs('app', OLD, '2026-11-28T00:00:00Z'),
        obs({ subject: roleSubject('app'), outcome: 'not-found', code: 'NoSuchEntity', at: '2026-11-29T00:00:00Z' }),
        roleObs('app', NEW, '2026-11-30T00:00:00Z'),
        obs({ id: 'p-old', subject: inlineSlot('p', roleOwner('app', A1, OLD)), content: { documentFile: 'p.json', attachedPolicy: null } }),
        obs({ id: 'p-new', subject: inlineSlot('p', roleOwner('app', A1, NEW)), content: { documentFile: 'p.json', attachedPolicy: null } }),
      ],
      { 'p.json': POLICY },
    );
    const out = adapted(w);
    expect(out.subjects.map((s) => [s.owner, s.existence]).sort()).toEqual([
      [roleId(NEW), 'current'],
      [roleId(OLD), 'superseded'],
    ]);
    const old = inspect(out, 'p', roleId(OLD));
    const now = inspect(out, 'p', roleId(NEW));
    expect(old.entry?.subject).not.toBe(now.entry?.subject);
    // Non-current evidence: the superseded incarnation keeps its observed M1 status; its records are unavailable now.
    expect(old.entry).toMatchObject({ m1Status: 'present', applicability: { state: 'historical' } });
    expect(old.existence.observed.status).toBe('unknown');
    expect(old.content?.status).toBe('unknown');
    expect(now.existence.observed.status).toBe('present');
  });

  it('an unresolved owner is encoded apart from every identity', () => {
    const out = adapted(world([roleObs('app', OLD), roleObs('app', NEW), obs({ subject: inlineSlot('p'), content: { documentFile: 'p.json', attachedPolicy: null } })], { 'p.json': POLICY }));
    const unresolved = out.subjects.find((s) => s.owner.startsWith('unresolved:'));
    expect(unresolved).toMatchObject({ existence: 'unresolved' });
    expect(out.slots[0]?.subject).toBe(unresolved?.subject);
    expect(inspect(out, 'p', unresolved?.owner ?? '').existence.observed.status).toBe('unknown');
  });
});

describe('determinism', () => {
  it('the same input gives the same bytes; equivalent document maps give the same output', () => {
    const w = BASIC();
    const a = adapted(w);
    const b = adapted({ snapshot: copy(w.snapshot), config: copy(w.config), bundleBytes: w.bundleBytes.slice(), documents: new Map([...w.documents].reverse()) });
    expect(sha256Hex(bytesOf(a))).toBe(sha256Hex(bytesOf(b)));
    expect(a.artifactDigest).toBe(b.artifactDigest);
  });

  it('reordered observations give the same subjects, slots, records ids, bindings and declarations', () => {
    const observations = [
      roleObs(),
      obs({ id: 'list-1', subject: inlineListing(), content: listingContent(['a', 'b']) }),
      docSlot('s-a', 'a', 'a.json'),
      obs({ id: 's-zz', subject: inlineSlot('zz'), outcome: 'access-denied' }),
    ];
    const a = adapted(world(observations, { 'a.json': POLICY }));
    const b = adapted(world([...observations].reverse(), { 'a.json': POLICY }));
    expect(b.subjects).toEqual(a.subjects);
    expect(b.slots).toEqual(a.slots);
    expect(b.listings).toEqual(a.listings);
    expect(b.overlay.bindings).toEqual(a.overlay.bindings);
    expect(b.overlay.listings).toEqual(a.overlay.listings);
    expect(b.records.map((r) => r.recordId)).toEqual(a.records.map((r) => r.recordId));
    expect(b.state.records.map((r) => [r.recordId, r.observation])).toEqual(a.state.records.map((r) => [r.recordId, r.observation]));
  });

  it('does not change its input', () => {
    const w = BASIC();
    const before = JSON.stringify(w.snapshot);
    adapted(w);
    expect(JSON.stringify(w.snapshot)).toBe(before);
  });
});

describe('evidence binding', () => {
  it('rejects bundle bytes that are not the evidence the snapshot names', () => {
    const w = BASIC();
    const bytes = w.bundleBytes.slice();
    bytes[bytes.length - 2] = 0x20;
    expect(issuesOf(adaptM1Snapshot({ ...w, bundleBytes: bytes }))[0]).toMatchObject({ code: 'evidence-mismatch', pointer: '/bundleBytes' });
    expect(codes({ ...w, bundleBytes: 'x' as unknown as Uint8Array })).toEqual(['malformed']);
  });

  it('rejects aggregated listing facts that the original evidence does not support', () => {
    const w = world([roleObs(), obs({ id: 'list-1', subject: inlineListing(), content: listingContent(['a'], true) }), docSlot('s-a', 'a', 'a.json')], { 'a.json': POLICY });
    expect(adapted(w).listings[0]?.declared).toBe('incomplete');
    // The aggregated listing claims completeness that the truncated original listing does not support.
    const claimed = tampered(w, (s) => {
      const l = s.listings[0];
      if (l === undefined) throw new Error('listing');
      l.completeness = 'complete';
      l.reasons = [];
      if (l.parts[0] !== undefined) l.parts[0].completeness = 'complete';
    });
    expect(issuesOf(adaptM1Snapshot(claimed))[0]).toMatchObject({ code: 'evidence-mismatch', pointer: '/snapshot/listings' });
    // Items added, a pagination fact changed, a part pointing to another observation.
    const extraItem = tampered(w, (s) => s.listings[0]?.items.push(name('b')));
    const pagination = tampered(w, (s) => {
      const l = s.listings[0];
      if (l?.pagination) l.pagination.truncated = false;
    });
    const part = tampered(w, (s) => {
      const p = s.listings[0]?.parts[0];
      if (p) p.observationId = 's-a';
    });
    for (const t of [extraItem, pagination, part]) expect(codes(t)).toEqual(['evidence-mismatch']);
  });

  it('rejects contradictory slot, observation and configuration references', () => {
    const w = BASIC();
    const cases: World[] = [
      tampered(w, (s) => {
        const slot = s.policySlots.find((p) => p.slotKey.by === 'name' && p.slotKey.name === 'zz');
        if (slot) slot.evidence = ['s-a'];
      }),
      tampered(w, (s) => {
        const o = s.observations[1];
        if (o) o.bundleRaw = { kind: 'raw', sha256: 'f'.repeat(64), size: 3 };
      }),
      tampered(w, (s) => {
        const o = s.observations.find((x) => x.observationId === 's-zz');
        if (o) o.status = 'ok';
      }),
      tampered(w, (s) => {
        const o = s.observations.find((x) => x.observationId === 's-a');
        if (o) o.rawPointer = '/observations/0';
      }),
      { ...w, config: config({ analysisAsOf: '2026-12-02T00:00:00Z' }) },
    ];
    for (const c of cases) expect(codes(c)).toEqual(['evidence-mismatch']);
    expect(codes({ ...w, snapshot: 42 })).toContain('malformed');
    expect(codes({ ...w, config: {} })).toContain('malformed');
    expect(codes(tampered(w, (s) => (s.normalizer.version = '0.0.0-other')))).toEqual(['unsupported']);
  });

  it('decodes and validates the bundle with the M1 components', () => {
    const w = BASIC();
    const junk = new TextEncoder().encode('{"schema": ');
    const ref = { kind: 'raw' as const, sha256: sha256Hex(junk), size: junk.byteLength };
    const named = tampered(w, (s) => {
      s.bundleRaw = ref;
      for (const o of s.observations) o.bundleRaw = ref;
    });
    expect(codes({ ...named, bundleBytes: junk })).toEqual(['decode']);
    const invalid = new TextEncoder().encode('{"schema":"stratovigil.fixture-bundle/v0.1"}');
    const ref2 = { kind: 'raw' as const, sha256: sha256Hex(invalid), size: invalid.byteLength };
    const named2 = tampered(w, (s) => {
      s.bundleRaw = ref2;
      for (const o of s.observations) o.bundleRaw = ref2;
    });
    expect(new Set(codes({ ...named2, bundleBytes: invalid }))).toEqual(new Set(['evidence-mismatch']));
  });

  it('checks supplied document bytes against their recorded disposition', () => {
    const w = BASIC();
    expect(adapted({ ...w, documents: new Map() }).input.documents).toEqual({ named: 1, verified: 0 });
    expect(codes({ ...w, documents: new Map([['a.json', new TextEncoder().encode(POLICY_B)]]) })).toEqual(['evidence-mismatch']);
    expect(codes({ ...w, documents: new Map([['other.json', new TextEncoder().encode(POLICY)]]) })).toEqual(['evidence-mismatch']);
    const big = new Uint8Array(MAX_RETAINED_DOCUMENT_BYTES + 1).fill(0x20);
    const over = world([roleObs(), docSlot('s-big', 'big', 'big.json')], { 'big.json': big });
    expect(adapted(over).input.documents).toEqual({ named: 1, verified: 1 });
    const rejected = world([roleObs(), docSlot('s-dup', 'dup', 'dup.json')], { 'dup.json': DUPLICATE_KEY });
    expect(adapted(rejected).input.documents.verified).toBe(1);
    expect(codes({ ...rejected, documents: new Map([['dup.json', new TextEncoder().encode(POLICY)]]) })).toEqual(['evidence-mismatch']);
    // Documents that are not a Map are a structured rejection, not an exception.
    expect(codes({ ...w, documents: { 'a.json': new TextEncoder().encode(POLICY) } as unknown as ReadonlyMap<string, Uint8Array> })).toEqual(['malformed']);
  });
});

describe('existence and content apart', () => {
  it('a rejected or unretained document leaves the slot present, with its content kind explicit', () => {
    const big = new Uint8Array(MAX_RETAINED_DOCUMENT_BYTES + 1).fill(0x20);
    const out = adapted(world([roleObs(), docSlot('s-dup', 'dup', 'dup.json'), docSlot('s-big', 'big', 'big.json')], { 'dup.json': DUPLICATE_KEY, 'big.json': big }));
    for (const [slot, kind] of [
      ['dup', 'document-rejected'],
      ['big', 'document-not-retained'],
    ] as const) {
      const v = inspect(out, slot);
      expect(v.entry?.m1Status).toBe('present-content-unknown');
      expect(v.existence.observed.status).toBe('present');
      expect(v.content?.status).toBe('observed');
      expect(String(v.content?.value?.status === 'present' ? v.content.value.value : '')).toMatch(new RegExp(`^${kind}:sha256:`));
    }
  });

  it('an access-denied content read is unavailable; the existence stays what the other evidence says', () => {
    const out = adapted(world([roleObs(), obs({ id: 'list-1', subject: inlineListing(), content: listingContent(['x']) }), obs({ id: 's-x', subject: inlineSlot('x'), outcome: 'access-denied' })]));
    const x = inspect(out, 'x');
    expect(x.existence.observed.status).toBe('present');
    expect(x.content).toMatchObject({ status: 'unknown', unknownReason: 'unavailable' });
  });

  it('different contents from two sources stay conflicting, with every record; existence is not doubled', () => {
    const out = adapted(world([roleObs(), docSlot('p1', 'p', 'p1.json'), docSlot('p2', 'p', 'p2.json', { source: 'api2' })], { 'p1.json': POLICY, 'p2.json': POLICY_B }));
    const p = inspect(out, 'p');
    expect(p.entry?.m1Status).toBe('present-content-unknown');
    expect(p.existence.observed).toMatchObject({ status: 'present' });
    expect(p.existence.observed.records).toHaveLength(2);
    expect(p.content?.status).toBe('conflicting');
    expect(p.content?.records).toHaveLength(2);
    expect(out.overlay.bindings).toHaveLength(1);
    expect(out.overlay.bindings[0]?.key.attribute).toBe(p.entry?.existenceAttribute);
  });

  it('byte-different documents with one canonical form differ as M1 says (their raw evidence differs)', () => {
    const spaced = POLICY.replace(':', ': ');
    const w = world([roleObs(), docSlot('p1', 'p', 'p1.json'), docSlot('p2', 'p', 'p2.json', { source: 'api2' })], { 'p1.json': POLICY, 'p2.json': spaced });
    expect(w.snapshot.conflicts.map((c) => c.predicate)).toContain('slot.content');
    expect(inspect(adapted(w), 'p').content?.status).toBe('conflicting');
  });

  it('an attached managed policy and a singleton trust document are content of their slots', () => {
    const arn = 'arn:aws:iam::aws:policy/ReadOnly';
    const out = adapted(
      world(
        [
          roleObs(),
          obs({ id: 'm', subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'identity-managed-attachment', slotKey: { by: 'policy-arn', policyArn: arn } }, content: { documentFile: null, attachedPolicy: { by: 'policy-arn', policyArn: arn } } }),
          obs({ id: 't', subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'trust-policy', slotKey: { by: 'singleton' } }, content: { documentFile: 't.json', attachedPolicy: null } }),
        ],
        { 't.json': POLICY },
      ),
    );
    const m = inspectM1Slot(out, ID, 'identity-managed-attachment', { by: 'policy-arn', policyArn: arn });
    const t = inspectM1Slot(out, ID, 'trust-policy', { by: 'singleton' });
    if (!m.ok || !t.ok) throw new Error('inspect');
    expect(String(m.value.content?.value?.status === 'present' ? m.value.content.value.value : '')).toMatch(/^attached-policy:sha256:/);
    expect(t.value.entry?.slotName).toBeNull();
    expect(t.value.existence).toMatchObject({ cardinality: 'singleton', observed: { status: 'present' } });
  });
});

describe('completeness and membership', () => {
  it('truncated, filtered or partial listings are declared incomplete; unlisted slots stay unknown', () => {
    for (const content of [listingContent(['a'], true), listingContent(['a'], 'unknown'), listingContent(['a'], false, true), { ...listingContent(['a']), filters: [{ name: 'PathPrefix', value: '/x/' }] }]) {
      const out = adapted(world([roleObs(), obs({ subject: inlineListing(), content }), obs({ id: 's-b', subject: inlineSlot('b'), outcome: 'access-denied' })]));
      expect(out.listings[0]?.declared).toBe('incomplete');
      expect(inspect(out, 'b').existence.observed.status).toBe('unknown');
      expect(inspect(out, 'never').existence.observed.status).toBe('unknown');
      expect(inspect(out, 'a').existence.observed.status).toBe('present');
    }
  });

  it('a historically complete listing is kept as observed and declared incomplete now, not rejected', () => {
    const w = world([
      roleObs('app', OLD, '2026-11-28T00:00:00Z'),
      obs({ subject: roleSubject('app'), outcome: 'not-found', code: 'NoSuchEntity', at: '2026-11-29T00:00:00Z' }),
      roleObs('app', NEW, '2026-11-30T00:00:00Z'),
      obs({ id: 'list-old', subject: inlineListing(roleOwner('app', A1, OLD)), content: listingContent(['a']) }),
    ]);
    const out = adapted(w);
    const l = m1ListingOf(out, roleId(OLD), 'identity-inline');
    if (!l.ok || l.value === null) throw new Error('listing');
    expect(l.value).toMatchObject({ observedCompleteness: 'complete', applicability: { state: 'historical' }, declared: 'incomplete', basis: [], members: [name('a')] });
    const part = out.state.records.find((r) => r.recordId === l.value?.parts[0]?.recordId);
    expect(part?.observation).toMatchObject({ status: 'unavailable', reason: expect.stringContaining('not current (historical)') as unknown });
    expect(inspect(out, 'never', roleId(OLD)).existence.observed.status).toBe('unknown');
    expect(inspect(out, 'a', roleId(OLD)).entry).toMatchObject({ listed: 'not-current', m1Status: 'present-content-unknown' });
  });

  it('stale or time-unknown listings are not usable; their records are unavailable', () => {
    for (const at of ['2025-01-01T00:00:00Z', 'unknown']) {
      const out = adapted(world([roleObs(), obs({ id: 'l', subject: inlineListing(), content: listingContent(['a']), at })]));
      expect(out.listings[0]).toMatchObject({ declared: 'incomplete', basis: [] });
      const rec = out.state.records.find((r) => r.recordId === out.listings[0]?.parts[0]?.recordId);
      expect(rec?.observation.status).toBe('unavailable');
      expect(rec?.provenance.observedAt).toBe(at);
    }
  });

  it('compatible incomplete parts beside a complete part: complete, with only the complete part as basis', () => {
    const out = adapted(world([roleObs(), obs({ id: 'l-full', subject: inlineListing(), content: listingContent(['a', 'b']) }), obs({ id: 'l-page', subject: inlineListing(), content: listingContent(['a'], true) })]));
    const l = out.listings[0];
    expect(l).toMatchObject({ observedCompleteness: 'complete', declared: 'complete', members: [name('a'), name('b')] });
    expect(l?.basis).toEqual([l?.parts.find((p) => p.observationId === 'l-full')?.recordId]);
    // The incomplete page does not list b, and says nothing about its absence: b stays present,
    // with its listing evidence from the complete part only.
    const b = inspect(out, 'b');
    expect(b.existence.observed.status).toBe('present');
    const cited = (b.entry?.records ?? []).map((id) => out.records.find((r) => r.recordId === id)).filter((r) => r?.role === 'listing-existence').map((r) => r?.observationId);
    expect(cited).toEqual(['l-full']);
  });

  it('a stale part beside a fresh complete part stays unavailable and outside the basis', () => {
    const out = adapted(world([roleObs(), obs({ id: 'l-fresh', subject: inlineListing(), content: listingContent(['a']) }), obs({ id: 'l-stale', subject: inlineListing(), at: '2025-01-01T00:00:00Z', content: listingContent(['a', 'b']) })]));
    const l = out.listings[0];
    expect(l).toMatchObject({ observedCompleteness: 'complete', declared: 'complete', members: [name('a')] });
    const stale = l?.parts.find((p) => p.observationId === 'l-stale');
    expect(stale).toMatchObject({ usable: false, completeness: 'not-usable' });
    expect(out.state.records.find((r) => r.recordId === stale?.recordId)?.observation).toMatchObject({ status: 'unavailable', reason: expect.stringContaining('not usable') as unknown });
    expect(l?.basis).toEqual([l?.parts.find((p) => p.observationId === 'l-fresh')?.recordId]);
    expect(inspect(out, 'b').existence.observed.status).toBe('known-absent');
  });

  it('disagreeing complete listings and direct contradictions are not complete', () => {
    const disagree = adapted(world([roleObs(), obs({ subject: inlineListing(), content: listingContent(['a']) }), obs({ subject: inlineListing(), source: 'api2', content: listingContent(['b']) })]));
    expect(disagree.listings[0]).toMatchObject({ observedCompleteness: 'unknown', declared: 'incomplete' });
    const contradicted = adapted(world([roleObs(), obs({ subject: inlineListing(), content: listingContent([]) }), docSlot('p', 'p', 'p.json')], { 'p.json': POLICY }));
    expect(contradicted.listings[0]).toMatchObject({ observedCompleteness: 'unknown', declared: 'incomplete' });
    expect(inspect(contradicted, 'p').existence.observed.status).toBe('present');
    expect(inspect(contradicted, 'never').existence.observed.status).toBe('unknown');
  });

  it('absence: from a not-found response or a complete current listing only; conflicts stay conflicting', () => {
    const out = adapted(world([roleObs(), obs({ id: 'nf', subject: inlineSlot('x'), outcome: 'not-found', code: 'NoSuchEntity' })]));
    expect(inspect(out, 'x').existence.observed).toMatchObject({ status: 'known-absent', origin: 'binding' });
    expect(inspect(out, 'x').content?.status).toBe('unknown');
    const conflict = adapted(world([roleObs(), obs({ subject: inlineListing(), content: listingContent(['x']) }), obs({ id: 'nf', subject: inlineSlot('x'), outcome: 'not-found', code: 'NoSuchEntity' })]));
    expect(inspect(conflict, 'x').entry?.m1Status).toBe('unknown');
    expect(inspect(conflict, 'x').existence.observed.status).toBe('conflicting');
  });

  it('no page fetched, an item outside a complete listing, or a denied listing: incomplete, nothing absent', () => {
    const noPageWorld = world([roleObs(), obs({ subject: inlineListing(), content: { ...listingContent([]), pagination: { pagesFetched: 0, truncated: true } } }), obs({ id: 's-b', subject: inlineSlot('b'), outcome: 'access-denied' })]);
    const noPage = adapted(noPageWorld);
    expect(noPage.listings[0]).toMatchObject({ observedCompleteness: 'incomplete', declared: 'incomplete' });
    expect(inspect(noPage, 'b').existence.observed.status).toBe('unknown');
    // M1 refuses an untruncated listing with no page; a snapshot claiming one is not the evidence.
    const claimed = tampered(noPageWorld, (s) => {
      const l = s.listings[0];
      if (l === undefined) throw new Error('listing');
      l.pagination = { pagesFetched: 0, truncated: false };
      l.completeness = 'complete';
    });
    expect(codes(claimed)).toEqual(['evidence-mismatch']);
    const outside = adapted(world([roleObs(), obs({ id: 'l-c', subject: inlineListing(), content: listingContent(['a']) }), obs({ id: 'l-p', subject: inlineListing(), content: listingContent(['a', 'b'], true) })]));
    expect(outside.listings[0]).toMatchObject({ observedCompleteness: 'unknown', declared: 'incomplete', members: [name('a'), name('b')] });
    expect(inspect(outside, 'never').existence.observed.status).toBe('unknown');
    const denied = adapted(world([roleObs(), obs({ id: 'l-d', subject: inlineListing(), outcome: 'access-denied' }), obs({ id: 's-b', subject: inlineSlot('b'), outcome: 'access-denied' })]));
    expect(denied.listings[0]).toMatchObject({ observedCompleteness: 'unknown', declared: 'incomplete', basis: [] });
    expect(denied.state.records.find((r) => r.recordId === denied.listings[0]?.parts[0]?.recordId)?.observation.status).toBe('unavailable');
    expect(inspect(denied, 'b').existence.observed.status).toBe('unknown');
  });

  it('not-attempted and errored reads give unavailable records, never a definite state', () => {
    const out = adapted(world([roleObs(), obs({ id: 'na', subject: inlineSlot('x'), outcome: 'not-attempted' }), obs({ id: 'er', subject: inlineSlot('y'), outcome: 'error' })]));
    for (const n of ['x', 'y']) {
      const v = inspect(out, n);
      expect(v.entry?.m1Status).toBe('unknown');
      expect(v.existence.observed.status).toBe('unknown');
      expect(v.content).toMatchObject({ status: 'unknown', unknownReason: 'unavailable' });
    }
  });

  it('members are what the listing enumerates, not every bound slot', () => {
    const out = adapted(world([roleObs(), obs({ subject: inlineListing(), content: listingContent(['a'], true) }), docSlot('s-b', 'b', 'b.json')], { 'b.json': POLICY }));
    const l = m1ListingOf(out, ID, 'identity-inline');
    expect(l.ok && l.value?.members).toEqual([name('a')]);
    expect(out.slots.map((s) => [s.slotKey, s.listed])).toEqual(expect.arrayContaining([[name('a'), 'current'], [name('b'), 'no']]));
  });
});

describe('singleton classes', () => {
  const boundaryListing = { kind: 'slot-listing', owner: roleOwner('app'), slotClass: 'permissions-boundary' };
  const boundary = { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'permissions-boundary', slotKey: { by: 'singleton' } };
  const arn = 'arn:aws:iam::111111111111:policy/Boundary';

  it('an empty complete current listing gives the one position known-absent; no listing declaration', () => {
    const out = adapted(world([roleObs(), obs({ subject: boundaryListing, content: { pagination: { pagesFetched: 1, truncated: false }, filters: [], partialResults: false, items: [] } })]));
    expect(out.listings[0]).toMatchObject({ cardinality: 'singleton', declared: 'not-declared' });
    expect(out.overlay.listings).toEqual([]);
    const v = inspectM1Slot(out, ID, 'permissions-boundary', { by: 'singleton' });
    if (!v.ok) throw new Error('inspect');
    expect(v.value.entry).toMatchObject({ origin: 'singleton-listing', m1Status: null });
    expect(v.value.existence.observed).toMatchObject({ status: 'known-absent', origin: 'binding' });
  });

  it('a listed singleton and its slot observation share one position', () => {
    const out = adapted(
      world([
        roleObs(),
        obs({ subject: boundaryListing, content: { pagination: { pagesFetched: 1, truncated: false }, filters: [], partialResults: false, items: [{ by: 'singleton' }] } }),
        obs({ subject: boundary, content: { documentFile: null, attachedPolicy: { by: 'policy-arn', policyArn: arn } } }),
      ]),
    );
    expect(out.overlay.bindings).toHaveLength(1);
    const v = inspectM1Slot(out, ID, 'permissions-boundary', { by: 'singleton' });
    expect(v.ok && v.value.existence.observed.records).toHaveLength(2);
    expect(issuesOf(inspectM1Slot(out, ID, 'permissions-boundary', name('x')))[0]?.code).toBe('unsupported');
  });

  it('a singleton listing with two items, or a slot key of the wrong form, is not M1 evidence', () => {
    const w = world([roleObs(), obs({ subject: boundaryListing, content: { pagination: { pagesFetched: 1, truncated: false }, filters: [], partialResults: false, items: [{ by: 'singleton' }] } })]);
    const two = tampered(w, (s) => s.listings[0]?.items.push({ by: 'singleton' }));
    expect(codes(two)).toEqual(['evidence-mismatch']);
    const wrongForm = tampered(BASIC(), (s) => {
      const slot = s.policySlots[0];
      if (slot) slot.slotKey = { by: 'singleton' };
    });
    expect(codes(wrongForm)).not.toHaveLength(0);
    expect(adaptM1Snapshot(wrongForm).ok).toBe(false);
  });

  it('an empty incomplete or not-current singleton listing derives nothing', () => {
    const out = adapted(world([roleObs(), obs({ subject: boundaryListing, content: { pagination: { pagesFetched: 1, truncated: 'unknown' }, filters: [], partialResults: false, items: [] } })]));
    expect(out.slots).toEqual([]);
    const v = inspectM1Slot(out, ID, 'permissions-boundary', { by: 'singleton' });
    expect(v.ok && v.value.existence.observed.status).toBe('unknown');
  });
});

describe('bounds', () => {
  it('more listing parts than the bound: rejected, never truncated', () => {
    const parts = Array.from({ length: M1_ADAPTER_LIMITS.maxPartsPerListing + 1 }, (_, i) => obs({ id: `l-${String(i)}`, subject: inlineListing(), content: listingContent(['a'], true) }));
    expect(issuesOf(adaptM1Snapshot(world([roleObs(), ...parts])))[0]).toMatchObject({ code: 'bounds', pointer: '/snapshot/listings/0/parts' });
  });

  it('oversized slot, listing and member counts are rejected before any evidence is decoded', () => {
    const w = BASIC();
    const many = <T>(item: T | undefined, n: number): T[] => Array.from({ length: n }, () => copy(item as T));
    const cases: [string, (s: Snapshot) => void][] = [
      ['/snapshot/policySlots', (s) => (s.policySlots = many(s.policySlots[0], M1_ADAPTER_LIMITS.maxSlots + 1))],
      ['/snapshot/listings', (s) => (s.listings = many(s.listings[0], M1_ADAPTER_LIMITS.maxListings + 1))],
      ['/snapshot/listings/0/items', (s) => (s.listings[0] ? (s.listings[0].items = Array.from({ length: M1_ADAPTER_LIMITS.maxMembersPerListing + 1 }, (_, i) => name(`s${String(i)}`))) : undefined)],
      ['/snapshot/listings', (s) => (s.listings = many(s.listings[0], 5).map((l) => ({ ...l, items: Array.from({ length: M1_ADAPTER_LIMITS.maxMembers / 4 }, (_, i) => name(`s${String(i)}`)) })))],
    ];
    for (const [pointer, change] of cases) {
      const r = adaptM1Snapshot(tampered(w, change));
      expect(issuesOf(r).every((i) => i.code === 'bounds')).toBe(true);
      expect(issuesOf(r).map((i) => i.pointer)).toContain(pointer);
    }
  });

  it('more records than the bound from genuine evidence: rejected', { timeout: 60_000 }, () => {
    const n = M1_ADAPTER_LIMITS.maxRecords / 2 + 1;
    const slots = Array.from({ length: n }, (_, i) => obs({ id: `d-${String(i)}`, subject: inlineSlot(`s${String(i)}`), outcome: 'access-denied' }));
    expect(issuesOf(adaptM1Snapshot(world([roleObs(), ...slots])))[0]).toMatchObject({ code: 'bounds', message: expect.stringContaining('records') as unknown });
  });

  it('reads are bounded before decoding', () => {
    expect(readM1AdapterOutput(new Uint8Array(M1_ADAPTER_LIMITS.maxSerializedBytes + 1).fill(0x20)).ok).toBe(false);
  });

  it('a source named like the overlay writer is a structured rejection', () => {
    const sources = [...SOURCES, { sourceId: M1_ADAPTER_WRITER, sourceKind: 'synthetic-api', tool: 'fixture', toolVersion: '1', knownGaps: [] }];
    const r = adaptM1Snapshot(world([roleObs(), obs({ source: M1_ADAPTER_WRITER, subject: inlineSlot('a'), outcome: 'access-denied', at: T0 })], {}, config(), sources));
    expect(issuesOf(r).map((i) => i.code)).toEqual(['overlay-rejected']);
    expect(issuesOf(r)[0]?.message).toContain('writer-is-source');
  });
});

describe('correspondence tables and the validated boundary', () => {
  const out = adapted(BASIC());
  const plain = JSON.parse(new TextDecoder().decode(bytesOf(out))) as Record<string, unknown> & {
    subjects: { owner: string }[];
    slots: { slotKey: { name: string }; existenceAttribute: string; records: string[] }[];
    listings: { declared: string; basis: string[]; parts: { recordId: string }[] }[];
    records: { recordId: string; role: string; observationId: string }[];
    artifactDigest: string;
  };

  it('round trip: serialize, read, same digest and bytes', () => {
    const r = readM1AdapterOutput(bytesOf(out));
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    expect(r.value.artifactDigest).toBe(out.artifactDigest);
    expect(sha256Hex(bytesOf(r.value))).toBe(sha256Hex(bytesOf(out)));
    expect(isValidatedM1AdapterOutput(r.value)).toBe(true);
  });

  it('every tampered table entry is an integrity error', () => {
    const cases: ((o: typeof plain) => void)[] = [
      (o) => (o.subjects[0] ? (o.subjects[0].owner = roleId(NEW)) : undefined),
      (o) => (o.slots[0] ? (o.slots[0].slotKey.name = 'other') : undefined),
      (o) => (o.slots[0] ? (o.slots[0].existenceAttribute = 'e:identity-inline:n-0') : undefined),
      (o) => (o.slots[0] ? (o.slots[0].records = []) : undefined),
      (o) => o.records.pop(),
      (o) => (o.records[0] ? (o.records[0].role = o.records[0].role === 'slot-content' ? 'slot-existence' : 'slot-content') : undefined),
      (o) => (o.records[0] ? (o.records[0].observationId = 'someone-else') : undefined),
      (o) => (o.listings[0] ? (o.listings[0].declared = 'incomplete') : undefined),
      (o) => o.slots.reverse(),
      (o) => (o.artifactDigest = '0'.repeat(64)),
    ];
    for (const change of cases) {
      const copyOf = copy(plain);
      change(copyOf);
      const r = reread(copyOf);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(['integrity-mismatch', 'overlay-rejected', 'malformed']).toContain(r.issues[0]?.code);
    }
  });

  it('a forged table with a recomputed digest is still rejected by the recomputed encodings', () => {
    const forge = (change: (o: typeof plain) => void): ReturnType<typeof reread> => {
      const o = copy(plain);
      change(o);
      const body: Partial<typeof plain> = { ...o };
      delete body.artifactDigest;
      const d = canonicalDigest(body);
      if (!d.ok) throw new Error(d.error);
      return reread({ ...body, artifactDigest: d.value });
    };
    const cases: [string, (o: typeof plain) => void][] = [
      ['/subjects/0', (o) => (o.subjects[0] ? (o.subjects[0].owner = roleId(NEW)) : undefined)],
      ['/records/0', (o) => (o.records[0] ? (o.records[0].observationId = 'someone-else') : undefined)],
      ['/slots/0', (o) => (o.slots[0] ? (o.slots[0].slotKey.name = 'other') : undefined)],
      ['/slots/0', (o) => (o.slots[0] ? (o.slots[0].existenceAttribute = 'e:identity-inline:n-0') : undefined)],
      ['/overlay/listings', (o) => (o.listings[0] ? (o.listings[0].declared = 'incomplete') : undefined)],
    ];
    for (const [pointer, change] of cases) {
      const r = forge(change);
      expect(r.ok).toBe(false);
      if (!r.ok) {
        expect(r.issues.every((i) => i.code === 'integrity-mismatch')).toBe(true);
        expect(r.issues.map((i) => i.pointer)).toContain(pointer);
      }
    }
    // The unforged table passes the same path.
    expect(forge(() => undefined).ok).toBe(true);
  });

  it('a forged table that hides a record from its slot or listing is rejected, even with a recomputed digest', () => {
    const forge = (change: (o: typeof plain) => void): ReturnType<typeof reread> => {
      const o = copy(plain);
      change(o);
      const body: Partial<typeof plain> = { ...o };
      delete body.artifactDigest;
      const d = canonicalDigest(body);
      if (!d.ok) throw new Error(d.error);
      return reread({ ...body, artifactDigest: d.value });
    };
    const pointers = (r: ReturnType<typeof reread>): string[] => {
      expect(r.ok).toBe(false);
      if (r.ok) return [];
      expect(r.issues.map((i) => i.code)).toEqual(r.issues.map(() => 'integrity-mismatch'));
      return r.issues.map((i) => i.pointer);
    };
    const withRecords = plain.slots.findIndex((s) => s.records.length > 1);
    expect(withRecords).toBeGreaterThanOrEqual(0);
    // A record dropped from its slot: the evidence state still holds it, so the view would differ from the table.
    expect(pointers(forge((o) => o.slots[withRecords]?.records.pop()))).toContain(`/slots/${String(withRecords)}`);
    // A listing part cited twice: its record is then not the part of exactly one listing.
    const partId = plain.listings[0]?.parts[0]?.recordId ?? '';
    const partRow = `/records/${String(plain.records.findIndex((r) => r.recordId === partId))}`;
    expect(pointers(forge((o) => { const first = o.listings[0]?.parts[0]; if (first) o.listings[0]?.parts.push(first); }))).toContain(partRow);
    // A part outside the basis dropped from a listing of two parts: its record is cited by no listing.
    const two = adapted(world([roleObs(), obs({ id: 'l-full', subject: inlineListing(), content: listingContent(['a', 'b']) }), obs({ id: 'l-page', subject: inlineListing(), content: listingContent(['a'], true) })]));
    const twoPlain = JSON.parse(new TextDecoder().decode(bytesOf(two))) as typeof plain;
    const page = twoPlain.listings[0]?.parts.findIndex((p) => !twoPlain.listings[0]?.basis.includes(p.recordId)) ?? -1;
    expect(page).toBeGreaterThanOrEqual(0);
    const pageId = twoPlain.listings[0]?.parts[page]?.recordId ?? '';
    const o = copy(twoPlain);
    o.listings[0]?.parts.splice(page, 1);
    const body: Partial<typeof plain> = { ...o };
    delete body.artifactDigest;
    const d = canonicalDigest(body);
    if (!d.ok) throw new Error(d.error);
    expect(pointers(reread({ ...body, artifactDigest: d.value }))).toContain(`/records/${String(twoPlain.records.findIndex((r) => r.recordId === pageId))}`);
  });

  it('a slot table entry removed is an integrity error (bindings no longer match)', () => {
    const o = copy(plain);
    const removed = o.slots.pop();
    const r = reread(o);
    expect(!r.ok && r.issues.some((i) => i.pointer === '/overlay/bindings')).toBe(true);
    // The records of the removed slot are now about no slot of the table.
    const orphan = plain.records.findIndex((e) => removed?.records.includes(e.recordId));
    expect(orphan).toBeGreaterThanOrEqual(0);
    expect(!r.ok && r.issues.some((i) => i.pointer === `/records/${String(orphan)}` && i.message.includes('about no slot'))).toBe(true);
  });

  it('views accept only validated outputs; validation of a copy gives an equal, validated output', () => {
    const clone = copy(out);
    expect(issuesOf(inspectM1Slot(clone, ID, 'identity-inline', name('a')))[0]?.code).toBe('unvalidated-output');
    expect(issuesOf(m1ListingOf(clone, ID, 'identity-inline'))[0]?.code).toBe('unvalidated-output');
    expect(issuesOf(serializeM1AdapterOutput(clone))[0]?.code).toBe('unvalidated-output');
    const v = validateM1AdapterOutput(clone);
    expect(v.ok && v.value.artifactDigest).toBe(out.artifactDigest);
    expect(validateM1AdapterOutput(out).ok && validateM1AdapterOutput(out)).toMatchObject({ value: out });
  });

  it('the state and overlay of an output are usable with their own modules', () => {
    const subject = encodeM1Subject(ID);
    const slot = out.slots.find((s) => s.slotKey.by === 'name' && s.slotKey.name === 'a');
    const v = viewKey(out.state, { subjectKind: 'm1-owner', subject, attribute: slot?.contentAttribute ?? '' });
    expect(v.ok && v.value.status).toBe('observed');
    const bytes = canonicalBytes(out);
    expect(bytes.ok && bytes.value.length).toBeLessThan(M1_ADAPTER_LIMITS.maxSerializedBytes);
  });
});
