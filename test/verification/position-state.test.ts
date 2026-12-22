// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The projected state of a position (M4c): the engine applies the write
 * sets, the verifier reads the final view. For written and random changes
 * both must give the same snapshot, and the one a plain map of slots, kept
 * by the test, expects. What cannot be placed gives no state on either side.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { M1_ADAPTER_WRITER, Snapshot, type OverlayLayer, type SlotDocument, type SlotKey, type StateOverlay } from '../../src/domain/index.js';
import { applyWriteSet, m1ContentValue } from '../../src/evidence/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { projectPosition, type PositionStateInput } from '../../src/validation/index.js';
import { rebuildPosition } from '../../src/verification/index.js';
import { writeSetDoc } from '../evidence/overlay-world.js';
import { ANON, APP, BOB, BOUNDARY_ARN, GHOST, M1, M1_EVIDENCE, POLICY_ARN, TWIN, TWIN_OLD, slotOf } from '../validation/operation-world.js';

type Write = OverlayLayer['writes'][number];
const NEW_ARN = 'arn:aws:iam::111111111111:policy/New';
const document = (fill: string): SlotDocument => ({ state: 'document', document: { state: 'accepted', file: `${fill}.json`, raw: { kind: 'raw', sha256: fill.repeat(64), size: 2 }, canonical: { kind: 'canonical', sha256: fill.repeat(64), size: 2 }, grammar: 'not-validated' } });
const [DOC_A, DOC_B] = [document('a'), document('b')];
const named = (name: string): SlotKey => ({ by: 'name', name });
const arn = (policyArn: string): SlotKey => ({ by: 'policy-arn', policyArn });
const SINGLE: SlotKey = { by: 'singleton' };
const put = (owner: string, slotClass: string, key: SlotKey, value: string): Write => ({ op: 'put', slot: slotOf(owner, slotClass, key), value });
const remove = (owner: string, slotClass: string, key: SlotKey): Write => ({ op: 'remove', slot: slotOf(owner, slotClass, key) });

function overlayOf(...sets: Write[][]): StateOverlay {
  return sets.reduce<StateOverlay>((o, writes, i) => {
    const r = applyWriteSet(o, writeSetDoc(o.overlayDigest, `ws-${String(i + 1)}`, writes, M1_ADAPTER_WRITER));
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    return r.value;
  }, M1.overlay);
}
const KEYS: readonly SlotKey[] = [named('x'), named('y'), named('keep'), arn(NEW_ARN), arn(POLICY_ARN)];
type Caller = PositionStateInput['caller'];
const APP_AS_S1: Caller = { identityId: APP, session: { stepId: 's1', sessionName: 'worker' } };
/** Both constructions; they must agree on whether there is a state, and on the state. */
function both(overlay: StateOverlay, caller: Caller = APP_AS_S1, over: Partial<PositionStateInput> = {}): { readonly snapshot: Snapshot; readonly callerArn: string } | null {
  const input = { snapshot: M1_EVIDENCE.snapshot, m1: M1, overlay, keys: KEYS, documents: [DOC_A, DOC_B], ...over };
  const e = projectPosition({ ...input, caller });
  const v = rebuildPosition({ ...input, caller: { identityId: caller.identityId, session: caller.session?.stepId ?? null, sessionName: caller.session?.sessionName ?? null } });
  expect(v.ok, JSON.stringify([e.ok ? '' : e.reason, v.ok ? '' : v.reason])).toBe(e.ok);
  if (!e.ok || !v.ok) return null;
  expect(canonicalDigest(v.value.snapshot)).toEqual(canonicalDigest(e.snapshot));
  expect(v.value.callerArn).toBe(e.callerArn);
  expect(Snapshot.safeParse(e.snapshot).success).toBe(true);
  return e;
}
const slot = (s: Snapshot, owner: string, slotClass: string, key: SlotKey) => s.policySlots.filter((p) => p.owner === owner && p.slotClass === slotClass && JSON.stringify(p.slotKey) === JSON.stringify(key));
const items = (s: Snapshot, owner: string, slotClass: string): unknown => s.listings.find((l) => l.owner === owner && l.slotClass === slotClass)?.items;

describe('what a step writes', () => {
  it('nothing changes without writes, but for the session of the caller', () => {
    const r = both(M1.overlay, { identityId: BOB, session: null });
    expect(r?.snapshot).toEqual(M1_EVIDENCE.snapshot);
    expect(r?.callerArn).toBe('arn:aws:iam::111111111111:user/bob');
    const s = both(M1.overlay);
    expect(s?.callerArn).toBe('arn:aws:sts::111111111111:assumed-role/app/worker');
    expect(s?.snapshot.policySlots).toEqual(M1_EVIDENCE.snapshot.policySlots);
    const session = s?.snapshot.identities.at(-1);
    expect([session?.entityType, session?.arn, s?.snapshot.identities.length]).toEqual(['session', s?.callerArn, M1_EVIDENCE.snapshot.identities.length + 1]);
    expect(s?.snapshot.effective.slice(-2).map((x) => [x.subject === session?.identityId, x.predicate, x.value])).toEqual([
      [true, 'sts.roleArn', { state: 'present', value: 'arn:aws:iam::111111111111:role/app' }],
      [true, 'sts.sessionName', { state: 'present', value: 'worker' }],
    ]);
  });

  it('an inline policy: its document when supplied, and its name in the listing', () => {
    const r = both(overlayOf([put(APP, 'identity-inline', named('x'), m1ContentValue(DOC_A))]));
    expect(slot(r?.snapshot as Snapshot, APP, 'identity-inline', named('x'))).toMatchObject([{ status: 'present', content: DOC_A, evidence: ['ws-1'], freshness: 'fresh' }]);
    expect(items(r?.snapshot as Snapshot, APP, 'identity-inline')).toEqual([named('keep'), named('x')]);
    const unknown = both(overlayOf([put(APP, 'identity-inline', named('x'), m1ContentValue(DOC_A))]), APP_AS_S1, { documents: [DOC_B] });
    expect(slot(unknown?.snapshot as Snapshot, APP, 'identity-inline', named('x'))).toMatchObject([{ status: 'present-content-unknown', content: { state: 'none' } }]);
  });

  it('a slot of the evidence keeps its identifier and its place', () => {
    const before = M1_EVIDENCE.snapshot.policySlots;
    const r = both(overlayOf([remove(APP, 'identity-inline', named('keep'))]));
    expect(r?.snapshot.policySlots.map((s) => s.slotId)).toEqual(before.map((s) => s.slotId));
    expect(slot(r?.snapshot as Snapshot, APP, 'identity-inline', named('keep'))).toMatchObject([{ status: 'known-absent' }]);
    expect(items(r?.snapshot as Snapshot, APP, 'identity-inline')).toEqual([]);
  });

  it('an attachment and a boundary name their policy', () => {
    const r = both(overlayOf([put(APP, 'identity-managed-attachment', arn(NEW_ARN), NEW_ARN), put(APP, 'permissions-boundary', SINGLE, NEW_ARN)]));
    const target = { state: 'attached-policy', target: { by: 'policy-arn', policyArn: NEW_ARN } };
    expect(slot(r?.snapshot as Snapshot, APP, 'identity-managed-attachment', arn(NEW_ARN))).toMatchObject([{ status: 'present', content: target }]);
    expect(slot(r?.snapshot as Snapshot, APP, 'permissions-boundary', SINGLE)).toMatchObject([{ status: 'present', content: target }]);
    // A listing of a single slot is not a list of names, and no write makes a listing complete.
    const listings = (s: Snapshot | undefined) => s?.listings.map((l) => ({ ...l, items: null }));
    expect(listings(r?.snapshot)).toEqual(listings(M1_EVIDENCE.snapshot));
    expect(items(r?.snapshot as Snapshot, APP, 'permissions-boundary')).toEqual(items(M1_EVIDENCE.snapshot, APP, 'permissions-boundary'));
    const gone = both(overlayOf([remove(APP, 'permissions-boundary', SINGLE)]));
    expect(slot(gone?.snapshot as Snapshot, APP, 'permissions-boundary', SINGLE)).toMatchObject([{ status: 'known-absent' }]);
  });
});

describe('what cannot be placed gives no state', () => {
  const X = m1ContentValue(DOC_A);
  it('an owner that is not current, a slot nobody names, a value its slot does not take', () => {
    expect(both(overlayOf([put(TWIN, 'identity-inline', named('x'), X)]))).not.toBeNull();
    for (const w of [
      put(TWIN_OLD, 'identity-inline', named('x'), X),
      put(GHOST, 'identity-inline', named('x'), X),
      put(APP, 'identity-inline', named('unnamed'), X),
      put(APP, 'trust-policy', SINGLE, X),
      put(APP, 'identity-managed-attachment', arn(NEW_ARN), POLICY_ARN),
    ]) expect(both(overlayOf([w])), JSON.stringify(w)).toBeNull();
    // Also when a later step takes the write back.
    expect(both(overlayOf([put(APP, 'identity-inline', named('unnamed'), X)], [remove(APP, 'identity-inline', named('unnamed'))]))).toBeNull();
  });

  it('a caller that is not current, or a session the evidence already has', () => {
    expect(both(M1.overlay, { identityId: TWIN, session: null })?.callerArn).toBe('arn:aws:iam::111111111111:role/twin');
    for (const identityId of [TWIN_OLD, GHOST, 'none']) expect(both(M1.overlay, { identityId, session: null }), identityId).toBeNull();
    expect(both(M1.overlay, { identityId: ANON, session: null })).not.toBeNull();
    const s = both(M1.overlay)?.snapshot as Snapshot;
    expect(both(M1.overlay, APP_AS_S1, { snapshot: s })).toBeNull();
    expect(both(M1.overlay, { identityId: APP, session: { stepId: 's2', sessionName: 'other' } }, { snapshot: s })).not.toBeNull();
  });

  it('both the existence of the caller and what its ARN names now count', () => {
    const alter = (change: (s: Snapshot) => void): Snapshot => {
      const s = structuredClone(M1_EVIDENCE.snapshot);
      change(s);
      return s;
    };
    const gone = alter((s) => { for (const i of s.identities) if (i.identityId === APP) i.existence = 'unknown'; });
    const renamed = alter((s) => { for (const a of s.aliases) if (a.current === APP) a.current = TWIN; });
    for (const snapshot of [gone, renamed]) expect(both(M1.overlay, APP_AS_S1, { snapshot })).toBeNull();
  });

  it('the verifier does not take a session without its name', () => {
    const r = rebuildPosition({ snapshot: M1_EVIDENCE.snapshot, m1: M1, overlay: M1.overlay, keys: KEYS, documents: [], caller: { identityId: APP, session: 's1', sessionName: null } });
    expect(r.ok).toBe(false);
  });
});

it('random changes: both agree, and with a plain map of slots', () => {
  const owner = fc.constantFrom(APP, BOB);
  const inline = fc.record({ owner, slotClass: fc.constant('identity-inline'), key: fc.constantFrom(named('x'), named('y'), named('keep')), value: fc.option(fc.constantFrom(m1ContentValue(DOC_A), m1ContentValue(DOC_B))) });
  const attached = fc.record({ owner, slotClass: fc.constant('identity-managed-attachment'), key: fc.constantFrom(arn(NEW_ARN), arn(POLICY_ARN)), value: fc.boolean() }).map((c) => ({ ...c, value: c.value && c.key.by === 'policy-arn' ? c.key.policyArn : null }));
  const boundary = fc.record({ owner, slotClass: fc.constant('permissions-boundary'), key: fc.constant(SINGLE), value: fc.option(fc.constantFrom(NEW_ARN, BOUNDARY_ARN)) });
  const change = fc.oneof(inline, attached, boundary);
  const place = (c: { owner: string; slotClass: string; key: SlotKey }): string => JSON.stringify([c.owner, c.slotClass, c.key]);
  fc.assert(
    fc.property(fc.array(fc.uniqueArray(change, { minLength: 1, maxLength: 3, selector: place }), { maxLength: 5 }), (sets) => {
      const r = both(overlayOf(...sets.map((set) => set.map((c) => (c.value === null ? remove(c.owner, c.slotClass, c.key) : put(c.owner, c.slotClass, c.key, c.value))))));
      if (r === null) throw new Error('no state');
      const model = new Map(sets.flat().map((c) => [place(c), c]));
      for (const c of model.values()) {
        const [s, ...more] = slot(r.snapshot, c.owner, c.slotClass, c.key);
        expect(more).toEqual([]);
        const value = s?.content.state === 'attached-policy' ? (s.content.target as { policyArn: string }).policyArn : s?.content.state === 'none' ? null : m1ContentValue(s?.content as SlotDocument);
        expect([s?.status, value]).toEqual(c.value === null ? ['known-absent', null] : ['present', c.value]);
        const list = items(r.snapshot, c.owner, c.slotClass) as unknown[] | undefined;
        if (list !== undefined && c.key.by !== 'singleton') expect(list.filter((k) => JSON.stringify(k) === JSON.stringify(c.key)).length).toBe(c.value === null ? 0 : 1);
      }
      const untouched = (s: Snapshot): unknown[] => s.policySlots.filter((p) => !model.has(place({ owner: p.owner, slotClass: p.slotClass, key: p.slotKey })));
      expect(untouched(r.snapshot)).toEqual(untouched(M1_EVIDENCE.snapshot));
    }),
    { numRuns: 100 },
  );
});
