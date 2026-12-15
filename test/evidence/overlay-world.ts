// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Generic synthetic records for the state-overlay tests (M4a, second
 * increment). Owners are abstract `item` and `service` subjects; slot classes
 * `label` (multi), `primary` (singleton) and `tag` (multi on services) have
 * no meaning. Nothing here models IAM, an operation, an effect or a path.
 */
import { STATE_OVERLAY_SEED_SCHEMA, STATE_WRITE_SET_SCHEMA, type EvidenceState, type OverlayIssue, type SlotRef, type SlotWrite, type StateOverlay, type StateScalar } from '../../src/domain/index.js';
import { applyWriteSet, createStateOverlay, type OverlayResult } from '../../src/evidence/index.js';
import { absent, present, rec, seed, unavailable } from './state-world.js';

/** The base evidence state: observed records about abstract keys. */
export function baseState(): EvidenceState {
  return seed([
    rec('r1', 'a', 'label-x', present('red')),
    rec('r2', 'a', 'label-y', absent),
    rec('r3', 'a', 'label-z', present('blue')),
    rec('r4', 'a', 'label-z', present('green'), { source: 'src-b' }),
    rec('r5', 'a', 'primary', present('p1')),
    rec('r6', 'a', 'label-listing', present(true)),
    rec('r7', 'b', 'label-x', unavailable()),
    rec('r8', 's1', 'tag-q', present(1), { kind: 'service' }),
  ]);
}

export const SCOPE = {
  overlayId: 'overlay-a',
  slotClasses: [
    { slotClass: 'label', subjectKind: 'item', cardinality: 'multi' },
    { slotClass: 'primary', subjectKind: 'item', cardinality: 'singleton' },
    { slotClass: 'tag', subjectKind: 'service', cardinality: 'multi' },
  ],
  writers: ['model-1', 'model-2'],
};

export const named = (subject: string, slotClass: string, name: string, subjectKind = 'item'): SlotRef => ({ subjectKind, subject, slotClass, slotKey: { by: 'name', name } });
export const single = (subject: string, slotClass = 'primary', subjectKind = 'item'): SlotRef => ({ subjectKind, subject, slotClass, slotKey: { by: 'singleton' } });
export const key = (subject: string, attribute: string, subjectKind = 'item') => ({ subjectKind, subject, attribute });

export const BINDINGS = [
  { slot: named('a', 'label', 'x'), key: key('a', 'label-x') },
  { slot: named('a', 'label', 'y'), key: key('a', 'label-y') },
  { slot: named('a', 'label', 'z'), key: key('a', 'label-z') },
  { slot: single('a'), key: key('a', 'primary') },
  { slot: named('b', 'label', 'x'), key: key('b', 'label-x') },
  { slot: named('s1', 'tag', 'q', 'service'), key: key('s1', 'tag-q', 'service') },
];

export const LISTINGS = [
  { owner: { subjectKind: 'item', subject: 'a' }, slotClass: 'label', completeness: 'complete', basis: ['r6'] },
  { owner: { subjectKind: 'item', subject: 'b' }, slotClass: 'label', completeness: 'incomplete', basis: [] },
];

export function seedDoc(base: EvidenceState, parts: { scope?: unknown; bindings?: unknown[]; listings?: unknown[]; baseRef?: unknown } = {}): Record<string, unknown> {
  return {
    schema: STATE_OVERLAY_SEED_SCHEMA,
    base: parts.baseRef ?? { stateDigest: base.stateDigest, observedDigest: base.observedDigest },
    scope: parts.scope ?? SCOPE,
    bindings: parts.bindings ?? BINDINGS,
    listings: parts.listings ?? LISTINGS,
  };
}

export const put = (slot: SlotRef, value: StateScalar): SlotWrite => ({ op: 'put', slot, value });
export const remove = (slot: SlotRef): SlotWrite => ({ op: 'remove', slot });

export function writeSetDoc(base: string, writeSetId: string, writes: unknown[], writer = 'model-1'): Record<string, unknown> {
  return { schema: STATE_WRITE_SET_SCHEMA, base, writeSetId, writer, authority: 'hypothetical', rationale: 'synthetic modelled write', writes };
}

export function ok<T>(r: OverlayResult<T>): T {
  if (!r.ok) throw new Error(`unexpected issues: ${JSON.stringify(r.issues)}`);
  return r.value;
}

export function codes<T>(r: OverlayResult<T>): string[] {
  if (r.ok) throw new Error('expected a rejection');
  return [...new Set(r.issues.map((i: OverlayIssue) => i.code))].sort();
}

export function issuesOf<T>(r: OverlayResult<T>): readonly OverlayIssue[] {
  if (r.ok) throw new Error('expected a rejection');
  return r.issues;
}

export const overlayOn = (base: EvidenceState, parts: Parameters<typeof seedDoc>[1] = {}): StateOverlay => ok(createStateOverlay(base, seedDoc(base, parts)));
export const write = (o: StateOverlay, id: string, writes: unknown[], writer = 'model-1'): StateOverlay => ok(applyWriteSet(o, writeSetDoc(o.overlayDigest, id, writes, writer)));
