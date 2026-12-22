// SPDX-License-Identifier: AGPL-3.0-or-later
/** Group evidence worlds through the group adapter, and outputs recorded otherwise with every digest computed again. Synthetic evidence only. */
import { EVIDENCE_STATE_SEED_SCHEMA, STATE_OVERLAY_SEED_SCHEMA, type GroupEvidence, type GroupListingEntry, type GroupOverlayAdapterOutput, type GroupRecordEntry, type ObservedRecord } from '../../src/domain/index.js';
import { adaptGroupEvidence, createEvidenceState, createStateOverlay, validateGroupAdapterOutput, type GroupAdapterResult } from '../../src/evidence/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { CONFIG, review, type World } from './group-world.js';
import { roleObs, world as m1World } from './m1-adapter-world.js';

const M1 = m1World([roleObs()]);
const enc = (v: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify(v));

export function adapted(w: World): { evidence: GroupEvidence; output: GroupOverlayAdapterOutput } {
  const bundle = w.bundle();
  const { evidence } = review(w, CONFIG, bundle);
  const r = adaptGroupEvidence({ m1: M1, group: { evidence, bundleBytes: enc(bundle), config: CONFIG, documents: w.documents } });
  if (!r.ok) throw new Error(JSON.stringify(r.issues.slice(0, 3)));
  return { evidence, output: r.value };
}

export const issuesOf = <T>(r: GroupAdapterResult<T>): string[] => {
  if (r.ok) throw new Error('expected a rejection');
  return r.issues.map((i) => `${i.code} ${i.message}`);
};

export const listingOf = (o: GroupOverlayAdapterOutput, inventoryId: string): GroupListingEntry => {
  const l = o.group.listings.find((x) => x.inventoryId === inventoryId);
  if (l === undefined) throw new Error(`no listing ${inventoryId}`);
  return l;
};

/** The output with one inventory recorded otherwise, in its tables and its overlay, and every digest computed again. */
export function recorded(o: GroupOverlayAdapterOutput, inventoryId: string, change: { observedCompleteness: string; state: string; declared: 'complete' | 'incomplete' }): unknown {
  const listing = listingOf(o, inventoryId);
  const { base, scope, bindings } = o.overlay;
  const overlay = createStateOverlay(o.state, { schema: STATE_OVERLAY_SEED_SCHEMA, base, scope, bindings, listings: o.overlay.listings.map((l) => (l.owner.subject === listing.subject && l.slotClass === listing.slotClass ? { ...l, completeness: change.declared } : l)) });
  if (!overlay.ok) throw new Error(JSON.stringify(overlay.issues));
  const copy = JSON.parse(JSON.stringify(o)) as Record<string, unknown> & { group: { listings: Record<string, unknown>[] } };
  delete copy['artifactDigest'];
  copy.group.listings = copy.group.listings.map((l) => (l['inventoryId'] === inventoryId ? { ...l, ...change } : l));
  copy['overlay'] = JSON.parse(JSON.stringify(overlay.value));
  const d = canonicalDigest(copy);
  if (!d.ok) throw new Error(d.error);
  return { ...copy, artifactDigest: d.value };
}

type Editable<T> = T extends readonly (infer E)[] ? Editable<E>[] : T extends object ? { -readonly [K in keyof T]: Editable<T[K]> } : T;
export interface EditableTables {
  readonly records: Editable<ObservedRecord>[];
  readonly group: Editable<GroupOverlayAdapterOutput['group']>;
  readonly listings: Editable<GroupOverlayAdapterOutput['overlay']['listings']>;
}

/** The id the adapter gives a record. */
const recordId = (observationId: string, role: GroupRecordEntry['role'], key: ObservedRecord['key']): string => {
  const d = canonicalDigest({ d: 'stratovigil.group-adapter.record/v1', observationId, role, key });
  if (!d.ok) throw new Error(d.error);
  return `r-${d.value}`;
};

/**
 * An output edited in its records, tables and declarations, with the state,
 * the overlay and every digest made again: what somebody who can write a
 * stored output can give. It is read back by the module, which must accept it.
 */
export function resealed(o: GroupOverlayAdapterOutput, edit: (t: EditableTables) => void): GroupOverlayAdapterOutput {
  const t = structuredClone({ records: o.state.records, group: o.group, listings: o.overlay.listings }) as EditableTables;
  edit(t);
  t.group.records.sort((a, b) => (a.recordId < b.recordId ? -1 : 1));
  const state = createEvidenceState({ schema: EVIDENCE_STATE_SEED_SCHEMA, scope: o.state.scope, records: t.records, annotations: [] });
  if (!state.ok) throw new Error(JSON.stringify(state.issues));
  const { stateDigest, observedDigest } = state.value;
  const overlay = createStateOverlay(state.value, { schema: STATE_OVERLAY_SEED_SCHEMA, base: { stateDigest, observedDigest }, scope: o.overlay.scope, bindings: o.overlay.bindings, listings: t.listings });
  if (!overlay.ok) throw new Error(JSON.stringify(overlay.issues));
  const body: Record<string, unknown> = { ...o, state: state.value, overlay: overlay.value, group: t.group };
  delete body['artifactDigest'];
  const d = canonicalDigest(body);
  if (!d.ok) throw new Error(d.error);
  const r = validateGroupAdapterOutput(JSON.parse(JSON.stringify({ ...body, artifactDigest: d.value })));
  if (!r.ok) throw new Error(JSON.stringify(r.issues));
  return r.value;
}

/** Adds, to the only entry of a membership inventory, a record of the same observation that says the entry is absent. No adapter writes one. */
export function alsoAbsent(t: EditableTables, inventoryId: string): void {
  const slot = t.group.slots.find((x) => x.inventoryId === inventoryId);
  const entry = t.group.records.find((r) => r.recordId === slot?.records[0]);
  const record = t.records.find((r) => r.recordId === entry?.recordId);
  if (slot === undefined || entry === undefined || record === undefined) throw new Error('no entry');
  const id = recordId(entry.observationId, 'slot-existence', record.key);
  t.records.push({ ...record, recordId: id, observation: { status: 'absent' } });
  t.group.records.push({ ...entry, recordId: id, role: 'slot-existence' });
  slot.records = [...slot.records, id].sort();
}

/** Records a membership inventory as not current, and keeps what its entries say. No adapter keeps them. */
export function notCurrent(t: EditableTables, inventoryId: string): void {
  const applicability = { state: 'unknown', reason: 'recorded as unknown' } as const;
  for (const l of t.group.listings) if (l.inventoryId === inventoryId) {
    Object.assign(l, { applicability, state: 'unknown', declared: 'incomplete', basis: [] });
    for (const d of t.listings) if (d.owner.subject === l.subject && d.slotClass === l.slotClass) Object.assign(d, { completeness: 'incomplete', basis: [] });
  }
  for (const s of t.group.slots) if (s.inventoryId === inventoryId) s.applicability = applicability;
}
