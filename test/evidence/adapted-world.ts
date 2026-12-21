// SPDX-License-Identifier: AGPL-3.0-or-later
/** Group evidence worlds through the group adapter, and outputs recorded otherwise with every digest computed again. Synthetic evidence only. */
import { STATE_OVERLAY_SEED_SCHEMA, type GroupEvidence, type GroupListingEntry, type GroupOverlayAdapterOutput } from '../../src/domain/index.js';
import { adaptGroupEvidence, createStateOverlay, type GroupAdapterResult } from '../../src/evidence/index.js';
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
