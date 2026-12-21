// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Synthetic seeds for the overlay ancestry tests: an ingest run published by
 * `ingest`, its v0.1 adapter output, group evidence linked to it and the v0.2
 * output, each in a temporary store. Write sets put abstract values into
 * slots of the seed overlays; they model no operation or effect.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { publishGroupEvidence } from '../../src/application/group-lineage.js';
import { ingest } from '../../src/application/ingest.js';
import { IngestConfig, STATE_WRITE_SET_SCHEMA, Snapshot, type ArtifactRef, type CanonicalRef, type GroupOverlayAdapterOutput, type M1OverlayAdapterOutput, type SlotRef, type SlotWrite, type StateOverlay } from '../../src/domain/index.js';
import { adaptGroupEvidence, adaptM1Snapshot } from '../../src/evidence/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import type { ArtifactStore } from '../../src/ports/index.js';
import { SOURCES, bundle, config } from '../evidence/helpers.js';
import { docSlot, roleObs } from '../evidence/m1-adapter-world.js';
import { CONFIG, G, POLICY_DOC, U, World, gid, uid } from '../evidence/group-world.js';

export const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
export const objectPath = (ws: string, ref: ArtifactRef): string => path.join(ws, 'objects', ref.kind, 'sha256', ref.sha256.slice(0, 2), ref.sha256);

export async function withStore<T>(ws: string, use: (store: FsArtifactStore) => Promise<T>): Promise<T> {
  const store = await FsArtifactStore.open(ws);
  try {
    return await use(store);
  } finally {
    await store.dispose();
  }
}

export interface Seeds {
  readonly ws: string;
  readonly runId: string;
  readonly m1: M1OverlayAdapterOutput;
  readonly group: GroupOverlayAdapterOutput;
  readonly groupManifest: CanonicalRef;
}

/** Publishes a run for role `name` into `ws`, links group evidence to it and adapts both. `missing` M1 files are named but not supplied; `extend` adds group evidence. */
export async function publishSeeds(ws: string, fixture: string, name: string, files: Readonly<Record<string, string>> = {}, missing: readonly string[] = [], extend: (w: World) => void = () => undefined): Promise<Seeds> {
  mkdirSync(fixture, { recursive: true });
  const named = [...Object.keys(files), ...missing];
  const bundleText = JSON.stringify({ ...bundle([roleObs(name), ...named.map((f, i) => docSlot(`d${String(i)}`, `p${String(i)}`, f, {}))]), sources: SOURCES });
  writeFileSync(path.join(fixture, 'bundle.json'), bundleText);
  for (const [file, content] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(fixture, file)), { recursive: true });
    writeFileSync(path.join(fixture, file), content);
  }
  writeFileSync(path.join(fixture, 'ingest-config.json'), JSON.stringify(config()));
  const outcome = await ingest({ fixture, config: path.join(fixture, 'ingest-config.json'), workspace: ws, candidates: null });
  if (outcome.kind !== 'published') throw new Error(JSON.stringify(outcome).slice(0, 400));
  const { runId } = outcome.summary as { runId: string };
  return withStore(ws, async (store) => {
    const run = await store.readRun(runId);
    if (!run.ok || run.value.manifest.schema !== 'stratovigil.run-manifest/v0.1') throw new Error('not an ingest run');
    const snapshotRef = run.value.manifest.semantic.outputs.find((o) => o.role === 'snapshot')?.ref;
    if (snapshotRef === undefined) throw new Error('snapshot');
    const read = await store.read(snapshotRef);
    if (!read.ok) throw new Error('read');
    const m1Input = { snapshot: Snapshot.parse(JSON.parse(new TextDecoder().decode(read.value))), bundleBytes: enc(bundleText), config: IngestConfig.parse(config()), documents: new Map(Object.entries(files).map(([f, c]) => [f, enc(c)] as const)) };
    const m1 = adaptM1Snapshot(m1Input);
    if (!m1.ok) throw new Error(JSON.stringify(m1.issues.slice(0, 3)));

    const w = new World();
    w.group(G('ops'), gid(1));
    w.user(U('alice'), uid(1));
    w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }]);
    w.inlineListing(G('ops'), ['ops-inline']);
    w.inlinePolicy(G('ops'), 'ops-inline', w.doc('docs/ops-inline.json', POLICY_DOC('s3:GetObject')));
    extend(w);
    const bundleBytes = enc(JSON.stringify(w.bundle()));
    const published = await publishGroupEvidence({ store, runId, bundleBytes, configBytes: enc(JSON.stringify(CONFIG)), documents: w.documents });
    if (!published.ok) throw new Error(JSON.stringify(published.issues));
    const group = adaptGroupEvidence({ m1: m1Input, group: { evidence: published.value.evidence, bundleBytes, config: CONFIG, documents: w.documents } });
    if (!group.ok) throw new Error(JSON.stringify(group.issues.slice(0, 3)));
    return { ws, runId, m1: m1.value, group: group.value, groupManifest: published.value.ref };
  });
}

/** An unbound named slot of the first M1 owner of a seed overlay. */
export function slot(o: StateOverlay, name: string): SlotRef {
  const bound = o.bindings.find((b) => b.slot.slotClass === 'identity-inline')?.slot;
  if (bound === undefined) throw new Error('no slot');
  return { subjectKind: bound.subjectKind, subject: bound.subject, slotClass: bound.slotClass, slotKey: { by: 'name', name } };
}

export const put = (s: SlotRef, value: string): SlotWrite => ({ op: 'put', slot: s, value });

/** A write-set document of the one declared writer of `seed`, prepared against the overlay `base`. */
export const writeSet = (seed: StateOverlay, base: string, writeSetId: string, writes: readonly SlotWrite[]): Record<string, unknown> => ({
  schema: STATE_WRITE_SET_SCHEMA,
  base,
  writeSetId,
  writer: seed.scope.writers[0],
  authority: 'hypothetical',
  rationale: 'synthetic modelled write',
  writes,
});

/** A copy of an overlay, changed, with its self-digest computed again. */
export function resealedOverlay(o: StateOverlay, change: (copy: Record<string, unknown>) => void): Record<string, unknown> {
  const copy = JSON.parse(JSON.stringify(o)) as Record<string, unknown>;
  delete copy['overlayDigest'];
  change(copy);
  const d = canonicalDigest(copy);
  if (!d.ok) throw new Error(d.error);
  return { ...copy, overlayDigest: d.value };
}

/** A read-only view of a store that answers some references with other bytes; any write is a test failure. */
export function answering(inner: ArtifactStore, answers: ReadonlyMap<string, Uint8Array> = new Map()): ArtifactStore {
  return {
    read: (ref) => {
      const bytes = answers.get(ref.sha256);
      return bytes === undefined ? inner.read(ref) : Promise.resolve({ ok: true as const, value: bytes });
    },
    verify: (ref) => inner.verify(ref),
    readRun: (id) => inner.readRun(id),
    listRuns: () => inner.listRuns(),
    dispose: () => Promise.resolve(),
    putRaw: () => Promise.reject(new Error('no write expected')),
    putCanonical: () => Promise.reject(new Error('no write expected')),
    publishRun: () => Promise.reject(new Error('no write expected')),
  };
}
