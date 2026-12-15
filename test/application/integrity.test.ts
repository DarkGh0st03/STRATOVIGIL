// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Transitive artefact integrity (M1-R4). The store verifies only the
 * references a run manifest names directly; these tests tamper with or remove
 * artefacts reached only through other artefacts (canonical and raw policy
 * documents, candidate objects) and with cross-artefact consistency, after and
 * before publication.
 */
import { cpSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { ingest } from '../../src/application/ingest.js';
import { INTEGRITY_LIMITS, checkRunIntegrity, publishVerifiedRun, verifyPublishedRun } from '../../src/application/integrity.js';
import { CandidateRecords, GraphModel, Snapshot, SnapshotManifest, type ArtifactRef, type RunManifest } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';

// End-to-end ingests on the real file system: an explicit bound instead of the 5 s default, which a loaded host can exceed.
vi.setConfig({ testTimeout: 30_000, hookTimeout: 60_000 });

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const FIXTURE = path.join(root, 'test', 'fixtures', 'm1', 'basic');
const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-m1-r4-'));
let counter = 0;
const fresh = (name: string): string => path.join(scratch, `${String((counter += 1))}-${name}`);

let base = '';
let manifest: RunManifest;
let runId = '';
let snapshot: Snapshot;
let records: CandidateRecords;

function objectPath(workspace: string, ref: ArtifactRef): string {
  return path.join(workspace, 'objects', ref.kind, 'sha256', ref.sha256.slice(0, 2), ref.sha256);
}

async function withStore<T>(workspace: string, use: (store: FsArtifactStore) => Promise<T>): Promise<T> {
  const store = await FsArtifactStore.open(workspace);
  try {
    return await use(store);
  } finally {
    await store.dispose();
  }
}

async function readJson(workspace: string, ref: ArtifactRef): Promise<unknown> {
  return withStore(workspace, async (store) => {
    const read = await store.read(ref);
    if (!read.ok) throw new Error(read.error.message);
    return JSON.parse(new TextDecoder().decode(read.value)) as unknown;
  });
}

/** A copy of the published workspace, so each test tampers with its own store. */
function copy(): string {
  const dir = fresh('ws');
  cpSync(base, dir, { recursive: true });
  return dir;
}

/** A copy holding the objects only (no published run). */
function unpublishedCopy(): string {
  const dir = copy();
  rmSync(path.join(dir, 'runs'), { recursive: true, force: true });
  return dir;
}

function reseal(semantic: RunManifest['semantic']): RunManifest {
  const digest = canonicalDigest(semantic);
  if (!digest.ok) throw new Error(digest.error);
  return { ...manifest, semantic, semanticDigest: digest.value };
}

const outputRef = (role: string): ArtifactRef => {
  const ref = manifest.semantic.outputs.find((o) => o.role === role)?.ref;
  if (ref === undefined) throw new Error(role);
  return ref;
};

beforeAll(async () => {
  base = fresh('base');
  const outcome = await ingest({ fixture: FIXTURE, config: path.join(FIXTURE, 'ingest-config.json'), workspace: base, candidates: path.join(FIXTURE, 'candidates.json') });
  if (outcome.kind !== 'published') throw new Error(JSON.stringify(outcome));
  runId = (outcome.summary as { runId: string }).runId;
  await withStore(base, async (store) => {
    const run = await store.readRun(runId);
    if (!run.ok) throw new Error(run.error.message);
    if (run.value.manifest.schema !== 'stratovigil.run-manifest/v0.1') throw new Error('not an ingest run');
    manifest = run.value.manifest;
  });
  snapshot = Snapshot.parse(await readJson(base, outputRef('snapshot')));
  records = CandidateRecords.parse(await readJson(base, outputRef('candidate-records')));
});

afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

/** Raw documents are direct manifest inputs (checked by the store); canonical documents are reached only through the snapshot. */
function acceptedDocument(): { canonical: ArtifactRef } {
  for (const o of snapshot.observations) for (const d of o.documents) if (d.state === 'accepted') return { canonical: d.canonical };
  throw new Error('fixture has no accepted document');
}

/**
 * M1-R4.1: an otherwise valid, content-addressed snapshot manifest whose
 * metadata is altered; the altered object still satisfies the schema.
 */
async function alteredSnapshotManifest(change: (sm: SnapshotManifest) => SnapshotManifest): Promise<{ semantic: RunManifest['semantic']; ws: string }> {
  const ws = unpublishedCopy();
  const altered = SnapshotManifest.parse(change(SnapshotManifest.parse(await readJson(ws, outputRef('snapshot-manifest')))));
  const ref = await withStore(ws, async (store) => {
    const put = await store.putCanonical(altered);
    if (!put.ok) throw new Error(put.error.message);
    return put.value;
  });
  return { ws, semantic: { ...manifest.semantic, outputs: manifest.semantic.outputs.map((o) => (o.role === 'snapshot-manifest' ? { role: 'snapshot-manifest', ref } : o)) } };
}

describe('published runs are verified transitively', () => {
  it('verifies an untouched published run and stays within its explicit bounds', async () => {
    const result = await withStore(base, (store) => checkRunIntegrity(store, manifest));
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.referencesChecked).toBeLessThanOrEqual(INTEGRITY_LIMITS.maxReferences);
      expect(result.value.objectReads).toBeLessThanOrEqual(INTEGRITY_LIMITS.maxObjectReads);
    }
    expect((await withStore(base, (store) => verifyPublishedRun(store, runId))).ok).toBe(true);
  });

  it.each([
    ['a canonical policy document named only by the snapshot', (): ArtifactRef => acceptedDocument().canonical, /^canonical-document-/],
    [
      'a candidate object named only by the candidate records',
      (): ArtifactRef => {
        const ref = records.records.find((r) => r.canonical !== null)?.canonical;
        if (ref == null) throw new Error('no candidate object');
        return ref;
      },
      /^candidate-/,
    ],
  ])('detects tampering with %s after publication, which the direct manifest check misses', async (_name, refOf, code) => {
    const ws = copy();
    writeFileSync(objectPath(ws, refOf()), '{"tampered":true}');
    await withStore(ws, async (store) => {
      expect((await store.readRun(runId)).ok).toBe(true);
      const verified = await verifyPublishedRun(store, runId);
      expect(verified).toMatchObject({ ok: false, stage: 'integrity' });
      if (!verified.ok) expect(verified.issues[0]?.code).toMatch(code);
    });
  });

  it('detects a deleted canonical policy document after publication', async () => {
    const ws = copy();
    unlinkSync(objectPath(ws, acceptedDocument().canonical));
    const verified = await withStore(ws, (store) => verifyPublishedRun(store, runId));
    expect(verified).toMatchObject({ ok: false, stage: 'integrity', issues: [{ code: 'canonical-document-missing' }] });
  });
});

describe('publication requires transitive integrity', () => {
  it('refuses to publish when a transitively referenced object is missing (the direct check alone would publish)', async () => {
    const ws = unpublishedCopy();
    unlinkSync(objectPath(ws, acceptedDocument().canonical));
    await withStore(ws, async (store) => {
      const refused = await publishVerifiedRun(store, manifest);
      expect(refused).toMatchObject({ ok: false, stage: 'integrity', issues: [{ code: 'canonical-document-missing' }] });
      expect(await store.listRuns()).toEqual({ ok: true, value: [] });
    });
    const direct = unpublishedCopy();
    unlinkSync(objectPath(direct, acceptedDocument().canonical));
    await withStore(direct, async (store) => {
      expect((await store.publishRun(manifest)).ok).toBe(true);
    });
  });

  const variants: [string, () => Promise<{ semantic: RunManifest['semantic']; ws: string }>, string][] = [
    [
      'a semantic configuration digest that differs from the configuration',
      async () => Promise.resolve({ ws: unpublishedCopy(), semantic: { ...manifest.semantic, semanticConfigDigest: 'f'.repeat(64) } }),
      'config-digest',
    ],
    [
      'a missing snapshot manifest output',
      async () => Promise.resolve({ ws: unpublishedCopy(), semantic: { ...manifest.semantic, outputs: manifest.semantic.outputs.filter((o) => o.role !== 'snapshot-manifest') } }),
      'role-cardinality',
    ],
    [
      'candidate records without a candidate set',
      async () => Promise.resolve({ ws: unpublishedCopy(), semantic: { ...manifest.semantic, inputs: manifest.semantic.inputs.filter((i) => i.role !== 'candidate-set') } }),
      'role-cardinality',
    ],
    [
      'a policy document input not named by the snapshot',
      async () => {
        const ws = unpublishedCopy();
        const ref = await withStore(ws, async (store) => {
          const put = await store.putRaw(new TextEncoder().encode('{"Version":"2012-10-17","Statement":[]}'));
          if (!put.ok) throw new Error(put.error.message);
          return put.value;
        });
        return { ws, semantic: { ...manifest.semantic, inputs: [...manifest.semantic.inputs, { role: 'policy-document', file: 'stray.json', ref }] } };
      },
      'snapshot-documents',
    ],
    [
      'a graph that does not derive from the snapshot',
      async () => {
        const ws = unpublishedCopy();
        const graph = GraphModel.parse(await readJson(ws, outputRef('graph')));
        const altered = { ...graph, edges: graph.edges.slice(1) };
        const ref = await withStore(ws, async (store) => {
          const put = await store.putCanonical(altered);
          if (!put.ok) throw new Error(put.error.message);
          return put.value;
        });
        return { ws, semantic: { ...manifest.semantic, outputs: manifest.semantic.outputs.map((o) => (o.role === 'graph' ? { role: 'graph', ref } : o)) } };
      },
      'graph-not-reproducible',
    ],
    [
      'a snapshot whose scope differs from the configuration',
      async () => {
        const ws = unpublishedCopy();
        const altered = { ...snapshot, scope: { ...snapshot.scope, regions: [] } };
        const ref = await withStore(ws, async (store) => {
          const put = await store.putCanonical(altered);
          if (!put.ok) throw new Error(put.error.message);
          return put.value;
        });
        return { ws, semantic: { ...manifest.semantic, outputs: manifest.semantic.outputs.map((o) => (o.role === 'snapshot' ? { role: 'snapshot', ref } : o)) } };
      },
      'snapshot-config',
    ],
    [
      'a snapshot manifest whose coverage entry count differs from the snapshot coverage',
      async () => alteredSnapshotManifest((sm) => ({ ...sm, coverageSummary: { ...sm.coverageSummary, entries: sm.coverageSummary.entries + 1 } })),
      'snapshot-manifest-coverage',
    ],
    [
      'a snapshot manifest whose per-status coverage counts differ from the snapshot coverage',
      async () =>
        alteredSnapshotManifest((sm) => {
          const [first, ...rest] = sm.coverageSummary.byStatus;
          if (first === undefined) throw new Error('fixture has no coverage');
          return { ...sm, coverageSummary: { ...sm.coverageSummary, byStatus: [{ ...first, count: first.count + 1 }, ...rest] } };
        }),
      'snapshot-manifest-coverage',
    ],
    [
      'a snapshot manifest declaring another ingestion protocol version',
      async () => alteredSnapshotManifest((sm) => ({ ...sm, protocol: { ...sm.protocol, version: '9.9.9' } })),
      'snapshot-manifest-protocol',
    ],
    [
      'more references than the traversal bound',
      async () => {
        const doc = manifest.semantic.inputs.find((i) => i.role === 'policy-document');
        if (doc === undefined) throw new Error('no document input');
        return Promise.resolve({ ws: unpublishedCopy(), semantic: { ...manifest.semantic, inputs: [...manifest.semantic.inputs, ...Array.from({ length: INTEGRITY_LIMITS.maxReferences }, () => doc)] } });
      },
      'limit-references',
    ],
  ];

  it.each(variants)('refuses %s before publication', async (_name, make, code) => {
    const { ws, semantic } = await make();
    await withStore(ws, async (store) => {
      const refused = await publishVerifiedRun(store, reseal(semantic));
      expect(refused).toMatchObject({ ok: false, stage: 'integrity', issues: [{ code }] });
      expect(await store.listRuns()).toEqual({ ok: true, value: [] });
    });
  });
});
