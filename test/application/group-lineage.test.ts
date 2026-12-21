// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Group-evidence manifest and lineage of a v0.2 adapter output: publication
 * linked to a verified ingest run, the manifest as trust anchor, the M1 part
 * through the accepted v0.1 lineage, the group part from the bound material,
 * reproduction, coverage and typed failures. Synthetic runs only, published
 * by `ingest` into temporary stores.
 */
import { mkdirSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { FsArtifactStore } from '../../src/adapters/index.js';
import { publishGroupEvidence, verifyGroupAdapterLineage, type GroupAdapterLineageResult } from '../../src/application/group-lineage.js';
import { ingest } from '../../src/application/ingest.js';
import { CONFIG_LIMITS, GROUP_EVIDENCE_MANIFEST_SCHEMA, IngestConfig, Snapshot, type ArtifactRef, type CanonicalRef, type GroupEvidence, type GroupEvidenceManifest, type GroupOverlayAdapterOutput, type RunManifest } from '../../src/domain/index.js';
import { adaptGroupEvidence, serializeGroupAdapterOutput } from '../../src/evidence/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import type { ArtifactStore } from '../../src/ports/index.js';
import { SOURCES, bundle, config } from '../evidence/helpers.js';
import { POLICY, docSlot, roleObs } from '../evidence/m1-adapter-world.js';
import { CONFIG, G, P, POLICY_DOC, U, World, gid, pid, uid } from '../evidence/group-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 120_000 });

const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-group-lineage-'));
let counter = 0;
const fresh = (name: string): string => path.join(scratch, `${String((counter += 1))}-${name}`);
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

async function withStore<T>(ws: string, use: (store: FsArtifactStore) => Promise<T>): Promise<T> {
  const store = await FsArtifactStore.open(ws);
  try {
    return await use(store);
  } finally {
    await store.dispose();
  }
}

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const json = (bytes: Uint8Array): unknown => JSON.parse(new TextDecoder().decode(bytes)) as unknown;
const objectPath = (ws: string, ref: ArtifactRef): string => path.join(ws, 'objects', ref.kind, 'sha256', ref.sha256.slice(0, 2), ref.sha256);

interface Run {
  readonly ws: string;
  readonly runId: string;
  readonly manifest: RunManifest;
  readonly bundleBytes: Uint8Array;
  readonly files: Record<string, string>;
}

/** Publishes a synthetic M1 run with `ingest`. */
async function publishRun(name: string, files: Record<string, string> = {}): Promise<Run> {
  const fixture = fresh('fixture');
  mkdirSync(fixture, { recursive: true });
  const observations = [roleObs(name), ...Object.keys(files).map((f, i) => docSlot(`d${String(i)}`, `p${String(i)}`, f, {}))];
  const bundleText = JSON.stringify({ ...bundle(observations), sources: SOURCES });
  writeFileSync(path.join(fixture, 'bundle.json'), bundleText);
  for (const [file, content] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(fixture, file)), { recursive: true });
    writeFileSync(path.join(fixture, file), content);
  }
  writeFileSync(path.join(fixture, 'ingest-config.json'), JSON.stringify(config()));
  const ws = fresh('ws');
  const outcome = await ingest({ fixture, config: path.join(fixture, 'ingest-config.json'), workspace: ws, candidates: null });
  if (outcome.kind !== 'published') throw new Error(JSON.stringify(outcome).slice(0, 400));
  const runId = (outcome.summary as { runId: string }).runId;
  const manifest = await withStore(ws, async (store) => {
    const r = await store.readRun(runId);
    if (!r.ok || r.value.manifest.schema !== 'stratovigil.run-manifest/v0.1') throw new Error('not an ingest run');
    return r.value.manifest;
  });
  return { ws, runId, manifest, bundleBytes: enc(bundleText), files };
}

interface Linked {
  readonly run: Run;
  readonly world: World;
  readonly groupBundle: Uint8Array;
  readonly groupConfig: Uint8Array;
  readonly ref: CanonicalRef;
  readonly manifest: GroupEvidenceManifest;
  readonly evidence: GroupEvidence;
  readonly output: GroupOverlayAdapterOutput;
}

function groupWorld(): World {
  const w = new World();
  w.group(G('ops'), gid(1));
  w.user(U('alice'), uid(1));
  w.members(G('ops'), [{ arn: U('alice'), userId: uid(1) }]);
  w.inlineListing(G('ops'), ['ops-inline']);
  w.inlinePolicy(G('ops'), 'ops-inline', w.doc('docs/ops-inline.json', POLICY_DOC('s3:GetObject')));
  w.managedListing(G('ops'), [P('ops-managed')]);
  w.policy(P('ops-managed'), pid(1), 'v1');
  w.version(P('ops-managed'), 'v1', true, w.doc('docs/ops-v1.json', POLICY_DOC('ec2:Describe*')));
  return w;
}

/** Links group evidence to a run and adapts both; `withheld` group documents are not supplied at publication. */
async function linked(run: Run, w: World = groupWorld(), opts: { withheld?: readonly string[]; groupConfig?: object; selection?: readonly string[] } = {}): Promise<Linked> {
  const groupBundle = enc(JSON.stringify(w.bundle()));
  const groupConfig = enc(JSON.stringify(opts.groupConfig ?? CONFIG));
  const documents = new Map([...w.documents].filter(([f]) => !(opts.withheld ?? []).includes(f)));
  const published = await withStore(run.ws, (store) => publishGroupEvidence({ store, runId: run.runId, bundleBytes: groupBundle, configBytes: groupConfig, documents }));
  if (!published.ok) throw new Error(JSON.stringify(published.issues));
  const snapshotRef = run.manifest.semantic.outputs.find((o) => o.role === 'snapshot')?.ref;
  if (snapshotRef === undefined) throw new Error('snapshot');
  const snapshot = await withStore(run.ws, async (store) => {
    const r = await store.read(snapshotRef);
    if (!r.ok) throw new Error('read');
    return Snapshot.parse(json(r.value));
  });
  const groupDocs = new Map([...documents].filter(([f]) => opts.selection === undefined || opts.selection.includes(f)));
  const r = adaptGroupEvidence({
    m1: { snapshot, bundleBytes: run.bundleBytes, config: IngestConfig.parse(config()), documents: new Map(Object.entries(run.files).map(([f, c]) => [f, enc(c)] as const)) },
    group: { evidence: published.value.evidence, bundleBytes: groupBundle, config: JSON.parse(new TextDecoder().decode(groupConfig)) as unknown, documents: groupDocs },
  });
  if (!r.ok) throw new Error(JSON.stringify(r.issues.slice(0, 3)));
  return { run, world: w, groupBundle, groupConfig, ref: published.value.ref, manifest: published.value.manifest, evidence: published.value.evidence, output: r.value };
}

const verify = (ws: string, groupManifest: CanonicalRef, output: unknown, allowUnavailableDocuments?: boolean): Promise<GroupAdapterLineageResult> =>
  withStore(ws, (store) => verifyGroupAdapterLineage({ store, groupManifest, output, ...(allowUnavailableDocuments === undefined ? {} : { allowUnavailableDocuments }) }));

function failure(r: GroupAdapterLineageResult): { status: string; code: string } {
  if (r.ok) throw new Error('expected a failure');
  return { status: r.status, code: r.issues[0]?.code ?? '' };
}

/** Stores a forged manifest (changed, re-canonicalized) and returns its reference. */
async function forgedManifest(ws: string, m: GroupEvidenceManifest, change: (m: GroupEvidenceManifest) => GroupEvidenceManifest): Promise<CanonicalRef> {
  return withStore(ws, async (store) => {
    const r = await store.putCanonical(change(structuredClone(m)));
    if (!r.ok) throw new Error(r.error.message);
    return r.value;
  });
}

interface EditableOutput {
  artifactDigest?: string;
  input: { group: { documents: { files: string[] }; configDigest: string } };
  group: { records: { rawPointer: string }[] };
}

function resealed(o: GroupOverlayAdapterOutput, change: (b: EditableOutput) => void): unknown {
  const copy = JSON.parse(JSON.stringify(o)) as EditableOutput;
  delete copy.artifactDigest;
  change(copy);
  const d = canonicalDigest(copy);
  if (!d.ok) throw new Error(d.error);
  return { ...copy, artifactDigest: d.value };
}

/** A store that answers some references with other bytes, and the rest from the inner store (an untrusted store). */
function answering(inner: ArtifactStore, answers: ReadonlyMap<string, Uint8Array>): ArtifactStore {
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

function message(r: GroupAdapterLineageResult): string {
  if (r.ok) throw new Error('expected a failure');
  return r.issues[0]?.message ?? '';
}

let runA: Run;
let runB: Run;
let base: Linked;

beforeAll(async () => {
  runA = await publishRun('app', { 'p/a.json': POLICY });
  runB = await publishRun('other');
  base = await linked(runA);
});

describe('group lineage: verified outputs', () => {
  it('verifies a v0.2 output from its group-evidence manifest, with complete coverage', async () => {
    const r = await verify(runA.ws, base.ref, base.output);
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    const v = r.value;
    expect(v.coverage).toBe('complete');
    expect(v.m1.run.runId).toBe(runA.runId);
    expect(v.m1.documents.selection).toEqual({ source: 'declared', binding: 'count-only', files: ['p/a.json'] });
    expect(v.documents.selection).toEqual({ source: 'recorded', binding: 'files', files: ['docs/ops-inline.json', 'docs/ops-v1.json'] });
    expect(v.documents).toMatchObject({ named: 2, reproduced: 2, unavailable: 0 });
    expect(v.group.configuration.semanticConfigDigest).toBe(base.evidence.configDigest);
    expect(v.group.evidence).toEqual(base.manifest.groupEvidence);
    expect(v.output.artifactDigest).toBe(base.output.artifactDigest);
    expect(Object.isFrozen(v)).toBe(true);
    // The manifest links to the run; the run manifest itself is not changed and holds no group evidence.
    expect(base.manifest).toMatchObject({ schema: GROUP_EVIDENCE_MANIFEST_SCHEMA, ingestRun: { runId: runA.runId, semanticDigest: runA.manifest.semanticDigest } });
    expect(JSON.stringify(runA.manifest)).not.toContain('group');
    // Serialized bytes verify the same.
    const bytes = serializeGroupAdapterOutput(base.output);
    if (!bytes.ok) throw new Error('serialize');
    expect((await verify(runA.ws, base.ref, bytes.value)).ok).toBe(true);
  });

  it('verifies partial coverage only on request, and reports it as partial', async () => {
    const partial = await linked(runA, groupWorld(), { withheld: ['docs/ops-v1.json'] });
    expect(failure(await verify(runA.ws, partial.ref, partial.output))).toEqual({ status: 'insufficient-evidence', code: 'documents-unavailable' });
    const r = await verify(runA.ws, partial.ref, partial.output, true);
    if (!r.ok) throw new Error(JSON.stringify(r.issues));
    expect(r.value.coverage).toBe('partial');
    expect(r.value.documents.entries.find((e) => e.file === 'docs/ops-v1.json')).toEqual({ file: 'docs/ops-v1.json', state: 'not-retained', verification: 'unavailable', inSelection: false });
  });

  it('reproduces with the recorded selection only: another selection is another artefact', async () => {
    const narrow = await linked(runA, groupWorld(), { selection: ['docs/ops-inline.json'] });
    expect(narrow.output.artifactDigest).not.toBe(base.output.artifactDigest);
    expect((await verify(runA.ws, narrow.ref, narrow.output)).ok).toBe(true);
    // The recorded selection altered without re-sealing: the artefact identity no longer holds.
    const unsealed = JSON.parse(JSON.stringify(narrow.output)) as { input: { group: { documents: { files: string[] } } } };
    unsealed.input.group.documents.files = ['docs/ops-v1.json'];
    expect(failure(await verify(runA.ws, narrow.ref, unsealed))).toEqual({ status: 'inconsistent', code: 'output-invalid' });
    // Altered and re-sealed: another artefact, with another identity, that reports its own selection; never the original.
    const altered = resealed(narrow.output, (b) => {
      b.input.group.documents.files = ['docs/ops-v1.json'];
    }) as GroupOverlayAdapterOutput;
    expect(altered.artifactDigest).not.toBe(narrow.output.artifactDigest);
    const other = await verify(runA.ws, narrow.ref, altered);
    expect(other.ok && other.value.output.artifactDigest).toBe(altered.artifactDigest);
    expect(other.ok && other.value.documents.selection.files).toEqual(['docs/ops-v1.json']);
    const unbound = resealed(narrow.output, (b) => {
      b.input.group.documents.files = ['docs/zzz.json'];
    });
    expect(failure(await verify(runA.ws, narrow.ref, unbound))).toEqual({ status: 'inconsistent', code: 'selection-not-bound' });
  });
});

describe('group lineage: trust anchor and substitutions', () => {
  it('rejects an incorrect manifest identity, a non-manifest object and an unsupported manifest', async () => {
    expect(failure(await verify(runA.ws, { ...base.ref, sha256: 'a'.repeat(64) }, base.output))).toEqual({ status: 'insufficient-evidence', code: 'manifest-unavailable' });
    expect(failure(await verify(runA.ws, base.manifest.groupEvidence, base.output)).code).toBe('limit');
    const evidenceAsManifest = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, schema: 'stratovigil.group-evidence-manifest/v9.9' as typeof GROUP_EVIDENCE_MANIFEST_SCHEMA }));
    expect(failure(await verify(runA.ws, evidenceAsManifest, base.output))).toEqual({ status: 'unsupported', code: 'manifest-version' });
    const version = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, normalization: { ...m.normalization, version: '9.9.9' } }));
    expect(failure(await verify(runA.ws, version, base.output))).toEqual({ status: 'unsupported', code: 'normalization-version' });
    expect(failure(await verify(runA.ws, base.ref, { ...JSON.parse(JSON.stringify(base.output)), schema: 'stratovigil.m1-group-overlay-adapter/v0.3' }))).toEqual({ status: 'unsupported', code: 'output-version' });
    expect(failure(await verify(runA.ws, { kind: 'raw', sha256: 'x', size: 1 } as unknown as CanonicalRef, base.output))).toEqual({ status: 'inconsistent', code: 'invalid-request' });
  });

  it('rejects a manifest object that is not in canonical form', async () => {
    const { cpSync } = await import('node:fs');
    const { createHash } = await import('node:crypto');
    const bytes = enc(JSON.stringify(base.manifest, null, 1));
    const ref: CanonicalRef = { kind: 'canonical', sha256: createHash('sha256').update(bytes).digest('hex'), size: bytes.byteLength };
    const copy = fresh('copy');
    cpSync(runA.ws, copy, { recursive: true });
    mkdirSync(path.dirname(objectPath(copy, ref)), { recursive: true });
    writeFileSync(objectPath(copy, ref), bytes);
    expect(failure(await verify(copy, ref, base.output))).toEqual({ status: 'inconsistent', code: 'manifest-mismatch' });
  });

  it('checks every object an untrusted store returns: a non-canonical manifest and substituted bytes', async () => {
    const { createHash } = await import('node:crypto');
    const bytes = enc(JSON.stringify(base.manifest, null, 1));
    const sha = createHash('sha256').update(bytes).digest('hex');
    const anchor: CanonicalRef = { kind: 'canonical', sha256: sha, size: bytes.byteLength };
    const nonCanonical = await withStore(runA.ws, (store) => verifyGroupAdapterLineage({ store: answering(store, new Map([[sha, bytes]])), groupManifest: anchor, output: base.output }));
    expect(failure(nonCanonical)).toEqual({ status: 'inconsistent', code: 'manifest-mismatch' });
    expect(message(nonCanonical)).toContain('not in canonical form');
    const substituted = await withStore(runA.ws, (store) => verifyGroupAdapterLineage({ store: answering(store, new Map([[base.manifest.groupBundle.sha256, enc('{}')]])), groupManifest: base.ref, output: base.output }));
    expect(failure(substituted)).toEqual({ status: 'inconsistent', code: 'object-mismatch' });
    expect(message(substituted)).toContain('not the referenced object');
  });

  it('names the first failed binding: other evidence, an evidence of another configuration, an extra document', async () => {
    // A manifest naming other group evidence of the same configuration.
    const w = groupWorld();
    w.user(U('zed'), uid(9));
    const other = await linked(runA, w);
    const evidence = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, groupEvidence: other.manifest.groupEvidence }));
    const r1 = await verify(runA.ws, evidence, base.output);
    expect(failure(r1)).toEqual({ status: 'inconsistent', code: 'evidence-mismatch' });
    expect(message(r1)).toContain('the output names other group evidence');
    // A manifest and an output agreeing on another configuration, over evidence normalized under the first one.
    const second = await linked(runA, groupWorld(), { groupConfig: { ...CONFIG, consistencyWindowSeconds: 60 } });
    const configured = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, configuration: second.manifest.configuration }));
    const output = resealed(base.output, (b) => {
      b.input.group.configDigest = second.manifest.configuration.semanticConfigDigest;
    });
    const r2 = await verify(runA.ws, configured, output);
    expect(failure(r2)).toEqual({ status: 'inconsistent', code: 'evidence-mismatch' });
    expect(message(r2)).toContain('names another bundle or configuration');
    // A manifest binding a document the group evidence does not name.
    const first = base.manifest.documents[0];
    if (first === undefined) throw new Error('fixture');
    const extra = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, documents: [...m.documents, { file: 'docs/zzz-extra.json', ref: first.ref }] }));
    const r3 = await verify(runA.ws, extra, base.output);
    expect(failure(r3)).toEqual({ status: 'inconsistent', code: 'documents-mismatch' });
    expect(message(r3)).toContain('which the group evidence does not name');
  });

  it('rejects a sealed, valid output that is not the derived one', async () => {
    const pointer = resealed(base.output, (b) => {
      const r = b.group.records[0];
      if (r !== undefined) r.rawPointer = r.rawPointer === '/observations/1' ? '/observations/2' : '/observations/1';
    });
    expect(failure(await verify(runA.ws, base.ref, pointer))).toEqual({ status: 'inconsistent', code: 'not-reproduced' });
  });

  it('rejects cross-run substitution: an output of one run against group evidence linked to another', async () => {
    const other = await linked(runB);
    expect(failure(await verify(runB.ws, other.ref, base.output))).toMatchObject({ code: 'ingest-lineage' });
    // A manifest naming the other run, self-consistent and re-canonicalized: the M1 part does not verify.
    const crossRun = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, ingestRun: other.manifest.ingestRun }));
    expect(failure(await verify(runA.ws, crossRun, base.output)).code).toBe('ingest-lineage');
    const semantic = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, ingestRun: { ...m.ingestRun, semanticDigest: 'b'.repeat(64) } }));
    expect(failure(await verify(runA.ws, semantic, base.output))).toEqual({ status: 'inconsistent', code: 'run-mismatch' });
  });

  it('rejects a configuration replaced with consistently replaced digests, and other evidence', async () => {
    const otherConfig = { ...CONFIG, consistencyWindowSeconds: 60 };
    const second = await linked(runA, groupWorld(), { groupConfig: otherConfig });
    // The manifest of the other configuration, against the output of the first: the output names another digest.
    expect(failure(await verify(runA.ws, second.ref, base.output))).toEqual({ status: 'inconsistent', code: 'config-mismatch' });
    // The first manifest with the other configuration and its derived digest: the stored evidence was normalized under another one.
    const swapped = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, configuration: second.manifest.configuration }));
    expect(failure(await verify(runA.ws, swapped, base.output))).toEqual({ status: 'inconsistent', code: 'config-mismatch' });
    // A manifest whose configuration digest is claimed, not derived.
    const claimed = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, configuration: { ...m.configuration, semanticConfigDigest: 'c'.repeat(64) } }));
    expect(failure(await verify(runA.ws, claimed, base.output))).toEqual({ status: 'inconsistent', code: 'config-mismatch' });
    // The first manifest naming the second evidence, with the second configuration: the output names other evidence.
    const evidence = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, configuration: second.manifest.configuration, groupEvidence: second.manifest.groupEvidence }));
    expect(failure(await verify(runA.ws, evidence, base.output))).toEqual({ status: 'inconsistent', code: 'config-mismatch' });
  });

  it('rejects substituted group-bundle bytes, a substituted document and a retained document the manifest does not bind', async () => {
    const copy = fresh('copy');
    const { cpSync } = await import('node:fs');
    cpSync(runA.ws, copy, { recursive: true });
    writeFileSync(objectPath(copy, base.manifest.groupBundle), enc('{}'));
    expect(failure(await verify(copy, base.ref, base.output))).toEqual({ status: 'inconsistent', code: 'object-mismatch' });
    // A document only the group evidence names (the M1 run stores another one; equal bytes would be one object).
    const doc = base.manifest.documents.find((d) => d.file === 'docs/ops-v1.json');
    if (doc === undefined) throw new Error('fixture');
    const copy2 = fresh('copy');
    cpSync(runA.ws, copy2, { recursive: true });
    writeFileSync(objectPath(copy2, doc.ref), enc(POLICY_DOC('iam:PassRole')));
    expect(failure(await verify(copy2, base.ref, base.output))).toEqual({ status: 'inconsistent', code: 'object-mismatch' });
    const unbound = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, documents: m.documents.slice(1) }));
    expect(failure(await verify(runA.ws, unbound, base.output))).toEqual({ status: 'inconsistent', code: 'documents-mismatch' });
    const otherBundle = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, groupBundle: m.configuration.raw }));
    expect(failure(await verify(runA.ws, otherBundle, base.output))).toEqual({ status: 'inconsistent', code: 'bundle-mismatch' });
  });

  it('treats a missing object as missing evidence, also when partial coverage is accepted', async () => {
    const { cpSync } = await import('node:fs');
    const copy = fresh('copy');
    cpSync(runA.ws, copy, { recursive: true });
    unlinkSync(objectPath(copy, base.manifest.groupEvidence));
    for (const allow of [false, true]) expect(failure(await verify(copy, base.ref, base.output, allow))).toEqual({ status: 'insufficient-evidence', code: 'object-unavailable' });
    const copy2 = fresh('copy');
    cpSync(runA.ws, copy2, { recursive: true });
    unlinkSync(objectPath(copy2, base.ref));
    expect(failure(await verify(copy2, base.ref, base.output))).toEqual({ status: 'insufficient-evidence', code: 'manifest-unavailable' });
  });
});

describe('group lineage: bounds, publication and determinism', () => {
  it('checks the bounds of every group object before reading it', async () => {
    const reads: number[] = [];
    // A manifest naming an oversized configuration object: refused before it is read.
    const huge = 1024 * 1024 * 1024;
    const big = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, configuration: { ...m.configuration, raw: { ...m.configuration.raw, size: huge } } }));
    const r = await withStore(runA.ws, (store) => {
      const counting: ArtifactStore = {
        read: (ref) => {
          reads.push(ref.size);
          return store.read(ref);
        },
        verify: (ref) => store.verify(ref),
        readRun: (id) => store.readRun(id),
        putRaw: () => Promise.reject(new Error('no write expected')),
        putCanonical: () => Promise.reject(new Error('no write expected')),
        publishRun: () => Promise.reject(new Error('no write expected')),
        listRuns: () => store.listRuns(),
        dispose: () => Promise.resolve(),
      };
      return verifyGroupAdapterLineage({ store: counting, groupManifest: big, output: base.output });
    });
    expect(failure(r).status).toBe('bounds');
    expect(reads).not.toContain(huge);
    // Above the configuration bound but within the cumulative budget: refused by the per-object bound.
    const over = await forgedManifest(runA.ws, base.manifest, (m) => ({ ...m, configuration: { ...m.configuration, raw: { ...m.configuration.raw, size: CONFIG_LIMITS.maxBytes + 1 } } }));
    const r2 = await verify(runA.ws, over, base.output);
    expect(failure(r2)).toEqual({ status: 'bounds', code: 'limit' });
    expect(message(r2)).toContain('group configuration');
    expect(failure(await verify(runA.ws, base.ref, new Uint8Array(32 * 1024 * 1024 + 1)))).toEqual({ status: 'bounds', code: 'limit' });
  });

  it('publishes only for a verified ingest run, at its time and in its scope', async () => {
    const w = groupWorld();
    const groupBundle = enc(JSON.stringify(w.bundle()));
    const publish = (configBytes: Uint8Array, runId = runA.runId) => withStore(runA.ws, (store) => publishGroupEvidence({ store, runId, bundleBytes: groupBundle, configBytes, documents: w.documents }));
    const late = await publish(enc(JSON.stringify({ ...CONFIG, analysisAsOf: '2026-12-02T00:00:00Z' })));
    expect(late.ok ? '' : late.issues[0]?.code).toBe('scope-mismatch');
    const far = await publish(enc(JSON.stringify({ ...CONFIG, scope: { partition: 'aws', accountIds: ['333333333333'] } })));
    expect(far.ok ? '' : far.issues[0]?.code).toBe('scope-mismatch');
    const missing = await publish(enc(JSON.stringify(CONFIG)), 'f'.repeat(64));
    expect(missing.ok).toBe(false);
    // Publishing the same material twice gives the same manifest identity.
    const again = await publish(enc(JSON.stringify(CONFIG)));
    expect(again.ok && again.value.ref).toEqual(base.ref);
  });

  it('publishes nothing a store misreports: another run, another configuration, or another reference', async () => {
    const w = groupWorld();
    const material = { bundleBytes: enc(JSON.stringify(w.bundle())), configBytes: enc(JSON.stringify(CONFIG)), documents: w.documents };
    const other = await linked(runA, groupWorld(), { groupConfig: { ...CONFIG, consistencyWindowSeconds: 60 } });
    const configRef = runA.manifest.semantic.inputs.find((i) => i.role === 'ingest-config')?.ref;
    if (configRef === undefined) throw new Error('config');
    const later = enc(JSON.stringify({ ...config(), analysisAsOf: '2026-12-02T00:00:00Z' }));
    await withStore(runA.ws, async (store) => {
      const lying = (change: Partial<ArtifactStore>): ArtifactStore => ({
        read: (r) => store.read(r),
        verify: (r) => store.verify(r),
        readRun: (id) => store.readRun(id),
        listRuns: () => store.listRuns(),
        dispose: () => Promise.resolve(),
        putRaw: (x) => store.putRaw(x),
        putCanonical: (x) => store.putCanonical(x),
        publishRun: (m) => store.publishRun(m),
        ...change,
      });
      const publish = (change: Partial<ArtifactStore>, configBytes = material.configBytes) => publishGroupEvidence({ store: lying(change), runId: runA.runId, ...material, configBytes });
      const code = async (change: Partial<ArtifactStore>, configBytes?: Uint8Array): Promise<string> => {
        const r = await publish(change, configBytes);
        return r.ok ? 'published' : (r.issues[0]?.code ?? '');
      };
      expect(await code({})).toBe('published');
      // The manifest of another run under this id, and a substituted ingest configuration with a matching group time.
      const runBManifest = runB.manifest;
      expect(await code({ readRun: () => Promise.resolve({ ok: true, value: { runId: runA.runId, manifest: runBManifest } }) })).toBe('run-inconsistent');
      const answered: Partial<ArtifactStore> = { read: (r) => (r.sha256 === configRef.sha256 ? Promise.resolve({ ok: true, value: later }) : store.read(r)) };
      expect(await code(answered, enc(JSON.stringify({ ...CONFIG, analysisAsOf: '2026-12-02T00:00:00Z' })))).toBe('run-inconsistent');
      // An object of the run the publication does not need itself is missing: the run does not verify.
      const snapshotRef = runA.manifest.semantic.outputs.find((o) => o.role === 'snapshot')?.ref;
      expect(await code({ read: (r) => (r.sha256 === snapshotRef?.sha256 ? Promise.resolve({ ok: false, error: { code: 'missing', message: 'missing' } }) : store.read(r)) })).toBe('run-insufficient-evidence');
      // References that are not those of the written bytes; the last one would be the caller's trust anchor.
      expect(await code({ putRaw: () => Promise.resolve({ ok: true, value: other.manifest.groupBundle }) })).toBe('store');
      expect(await code({ putCanonical: () => Promise.resolve({ ok: true, value: other.ref }) })).toBe('store');
      expect(await code({ putCanonical: async (x) => ((x as { schema?: string }).schema === GROUP_EVIDENCE_MANIFEST_SCHEMA ? { ok: true, value: other.ref } : store.putCanonical(x)) })).toBe('store');
      // A caller buffer changed while the publication runs does not reach what is checked or stored.
      const buffer = Uint8Array.from(material.bundleBytes);
      const pending = publishGroupEvidence({ store: lying({}), runId: runA.runId, ...material, bundleBytes: buffer });
      buffer.fill(0x20);
      const r = await pending;
      expect(r.ok && r.value.ref).toEqual(base.ref);
    });
  });

  it('gives the same result and diagnostics on repeated verification, and never writes', async () => {
    const a = await verify(runA.ws, base.ref, base.output);
    const b = await verify(runA.ws, base.ref, base.output);
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    const f1 = await verify(runB.ws, base.ref, base.output);
    const f2 = await verify(runB.ws, base.ref, base.output);
    expect(JSON.stringify(f1)).toBe(JSON.stringify(f2));
    let writes = 0;
    await withStore(runA.ws, async (store) => {
      const watched: ArtifactStore = {
        read: (r) => store.read(r),
        verify: (r) => store.verify(r),
        readRun: (id) => store.readRun(id),
        listRuns: () => store.listRuns(),
        dispose: () => Promise.resolve(),
        putRaw: (x) => ((writes += 1), store.putRaw(x)),
        putCanonical: (x) => ((writes += 1), store.putCanonical(x)),
        publishRun: (m) => ((writes += 1), store.publishRun(m)),
      };
      expect((await verifyGroupAdapterLineage({ store: watched, groupManifest: base.ref, output: base.output })).ok).toBe(true);
    });
    expect(writes).toBe(0);
  });
});
