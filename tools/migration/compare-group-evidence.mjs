// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Compares two builds of the group evidence and of the group adapter on the
 * same synthetic input bytes and configurations: a historical build and the
 * current one. Two historical builds are of interest: group evidence 0.2.1
 * (before the exhaustive comparison of the membership directions) and
 * adapter contract 0.3.0 (before a listing with an unattributed entry
 * stopped being declared complete). For each synthetic bundle it publishes
 * the whole chain with each build, in a temporary store of its own, and
 * reports the contradictions, the inventories, the listing declarations with
 * the slots they answer for, and every artifact identity, with the cause of
 * each difference; then it gives the artifacts of one build to the readers
 * of the other. Nothing is rewritten: the files of the historical
 * store are hashed before and after. Offline, synthetic input only. The id of
 * an M1 run binds the time of its execution: the identities of the evidence
 * manifest and of the ancestry, which name the run, differ from one execution
 * of this tool to the next; the causes and every other identity do not.
 *
 * Usage: node tools/migration/compare-group-evidence.mjs <historical-root> [current-root]
 * A root is a checkout with its dependencies and `dist` (npm ci, npm run build).
 * Exit code: 0 report printed, 2 usage error.
 */
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const [historicalRoot, currentRoot = here] = process.argv.slice(2);
if (historicalRoot === undefined || process.argv.length > 4) {
  process.stderr.write('usage: node tools/migration/compare-group-evidence.mjs <historical-root> [current-root]\n');
  process.exit(2);
}
const FIXTURE = path.join(here, 'test', 'fixtures', 'iam-group', 'membership-conflicts');
/** The group bundles, by name. They share one M1 run and one group configuration. @type {Readonly<Record<string, string>>} */
const BUNDLES = {
  conflicting: path.join(FIXTURE, 'conflicting', 'group-bundle.json'),
  agreeing: path.join(FIXTURE, 'agreeing', 'group-bundle.json'),
  unattributed: path.join(here, 'test', 'fixtures', 'iam-group', 'slot-completeness', 'unattributed', 'group-bundle.json'),
};
/** @param {string} bundle */
const bundleFile = (bundle) => new Uint8Array(readFileSync(BUNDLES[bundle] ?? ''));

/** @typedef {typeof import('../../src/application/ingest.js') & typeof import('../../src/application/group-lineage.js') & typeof import('../../src/application/adapter-lineage.js') & typeof import('../../src/application/overlay-ancestry.js') & typeof import('../../src/application/adapter-freshness.js') & typeof import('../../src/adapters/index.js') & typeof import('../../src/domain/index.js') & typeof import('../../src/evidence/index.js') & typeof import('../../src/foundation/index.js')} Build */
/** @typedef {import('../../src/domain/index.js').GroupEvidence} GroupEvidence */
/** @typedef {import('../../src/ports/index.js').ArtifactStore} ArtifactStore */

/** @param {string} root @returns {Promise<Build>} */
async function load(root) {
  const modules = ['application/ingest', 'application/group-lineage', 'application/adapter-lineage', 'application/overlay-ancestry', 'application/adapter-freshness', 'adapters/index', 'domain/index', 'evidence/index', 'foundation/index'];
  const loaded = /** @type {object[]} */ (await Promise.all(modules.map((m) => /** @type {Promise<unknown>} */ (import(pathToFileURL(path.join(path.resolve(root), 'dist', `${m}.js`)).href)))));
  return /** @type {Build} */ (loaded.reduce((all, m) => ({ ...all, ...m }), {}));
}

/** @template T @param {{ ok: true, value: T } | { ok: false }} r @returns {T} */
function need(r) {
  if (!r.ok) throw new Error(JSON.stringify(r).slice(0, 600));
  return r.value;
}
/** JSON of UTF-8 bytes, typed as a JSON value. @param {Uint8Array} bytes */
function json(bytes) {
  /** @type {unknown} */
  const value = JSON.parse(Buffer.from(bytes).toString('utf8'));
  return /** @type {import('../../src/foundation/index.js').JsonValue} */ (value);
}
/** @param {Uint8Array} bytes */
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
/** @param {string} dir @returns {Map<string, string>} */
const filesOf = (dir) =>
  new Map(
    readdirSync(dir, { recursive: true, withFileTypes: true })
      .filter((e) => e.isFile())
      .map((e) => path.join(e.parentPath, e.name))
      .sort()
      .map((f) => [path.relative(dir, f), sha(readFileSync(f))]),
  );

/** @template T @param {Build} build @param {string} ws @param {(store: ArtifactStore) => Promise<T>} use @returns {Promise<T>} */
async function withStore(build, ws, use) {
  const store = await build.FsArtifactStore.open(ws);
  try {
    return await use(store);
  } finally {
    await store.dispose();
  }
}

/** The state freshness policy of the comparison. @param {Build} b */
const freshnessPolicy = (b) => ({ schema: b.STATE_FRESHNESS_POLICY_SCHEMA, contractVersion: b.STATE_FRESHNESS_CONTRACT_VERSION, policyVersion: 'migration', asOf: '2026-12-01T00:00:00Z', defaultMaxAgeSeconds: 604800, perSource: [], futureToleranceSeconds: 0 });

/** Publishes the M1 run. Its id binds the times and resources of the execution; its semantic digest does not. @param {Build} b @param {string} ws */
async function ingestM1(b, ws) {
  const run = await b.ingest({ fixture: path.join(FIXTURE, 'm1'), config: path.join(FIXTURE, 'm1-config.json'), workspace: ws, candidates: null });
  if (run.kind !== 'published') throw new Error(JSON.stringify(run).slice(0, 600));
  return /** @type {{ runId: string, semanticDigest: string }} */ (/** @type {unknown} */ (run.summary));
}

/** Publishes and verifies the chain of one bundle with one build, over a published M1 run. @param {Build} b @param {string} bundle @param {string} ws @param {string} runId */
async function chain(b, bundle, ws, runId) {
  const groupBundle = bundleFile(bundle);
  const configBytes = new Uint8Array(readFileSync(path.join(FIXTURE, 'group-config.json')));
  const m1Bundle = new Uint8Array(readFileSync(path.join(FIXTURE, 'm1', 'bundle.json')));
  const m1Config = b.IngestConfig.parse(JSON.parse(readFileSync(path.join(FIXTURE, 'm1-config.json'), 'utf8')));
  return withStore(b, ws, async (store) => {
    const { manifest } = need(await store.readRun(runId));
    const snapshotRef = manifest.semantic.outputs.find((o) => o.role === 'snapshot')?.ref;
    if (snapshotRef === undefined) throw new Error('the run has no snapshot');
    const snapshot = b.Snapshot.parse(json(need(await store.read(snapshotRef))));
    const m1Input = { snapshot, bundleBytes: m1Bundle, config: m1Config, documents: new Map([['docs/p.json', new Uint8Array(readFileSync(path.join(FIXTURE, 'm1', 'docs', 'p.json')))]]) };
    const m1 = need(b.adaptM1Snapshot(m1Input));
    const published = need(await b.publishGroupEvidence({ store, runId, bundleBytes: groupBundle, configBytes, documents: new Map() }));
    const { evidence } = published;
    const output = need(b.adaptGroupEvidence({ m1: m1Input, group: { evidence, bundleBytes: groupBundle, config: json(configBytes), documents: new Map() } }));
    const lineage = need(await b.verifyGroupAdapterLineage({ store, groupManifest: published.ref, output }));
    need(await b.verifyM1AdapterLineage({ store, runId, output: m1 }));
    const bound = output.overlay.bindings.find((x) => x.slot.slotClass === 'identity-inline')?.slot;
    if (bound === undefined) throw new Error('no slot');
    const writeSet = { schema: b.STATE_WRITE_SET_SCHEMA, base: output.overlay.overlayDigest, writeSetId: 'w1', writer: output.overlay.scope.writers[0], authority: 'hypothetical', rationale: 'synthetic modelled write', writes: [{ op: 'put', slot: bound, value: 'modelled' }] };
    const ancestry = need(await b.publishOverlayAncestry({ store, seed: { contract: b.GROUP_OVERLAY_ADAPTER_SCHEMA, output, groupManifest: published.ref }, writeSets: [writeSet] }));
    need(await b.verifyOverlayAncestry({ store, ancestry: ancestry.ref, finalOverlay: ancestry.finalOverlay }));
    const freshness = need(await b.assessVerifiedAdapterFreshness({ store, anchor: { contract: b.GROUP_OVERLAY_ADAPTER_SCHEMA, groupManifest: published.ref }, output, policy: freshnessPolicy(b) }));
    const m1Freshness = need(await b.assessVerifiedAdapterFreshness({ store, anchor: { contract: b.M1_OVERLAY_ADAPTER_SCHEMA, runId }, output: m1, policy: freshnessPolicy(b) }));
    const evidenceBytes = need(b.canonicalBytes(evidence));
    const review = b.accessReviewSummary(evidence, { kind: 'canonical', sha256: sha(evidenceBytes), size: evidenceBytes.byteLength });
    /** @type {Record<string, string>} */
    const identities = {
      'M1 snapshot': snapshotRef.sha256,
      'M1 adapter output (v0.1)': m1.artifactDigest,
      'M1 state freshness assessment': m1Freshness.assessment.assessmentDigest,
      'group bundle (raw)': sha(groupBundle),
      'group semantic configuration': evidence.configDigest,
      'group evidence': published.manifest.groupEvidence.sha256,
      'group evidence manifest': published.ref.sha256,
      'access review summary': sha(need(b.canonicalBytes(review))),
      'combined adapter output (v0.2)': output.artifactDigest,
      'combined evidence state': output.state.stateDigest,
      'combined seed overlay': output.overlay.overlayDigest,
      'overlay ancestry manifest': ancestry.ref.sha256,
      'group state freshness assessment': freshness.assessment.assessmentDigest,
    };
    return { ws, runId, evidence, review, output, manifest: published.manifest, manifestRef: published.ref, m1, ancestry, identities, versions: { evidence: evidence.component.version, adapterContract: output.contractVersion, lineage: lineage.verifierVersion } };
  });
}
/** @typedef {Awaited<ReturnType<typeof chain>>} Chain */

/** Every value of `value` without the parts named in `keys`. @param {unknown} value @param {ReadonlySet<string>} keys @returns {unknown} */
function without(value, keys) {
  if (Array.isArray(value)) return value.map((v) => without(v, keys));
  if (typeof value !== 'object' || value === null) return value;
  return Object.fromEntries(Object.entries(value).filter(([k]) => !keys.has(k)).map(([k, v]) => [k, without(v, keys)]));
}

/** @param {GroupEvidence} before @param {GroupEvidence} after */
function evidenceDifferences(before, after) {
  /** @param {GroupEvidence} e */
  const conflicts = (e) => new Map(e.conflicts.map((c) => [`${c.predicate} ${c.subject}`, JSON.stringify(c.values)]));
  const [a, b] = [conflicts(before), conflicts(after)];
  /** @param {GroupEvidence} e */
  const inventories = (e) => new Map([...e.memberships, ...e.userGroups].map((i) => [i.inventoryId, i]));
  const [x, y] = [inventories(before), inventories(after)];
  const STATUS = new Set(['completeness', 'state', 'stateReason']);
  /** @type {Record<string, { from: string, to: string, entriesAndEvidenceUnchanged: boolean }>} */
  const changed = {};
  for (const [id, i] of y) {
    const old = x.get(id);
    if (old !== undefined && JSON.stringify(old) !== JSON.stringify(i)) changed[id] = { from: `${old.completeness}/${old.state}`, to: `${i.completeness}/${i.state}`, entriesAndEvidenceUnchanged: JSON.stringify(without(old, STATUS)) === JSON.stringify(without(i, STATUS)) };
  }
  const parts = Object.keys(after).filter((k) => !['component', 'conflicts', 'memberships', 'userGroups'].includes(k));
  return {
    contradictions: { before: a.size, after: b.size, added: [...b.keys()].filter((k) => !a.has(k)), removed: [...a.keys()].filter((k) => !b.has(k)), changed: [...b].filter(([k, v]) => a.has(k) && a.get(k) !== v).map(([k]) => k) },
    membershipInventories: { total: y.size, sameSet: JSON.stringify([...x.keys()]) === JSON.stringify([...y.keys()]), changed },
    otherParts: Object.fromEntries(parts.map((k) => [k, JSON.stringify(Reflect.get(before, k)) === JSON.stringify(Reflect.get(after, k)) ? 'unchanged' : 'changed'])),
  };
}

/** The unbound slot of a listing: what the seed overlay of an output says of a name the listing does not hold. @param {Build} b @param {Chain} c @param {string} inventoryId */
function unlisted(b, c, inventoryId) {
  const listing = c.output.group.listings.find((l) => l.inventoryId === inventoryId);
  if (listing === undefined) return 'no listing';
  const { status, origin } = need(b.viewSlot(c.output.overlay, c.output.state, { subjectKind: b.GROUP_SUBJECT_KIND, subject: listing.subject, slotClass: listing.slotClass, slotKey: { by: 'name', name: 'never-listed' } })).observed;
  return `${status} (${origin})`;
}

/** The listing declarations of the two outputs. @param {Build} from @param {Chain} before @param {Build} to @param {Chain} after */
function declarationDifferences(from, before, to, after) {
  const old = new Map(before.output.group.listings.map((l) => [l.inventoryId, l]));
  /** @type {Record<string, { declared: string, slotTheListingDoesNotHold: string, observedInventoryUnchanged: boolean }>} */
  const changed = {};
  for (const l of after.output.group.listings) {
    const was = old.get(l.inventoryId);
    if (was === undefined || was.declared === l.declared) continue;
    const DERIVED = new Set(['declared', 'basis']);
    changed[l.inventoryId] = { declared: `${was.declared} -> ${l.declared}`, slotTheListingDoesNotHold: `${unlisted(from, before, l.inventoryId)} -> ${unlisted(to, after, l.inventoryId)}`, observedInventoryUnchanged: JSON.stringify(without(was, DERIVED)) === JSON.stringify(without(l, DERIVED)) };
  }
  return { total: after.output.group.listings.length, changed };
}

/** Artifacts that name no component or contract version, themselves or through what they bind: another identity means other content. */
const WITHOUT_VERSION = new Set(['M1 snapshot', 'group bundle (raw)', 'combined evidence state', 'combined seed overlay', 'group state freshness assessment']);

/** @param {{ ok: boolean, status?: string, stage?: string, issues?: readonly { code: string }[] }} r */
const answer = (r) => (r.ok ? 'accepted' : [r.status ?? r.stage, r.issues?.[0]?.code].filter((v) => v !== undefined).join('/'));

/** Gives the artifacts of `from` to the readers of `b`. @param {Build} b @param {Chain} from @param {string} bundle */
async function readBy(b, from, bundle) {
  const groupBundle = bundleFile(bundle);
  return withStore(b, from.ws, async (store) => ({
    'group evidence, by its schema': b.GroupEvidence.safeParse(from.evidence).success ? 'accepted' : 'rejected',
    'group evidence manifest, by its schema': b.GroupEvidenceManifest.safeParse(from.manifest).success ? 'accepted' : 'rejected',
    'combined adapter output, by its reader': answer(b.readGroupAdapterOutput(need(b.canonicalBytes(from.output)))),
    'group lineage': answer(await b.verifyGroupAdapterLineage({ store, groupManifest: from.manifestRef, output: from.output })),
    'overlay ancestry with the group seed': answer(await b.verifyOverlayAncestry({ store, ancestry: from.ancestry.ref, finalOverlay: from.ancestry.finalOverlay })),
    'group state freshness': answer(b.assessAdapterFreshness(from.output, freshnessPolicy(b))),
    'M1 adapter output (v0.1), by its lineage': answer(await b.verifyM1AdapterLineage({ store, runId: from.runId, output: from.m1 })),
    'group bundle': b.validateGroupBundle(json(groupBundle)).ok ? 'accepted' : 'rejected',
  }));
}

const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-migration-'));
try {
  const [historical, current] = [await load(historicalRoot), await load(currentRoot)];
  // Both builds publish over one M1 run, so that no identity differs because the run was executed twice.
  const seed = path.join(scratch, 'm1');
  const m1Run = await ingestM1(historical, seed);
  const m1Again = await ingestM1(current, path.join(scratch, 'm1-current'));
  /** @type {Record<string, unknown>} */
  const report = {};
  for (const bundle of Object.keys(BUNDLES)) {
    const [historicalStore, currentStore] = [path.join(scratch, `${bundle}-historical`), path.join(scratch, `${bundle}-current`)];
    for (const ws of [historicalStore, currentStore]) cpSync(seed, ws, { recursive: true });
    const before = await chain(historical, bundle, historicalStore, m1Run.runId);
    const after = await chain(current, bundle, currentStore, m1Run.runId);
    const files = filesOf(before.ws);
    // The evidence of the current build under the historical version (which the configuration digest binds too, over the
    // same configuration bytes): equal bytes mean that the version is the only difference.
    const relabelled = { ...after.evidence, component: before.evidence.component, configDigest: before.evidence.configDigest };
    const onlyVersion = sha(need(current.canonicalBytes(relabelled))) === before.identities['group evidence'];
    const readers = {
      historicalArtifactsByTheCurrentBuild: {
        ...(await readBy(current, before, bundle)),
        'historical manifest with an output of the current build': answer(await withStore(current, before.ws, (store) => current.verifyGroupAdapterLineage({ store, groupManifest: before.manifestRef, output: after.output }))),
      },
      currentArtifactsByTheHistoricalBuild: await readBy(historical, after, bundle),
    };
    const declarations = declarationDifferences(historical, before, current, after);
    const sameDeclarations = Object.keys(declarations.changed).length === 0;
    const EVIDENCE = new Set(['group evidence', 'group evidence manifest', 'access review summary']);
    /** @param {string} k */
    const cause = (k) => {
      if (k === 'group semantic configuration') return 'version binding only';
      const sameContent = EVIDENCE.has(k) ? onlyVersion : onlyVersion && sameDeclarations;
      return WITHOUT_VERSION.has(k) ? 'content' : sameContent ? 'version binding only' : 'version binding and content';
    };
    const kept = JSON.stringify([...files]) === JSON.stringify([...filesOf(before.ws)]);
    report[bundle] = {
      versions: { historical: before.versions, current: after.versions },
      evidence: { equalButForTheVersion: onlyVersion, ...evidenceDifferences(before.evidence, after.evidence) },
      declarations,
      identities: Object.fromEntries(Object.entries(after.identities).map(([k, v]) => [k, v === before.identities[k] ? { change: 'none', sha256: v } : { change: cause(k), historical: before.identities[k], current: v }])),
      readers,
      historicalStore: { files: files.size, bytesUnchangedAfterReading: kept },
    };
  }
  process.stdout.write(`${JSON.stringify({ report: 'group evidence: historical and current build on the same synthetic input', m1Run: { semanticDigestOfBothBuilds: m1Run.semanticDigest === m1Again.semanticDigest ? 'equal' : 'different', semanticDigest: m1Again.semanticDigest }, bundles: report }, null, 2)}\n`);
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
