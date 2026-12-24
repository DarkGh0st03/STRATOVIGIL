// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What `classify` and `verify-classification` read: one ingest run of a
 * workspace, one supplied request, the declared domains of its context keys
 * and, for a request by an IAM user, a group evidence bundle. Both commands
 * read the same inputs in the same way. They do not write: the workspace is
 * opened for reading, and the group documents stay in memory. Only
 * `classify --output run` opens it for writing, and then the group evidence
 * is stored with the manifest that says where it comes from. The engine is
 * not reachable from this module.
 */
import { WorkerEvaluator, readOperatorFile } from '../adapters/index.js';
import type { Snapshot} from '../domain/index.js';
import { ARTEFACT_JSON_LIMITS, CONFIG_LIMITS, IngestConfig, POLICY_DOCUMENT_LIMITS, SPEC_JSON_LIMITS, type ArtifactRef, type CanonicalRef, type RunManifest } from '../domain/index.js';
import { adaptGroupEvidence, classifyDocument, type GroupEvidenceSupply } from '../evidence/index.js';
import { canonicalDigest, decodeJson, sha256Hex } from '../foundation/index.js';
import type { ArtifactStore, Evaluator } from '../ports/index.js';
import { CLASSIFICATION_EVALUATION_DEADLINE_MS } from './analysis-run.js';
import { decodeOrFail, readGroupInput, readOrFail, type GroupInput } from './group-input.js';
import { publishGroupEvidence } from './group-lineage.js';
import { verifyPublishedRun } from './integrity.js';
import { CommandFailure, fail, readSnapshot } from './path-common.js';
import type { SuppliedRequestInput } from './request-exposure.js';
import type { CommandOutcome } from './validate.js';
import { openWorkspace, workspaceProblem, type WorkspaceLocation } from './workspace.js';

/** Whether the command only reads its workspace or publishes a run in it. */
export type WorkspaceMode = 'read' | 'write';

export interface ClassificationInputOptions {
  readonly workspace: WorkspaceLocation;
  /** Run id of a published ingest run in the workspace. */
  readonly run: string;
  /** What to classify: a request (`request-spec` contract), or a declared path for the command that reads one. */
  readonly request: string;
  /** The declared domains of context keys: a list. Null: none. */
  readonly domains: string | null;
  /** A group evidence bundle and its configuration. Null: the policies of a user's groups are not known. */
  readonly groups: { readonly fixture: string; readonly config: string } | null;
  /** Test seam: the evaluator (disposed by the command). */
  readonly evaluatorFactory?: (deadlineMs: number) => Evaluator;
}

/** The objects of the workspace, and next to them bytes that are only in memory. */
function withDocuments(store: ArtifactStore, documents: Iterable<Uint8Array>): ArtifactStore {
  const held = new Map<string, Uint8Array>();
  const keep = (kind: ArtifactRef['kind'], bytes: Uint8Array): void => void held.set(`${kind}:${sha256Hex(bytes)}:${String(bytes.byteLength)}`, bytes);
  for (const bytes of documents) {
    keep('raw', bytes);
    const c = classifyDocument(bytes);
    if (c.state === 'accepted') keep('canonical', c.canonical);
  }
  const at = (ref: ArtifactRef): Uint8Array | undefined => held.get(`${ref.kind}:${ref.sha256}:${String(ref.size)}`);
  return {
    putRaw: (bytes) => store.putRaw(bytes),
    putCanonical: (value) => store.putCanonical(value),
    publishRun: (manifest) => store.publishRun(manifest),
    readRun: (runId) => store.readRun(runId),
    listRuns: () => store.listRuns(),
    dispose: () => store.dispose(),
    read: async (ref) => {
      const bytes = at(ref);
      return bytes === undefined ? store.read(ref) : { ok: true, value: Uint8Array.from(bytes) };
    },
    verify: async (ref) => (at(ref) === undefined ? store.verify(ref) : { ok: true, value: true }),
  };
}

async function ingestRun(store: ArtifactStore, runId: string): Promise<{ readonly manifest: RunManifest; readonly snapshot: Snapshot }> {
  const verified = await verifyPublishedRun(store, runId);
  if (!verified.ok) return fail(verified.stage === 'store' ? 'store-error' : 'input-error', `ingest-run-${verified.stage}`, ...verified.issues);
  const { manifest } = verified.value;
  if (manifest.schema !== 'stratovigil.run-manifest/v0.1') return fail('input-error', 'ingest-run', { code: 'not-an-ingest-run', message: 'the run is not an ingest run' });
  const ref = manifest.semantic.outputs.find((o) => o.role === 'snapshot')?.ref;
  if (ref === undefined) return fail('input-error', 'ingest-run', { code: 'no-snapshot', message: 'the ingest run has no snapshot' });
  return { manifest, snapshot: await readSnapshot(store, ref) };
}

/** The exact bytes and the configuration a snapshot was made from. */
export async function ingestSource(store: ArtifactStore, manifest: RunManifest, snapshot: Snapshot): Promise<{ readonly snapshot: Snapshot; readonly bundleBytes: Uint8Array; readonly config: IngestConfig }> {
  const configRef = manifest.semantic.inputs.find((i) => i.role === 'ingest-config')?.ref;
  const bundle = await store.read(snapshot.bundleRaw);
  const config = configRef === undefined ? null : await store.read(configRef);
  if (!bundle.ok || config?.ok !== true) return fail('store-error', 'ingest-run', { code: 'missing-input', message: 'the bundle or the configuration of the ingest run cannot be read' });
  return { snapshot, bundleBytes: bundle.value, config: IngestConfig.parse(decodeOrFail('ingest-config', config.value, CONFIG_LIMITS)) };
}

/** Joins the group evidence to the snapshot of the run, from the exact bytes the run was made from. */
async function groupSupply(store: ArtifactStore, manifest: RunManifest, snapshot: Snapshot, group: GroupInput): Promise<GroupEvidenceSupply> {
  const joined = adaptGroupEvidence({ m1: await ingestSource(store, manifest, snapshot), group: { evidence: group.evidence, bundleBytes: group.bundleBytes, config: group.config, documents: group.documents } });
  return joined.ok ? { evidence: group.evidence, output: joined.value } : fail('input-error', 'groups', ...joined.issues.slice(0, 20));
}

/** Stores the group evidence with its source and the manifest that links the two to the ingest run. */
async function storeGroups(store: ArtifactStore, runId: string, group: GroupInput): Promise<CanonicalRef> {
  const r = await publishGroupEvidence({ store, runId, bundleBytes: group.bundleBytes, configBytes: group.configBytes, documents: group.documents });
  if (!r.ok) return fail(r.issues.some((i) => i.code === 'store') ? 'store-error' : 'input-error', 'groups', ...r.issues);
  // The classification reads policies in their canonical form.
  for (const bytes of group.documents.values()) {
    const d = decodeJson(bytes, POLICY_DOCUMENT_LIMITS);
    const put = d.ok ? await store.putCanonical(d.value) : null;
    if (put?.ok === false) return fail('store-error', 'groups', { code: put.error.code, message: put.error.message });
  }
  return r.value.ref;
}

export interface ClassificationInputs {
  readonly input: SuppliedRequestInput;
  /** What the answer is about, for the reader. */
  readonly about: { readonly ingestRun: string; readonly snapshotDigest: string; readonly requestDigest: string; readonly domains: number; readonly groupEvidence: boolean };
  /** The ingest run everything rests on. */
  readonly ingest: { readonly runId: string; readonly manifest: RunManifest };
  /** Where the group evidence comes from; null when there is none, or when nothing is stored. */
  readonly groupManifest: CanonicalRef | null;
}

async function load(options: ClassificationInputOptions, workspace: ArtifactStore, evaluator: Evaluator, mode: WorkspaceMode): Promise<ClassificationInputs> {
  const { manifest, snapshot } = await ingestRun(workspace, options.run);
  const file = async (stage: string, path: string): Promise<unknown> => decodeOrFail(stage, await readOrFail(stage, readOperatorFile(path, SPEC_JSON_LIMITS.maxBytes)), SPEC_JSON_LIMITS);
  const spec = await file('request', options.request);
  const domains = options.domains === null ? [] : await file('domains', options.domains);
  if (!Array.isArray(domains)) return fail('input-error', 'domains', { code: 'not-a-list', message: 'the domains are a list, one entry for each key' });
  const group = options.groups === null ? null : await readGroupInput(options.groups);
  const groupEvidence = group === null ? undefined : await groupSupply(workspace, manifest, snapshot, group);
  const groupManifest = group === null || mode === 'read' ? null : await storeGroups(workspace, options.run, group);
  const digest = (v: unknown, stage: string): string => {
    const d = canonicalDigest(v);
    return d.ok ? d.value : fail('input-error', stage, { code: 'not-canonical', message: d.error });
  };
  return {
    input: { snapshot, spec, domains: domains as readonly unknown[], store: group === null || mode === 'write' ? workspace : withDocuments(workspace, group.documents.values()), evaluator, groupEvidence },
    about: { ingestRun: options.run, snapshotDigest: digest(snapshot, 'snapshot'), requestDigest: digest(spec, 'request'), domains: domains.length, groupEvidence: group !== null },
    ingest: { runId: options.run, manifest },
    groupManifest,
  };
}

/** Runs a command over its inputs; every failure is an outcome, and the evaluator is always released. */
export async function withClassificationInputs(options: ClassificationInputOptions, work: (inputs: ClassificationInputs) => Promise<Record<string, unknown>>, mode: WorkspaceMode = 'read'): Promise<CommandOutcome> {
  try {
    const problem = mode === 'write' ? await workspaceProblem(options.workspace) : null;
    if (problem !== null) return { kind: 'input-error', stage: 'workspace', issues: [problem] };
    const opened = await openWorkspace(options.workspace, mode);
    if (!opened.ok) return opened.outcome;
    const { store } = opened;
    const evaluator = options.evaluatorFactory === undefined ? new WorkerEvaluator({ deadlineMs: CLASSIFICATION_EVALUATION_DEADLINE_MS }) : options.evaluatorFactory(CLASSIFICATION_EVALUATION_DEADLINE_MS);
    try {
      return { kind: 'published', summary: await work(await load(options, store, evaluator, mode)) };
    } finally {
      await evaluator.dispose();
      await store.dispose();
    }
  } catch (error) {
    if (error instanceof CommandFailure) return { kind: error.kind, stage: error.stage, issues: error.issues };
    throw error;
  }
}

/** The bounded value of a saved artefact file. */
export async function readArtefactFile(stage: string, path: string): Promise<unknown> {
  return decodeOrFail(stage, await readOrFail(stage, readOperatorFile(path, ARTEFACT_JSON_LIMITS.maxBytes)), ARTEFACT_JSON_LIMITS);
}
