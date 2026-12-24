// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Building, publishing and reading the run manifest of a classification and
 * of its verification (M5). The engine is not reachable from this module: a
 * verification builds the configuration of a classify run again and compares
 * it. See docs/phase-08/m5/ANALYSIS_RUN_MODEL.md.
 */
import {
  ANALYSIS_RUN_SCHEMA,
  CLASSIFICATION_RUN_SCHEMA,
  CLASSIFY_CONFIG_SCHEMA,
  currentFragmentProfile,
  type AnalysisRunManifest,
  type AnalysisRunSemantic,
  type ArtifactRef,
  type CanonicalRef,
  type ClassificationInputs,
  type NameValue,
  type SemanticProfileName,
} from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import type { ArtifactStore } from '../ports/index.js';
import { declaredConfinement } from './declared-confinement.js';
import { componentVersions, execution, fail } from './path-common.js';

/** Deadline of one evaluator call, in both directions. */
export const CLASSIFICATION_EVALUATION_DEADLINE_MS = 10_000;

/** The versions that a run of this build records. */
export function analysisVersions(extra: readonly NameValue[] = []): NameValue[] {
  const v = componentVersions();
  return [
    { name: 'product', value: v.product },
    { name: 'evaluation-contract', value: v.evaluationContract },
    { name: 'transition-catalog', value: v.catalog },
    { name: 'policy-source-registry', value: v.registry },
    { name: 'key-applicability', value: v.keyApplicability },
    { name: 'evaluator', value: `${v.evaluator.name}@${v.evaluator.version}` },
    { name: 'adapter', value: `${v.adapter.name}@${v.adapter.version}` },
    { name: 'canonicalization', value: 'RFC8785' },
    { name: 'digest', value: 'SHA-256' },
    { name: 'toolchain-required', value: 'node >=26.14.0 <27' },
    { name: 'schema.analysis-run', value: ANALYSIS_RUN_SCHEMA },
    { name: 'schema.classification-run', value: CLASSIFICATION_RUN_SCHEMA },
    ...extra,
  ];
}

/**
 * Everything a classification depends on besides its inputs: the
 * configuration of the ingest run (analysis time, freshness, assumptions,
 * bounds), the complete semantic profile with its limits, the deadline of
 * the evaluator and the versions.
 */
export const classifyConfiguration = (ingestSemanticConfigDigest: string) => ({
  schema: CLASSIFY_CONFIG_SCHEMA,
  ingestSemanticConfigDigest,
  profile: currentFragmentProfile(),
  evaluationDeadlineMs: CLASSIFICATION_EVALUATION_DEADLINE_MS,
  versions: analysisVersions(),
});

type Named = AnalysisRunSemantic['inputs'][number];
const byRole = <T extends { readonly role: string }>(list: readonly T[]): T[] => [...list].sort((a, b) => (a.role < b.role ? -1 : 1));

/** The inputs of a classification as an envelope names them; the group evidence with the manifest that says where it comes from. */
export function envelopeInputs(i: ClassificationInputs, groupManifest: CanonicalRef | null, candidate: CanonicalRef | null = null): Named[] {
  const own: [string, ArtifactRef][] =
    i.scope === 'request'
      ? [['request', i.spec], ['domains', i.domains]]
      : [['supplied-history', i.suppliedHistory], ['history-verification', i.historyVerification], ['requests', i.requests], ['documents', i.documents]];
  if (i.groups !== null) own.push(['group-evidence', i.groups.evidence], ['group-adapter-output', i.groups.output]);
  if (groupManifest !== null) own.push(['group-evidence-manifest', groupManifest]);
  if (candidate !== null) own.push(['candidate', candidate]);
  return byRole([['snapshot', i.snapshot] as [string, ArtifactRef], ...own].map(([role, ref]) => ({ role, ref })));
}

/** The declared path a classify run is about, with what binds it to the history of its classification. */
export interface DeclaredPathRefs {
  readonly candidate: CanonicalRef;
  readonly binding: CanonicalRef;
  readonly verification: CanonicalRef;
}

/** What a classify run names: one classification and, for a declared path, all of its three objects. Anything else is refused. */
export function classifyOutputs(s: Pick<AnalysisRunSemantic, 'inputs' | 'outputs'>): { readonly classification: CanonicalRef; readonly path: DeclaredPathRefs | null } {
  const of = (role: string): CanonicalRef | undefined => s.outputs.find((o) => o.role === role)?.ref;
  const [classification, binding, verification] = [of('classification'), of('path-binding'), of('path-verification')];
  const candidate = s.inputs.find((i) => i.role === 'candidate')?.ref;
  if (classification !== undefined && candidate === undefined && s.outputs.length === 1) return { classification, path: null };
  if (classification !== undefined && candidate?.kind === 'canonical' && binding !== undefined && verification !== undefined && s.outputs.length === 3) return { classification, path: { candidate, binding, verification } };
  return fail('input-error', 'classify-run', { code: 'no-classification', message: 'the run does not name one classification, or names a part of a path only' });
}

export const profileUse = (p: SemanticProfileName): AnalysisRunSemantic['profile'] => ({ state: 'used', schema: p.schema, digest: p.digest });

export interface RunDependency {
  readonly role: string;
  readonly runId: string;
  readonly semanticDigest: string;
}

/** Publishes a run after everything it names is in the store; the store reads each object again first. */
export async function publishAnalysisRun(
  store: ArtifactStore,
  run: Pick<AnalysisRunSemantic, 'command' | 'inputs' | 'configuration' | 'profile' | 'versions' | 'outputs' | 'outcome'>,
  dependencies: readonly RunDependency[],
  started: Date,
): Promise<{ readonly runId: string; readonly semanticDigest: string }> {
  const on = byRole(dependencies);
  const semantic = { ...run, dependsOn: on.map(({ role, semanticDigest }) => ({ role, semanticDigest })), semanticConfigDigest: run.configuration.sha256 } as AnalysisRunSemantic;
  const digest = canonicalDigest(semantic);
  if (!digest.ok) throw new Error(digest.error);
  const manifest: AnalysisRunManifest = {
    schema: ANALYSIS_RUN_SCHEMA,
    semantic,
    semanticDigest: digest.value,
    execution: { ...execution(started), declaredConfinement: declaredConfinement() },
    provenance: { dependsOnRuns: on.map(({ role, runId }) => ({ role, runId })) },
  };
  const published = await store.publishRun(manifest);
  if (!published.ok) return fail('store-error', 'publish-run', { code: published.error.code, message: published.error.message });
  return { runId: published.value.runId, semanticDigest: digest.value };
}

/** Reads a published run of one command; the store checks the manifest and every object it names. */
export async function readAnalysisRun<C extends AnalysisRunSemantic['command']>(store: ArtifactStore, runId: string, command: C): Promise<AnalysisRunManifest & { readonly semantic: Extract<AnalysisRunSemantic, { command: C }> }> {
  const run = await store.readRun(runId);
  if (!run.ok) return fail('store-error', `${command}-run`, { code: run.error.code, message: run.error.message });
  const { manifest } = run.value;
  if (manifest.schema !== ANALYSIS_RUN_SCHEMA || manifest.semantic.command !== command) return fail('input-error', `${command}-run`, { code: 'wrong-run-kind', message: `the run is not a ${command} run` });
  return manifest as AnalysisRunManifest & { readonly semantic: Extract<AnalysisRunSemantic, { command: C }> };
}
