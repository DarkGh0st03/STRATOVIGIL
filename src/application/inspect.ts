// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `inspect` command (M3.4; MC8a): the exposed label of a validate run,
 * optionally with a verification record. Publishes nothing.
 *
 * A verification record counts only when it is bound to exactly this result:
 * same validate run (semantic digest), result and certificate references,
 * snapshot, specification, candidate, configuration digests, engine label,
 * and the running build's component versions and identity. Otherwise the
 * status is PENDING and the reasons are listed: a record cannot be replayed
 * against changed input or another build. The recorded status must also
 * follow from the recorded checks (completeness of the mandatory checks of
 * the certificate kind); otherwise the record is not used either.
 */
import { FsArtifactStore } from '../adapters/index.js';
import { PathCertificate, PathResult, VerificationRecord, exposedLabelOf, type BuildIdentity, type ComponentVersions, type VerificationStatus } from '../domain/index.js';
import { mandatoryChecksOf, statusOf } from '../verification/index.js';
import { buildIdentity } from './build-info.js';
import { CommandFailure, componentVersions, fail, outputRef, readJson, readPathRun } from './path-common.js';
import type { CommandOutcome } from './validate.js';
import { workspaceProblem } from './workspace.js';

export interface InspectOptions {
  readonly workspace: string;
  readonly run: string;
  readonly verification: string | null;
  readonly components?: ComponentVersions;
  readonly build?: BuildIdentity;
}

const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);

async function run(options: InspectOptions, store: FsArtifactStore): Promise<Record<string, unknown>> {
  const { manifest } = await readPathRun(store, options.run, 'validate');
  const resultRef = outputRef(manifest, 'path-result');
  if (resultRef === null) return fail('input-error', 'validate-run', { code: 'no-result', message: 'the validate run has no single path result' });
  const parsed = PathResult.safeParse(await readJson(store, resultRef, 'path-result'));
  if (!parsed.success) return fail('input-error', 'path-result', { code: 'malformed-result', message: parsed.error.issues[0]?.message ?? 'invalid' });
  const result = parsed.data;
  let status: VerificationStatus = 'PENDING';
  const reasons: string[] = [];
  let verifyRun: string | null = null;
  if (options.verification !== null) {
    verifyRun = options.verification;
    const v = await readPathRun(store, options.verification, 'verify');
    const recordRef = outputRef(v.manifest, 'verification-record');
    if (recordRef === null) return fail('input-error', 'verify-run', { code: 'no-record', message: 'the verify run has no single verification record' });
    const record = VerificationRecord.safeParse(await readJson(store, recordRef, 'verification-record'));
    if (!record.success) {
      reasons.push('verification record malformed');
    } else {
      const r = record.data;
      const components = options.components ?? componentVersions();
      const build = options.build ?? (await buildIdentity());
      // The recorded status must follow from the recorded checks: VERIFIED only with every mandatory check of the
      // certificate kind passed and none failed or inconclusive (completeness, M3 final corrections).
      let mandatory: readonly string[] | null = null;
      if (result.certificate !== null) {
        const cert = PathCertificate.safeParse(await readJson(store, result.certificate, 'certificate'));
        mandatory = cert.success ? mandatoryChecksOf(cert.data) : null;
      }
      const checks: [string, boolean][] = [
        ['validate run', r.validateRunSemantic === manifest.semanticDigest],
        ['validate run dependency', v.manifest.semantic.dependsOn.some((d) => d.role === 'validate-run' && d.semanticDigest === manifest.semanticDigest)],
        ['path result', same(r.result, resultRef)],
        ['certificate', same(r.certificate, result.certificate)],
        ['engine label', r.engineLabel === result.engineLabel],
        ['ingest run', r.bindings.ingestRunSemantic === result.bindings.ingestRunSemantic],
        ['snapshot', same(r.bindings.snapshot, result.bindings.snapshot)],
        ['specification', same(r.bindings.spec, result.bindings.spec)],
        ['candidate', same(r.bindings.candidate, result.bindings.candidate)],
        ['validate configuration', r.bindings.validateSemanticConfigDigest === manifest.semantic.semanticConfigDigest],
        ['ingest configuration', r.bindings.ingestSemanticConfigDigest === result.bindings.ingestSemanticConfigDigest],
        ['component versions', same(r.components, components)],
        ['build identity', same(r.build, build)],
        ['exposure', same(r.exposed, exposedLabelOf(r.engineLabel, r.verificationStatus))],
        ['verification status and checks', statusOf(r.checks, mandatory).status === r.verificationStatus],
      ];
      for (const [name, ok] of checks) if (!ok) reasons.push(`${name} differs`);
      if (reasons.length === 0) status = r.verificationStatus;
    }
  }
  return {
    result: 'inspected',
    validateRun: options.run,
    verifyRun,
    candidateId: result.candidateId,
    engineLabel: result.engineLabel,
    verificationStatus: status,
    recordBound: options.verification !== null && reasons.length === 0,
    notBoundReasons: reasons,
    exposed: exposedLabelOf(result.engineLabel, status),
    blockers: result.blockers.map((b) => b.code),
    conditions: result.conditions,
    scope: result.scope,
  };
}

export async function inspect(options: InspectOptions): Promise<CommandOutcome> {
  try {
    const problem = await workspaceProblem(options.workspace);
    if (problem !== null) return { kind: 'input-error', stage: 'workspace', issues: [problem] };
    let store: FsArtifactStore;
    try {
      store = await FsArtifactStore.open(options.workspace);
    } catch (error) {
      return { kind: 'store-error', stage: 'workspace', issues: [{ message: error instanceof Error ? error.message : String(error) }] };
    }
    try {
      return { kind: 'published', summary: await run(options, store) };
    } finally {
      await store.dispose();
    }
  } catch (error) {
    if (error instanceof CommandFailure) return error.kind === 'input-error' ? { kind: 'input-error', stage: error.stage, issues: error.issues } : { kind: 'store-error', stage: error.stage, issues: error.issues };
    throw error;
  }
}
