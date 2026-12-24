// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The part of a view that repeats imported internet exposure. The run that
 * imported it has to be about the same ingest run, and everything it says has
 * to be what its own bytes give now. The outcome of the view is not read here.
 */
import { EXPOSURE_RUN_SCHEMA, RESULT_VIEW_LIMITS, RUN_MANIFEST_SCHEMA, type ExposureRecord, type ResultView } from '../domain/index.js';
import { canonicalBytes, canonicalDigest, sha256Hex } from '../foundation/index.js';
import type { ArtifactStore } from '../ports/index.js';
import { recordOf, semanticOf } from './import-exposure.js';
import { fail } from './path-common.js';

type Exposure = NonNullable<ResultView['exposure']>;

/** An IAM entity or a session has no network position; it is listed only when the source made a claim about it. */
const withoutPosition = (arn: string): boolean => /^arn:[^:]*:(?:iam|sts):/u.test(arn);

function counted(claims: ExposureRecord['resources'][number]['claims']): Pick<Exposure['resources'][number], 'current' | 'notCurrent'> {
  const of = (fresh: boolean): Exposure['resources'][number]['current'] => {
    const count = (claim: string): number => claims.filter((c) => c.claim === claim && (c.freshness === 'fresh') === fresh).length;
    return { exposed: count('exposed'), notExposed: count('not-exposed'), undetermined: count('undetermined') };
  };
  return { current: of(true), notCurrent: of(false) };
}

export async function exposureView(store: ArtifactStore, runId: string, { subject, provenance }: Pick<ResultView, 'subject' | 'provenance'>): Promise<Exposure> {
  const run = await store.readRun(runId);
  if (!run.ok) return fail('store-error', 'exposure-run', { code: run.error.code, message: run.error.message });
  const { manifest } = run.value;
  if (manifest.schema !== EXPOSURE_RUN_SCHEMA) return fail('input-error', 'exposure-run', { code: 'wrong-run-kind', message: 'the run did not import exposure' });
  // The ingest run was read with its full integrity for the view it comes from.
  const ingest = await store.readRun(provenance.ingestRunId);
  if (!ingest.ok) return fail('store-error', 'ingest-run', { code: ingest.error.code, message: ingest.error.message });
  const [{ runId: importedFor }] = manifest.provenance.dependsOnRuns;
  if (ingest.value.manifest.schema !== RUN_MANIFEST_SCHEMA || importedFor !== provenance.ingestRunId) return fail('input-error', 'exposure-run', { code: 'other-ingest-run', message: 'the exposure was imported for another ingest run' });
  const [{ ref: raw }] = manifest.semantic.inputs;
  const bytes = await store.read(raw);
  if (!bytes.ok) return fail('store-error', 'exposure-run', { code: bytes.error.code, message: bytes.error.message });
  const record = await recordOf(store, bytes.value, ingest.value.manifest);
  const canonical = canonicalBytes(record);
  if (!canonical.ok) throw new Error(canonical.error);
  const digest = canonicalDigest(semanticOf(ingest.value.manifest, raw, record, { kind: 'canonical', sha256: sha256Hex(canonical.value), size: canonical.value.byteLength }));
  if (!digest.ok || digest.value !== manifest.semanticDigest) return fail('input-error', 'exposure-run', { code: 'not-reproducible', message: 'the run does not say what its evidence gives' });

  const claimed = new Set(record.resources.map((r) => r.resourceArn));
  const own = new Set(subject.arns);
  const rows: Exposure['resources'] = [
    ...record.resources.map((r) => ({ arn: r.resourceArn, inResult: own.has(r.resourceArn), inSnapshot: r.inSnapshot, state: r.state, ...counted(r.claims) })),
    ...subject.arns.filter((arn) => !claimed.has(arn) && !withoutPosition(arn)).map((arn) => ({ arn, inResult: true, inSnapshot: null, state: 'not-supplied' as const, ...counted([]) })),
  ].sort((a, b) => (a.inResult !== b.inResult ? (a.inResult ? -1 : 1) : a.arn < b.arn ? -1 : 1));
  const resources = rows.slice(0, RESULT_VIEW_LIMITS.maxExposure);
  const { snapshotResources, withClaim, withoutClaim } = record.coverage;
  return {
    validation: record.validation,
    runId,
    evidenceId: record.evidenceId,
    evidenceSha256: raw.sha256,
    source: record.source,
    resources,
    omitted: rows.length - resources.length,
    coverage: { snapshotResources, withClaim, withoutClaim },
  };
}
