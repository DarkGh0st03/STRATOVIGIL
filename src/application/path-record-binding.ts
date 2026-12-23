// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Whether a stored verification record counts for a stored path run (M5; MC4,
 * MC8a). It counts only when it is about exactly this result, was made by the
 * running build and follows from its own checks. Otherwise the status is
 * PENDING, with reasons from a closed list. The path rules are the ones
 * `inspect` always had; `inspect` uses them from here.
 *
 * A record shows integrity and context, not who wrote it: whoever can write
 * the workspace can write one. Neither the engine nor an evaluator is
 * reachable from this module.
 */
import {
  BINDING_REASONS,
  PathCertificate,
  VERIFICATION_RECORD_SCHEMA,
  VerificationRecord,
  exposedLabelOf,
  type BindingReason,
  type BuildIdentity,
  type CanonicalRef,
  type ComponentVersions,
  type PathResult,
  type PathRunManifest,
} from '../domain/index.js';
import { mandatoryChecksOf, statusOf } from '../verification/index.js';

export type VerificationBinding<R> = { readonly state: 'bound'; readonly record: R } | { readonly state: 'pending'; readonly reasons: readonly BindingReason[] };

const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);
/** Every reason once, in the order of the list. */
export const pending = (reasons: readonly BindingReason[]): { readonly state: 'pending'; readonly reasons: readonly BindingReason[] } => ({ state: 'pending', reasons: BINDING_REASONS.filter((r) => reasons.includes(r)) });
export const NO_RECORD = pending(['no-record']);

/** Why a value is no record of `schema`: another version of the contract, or not the contract at all. */
export function unreadable(value: unknown, schema: string): BindingReason {
  const own = (value as { readonly schema?: unknown } | null)?.schema;
  return typeof own === 'string' && own !== schema && own.startsWith(schema.slice(0, schema.lastIndexOf('/') + 1)) ? 'unsupported-version' : 'malformed-record';
}

export interface PathRecordQuestion {
  readonly manifest: PathRunManifest;
  readonly resultRef: CanonicalRef;
  readonly result: PathResult;
  /** The decoded certificate the result names; null when it names none. */
  readonly certificate: unknown;
  /** The run that published the record. */
  readonly verifyManifest: PathRunManifest;
  readonly components: ComponentVersions;
  readonly build: BuildIdentity;
}

/** What differs between a path record and the run it is held against: the name `inspect` prints, and the reason. */
export function pathRecordDifferences(q: PathRecordQuestion, r: VerificationRecord): { readonly name: string; readonly reason: BindingReason }[] {
  const { manifest, result } = q;
  const cert = result.certificate === null ? null : PathCertificate.safeParse(q.certificate);
  // The recorded status must follow from the recorded checks: VERIFIED only with every mandatory check of the
  // certificate kind passed and none failed or inconclusive (completeness, M3 final corrections).
  const mandatory = cert?.success === true ? mandatoryChecksOf(cert.data) : null;
  const checks: readonly (readonly [string, BindingReason, boolean])[] = [
    ['validate run', 'other-result', r.validateRunSemantic === manifest.semanticDigest],
    ['validate run dependency', 'other-result', q.verifyManifest.semantic.dependsOn.some((d) => d.role === 'validate-run' && d.semanticDigest === manifest.semanticDigest)],
    ['path result', 'other-result', same(r.result, q.resultRef)],
    ['certificate', 'other-certificate', same(r.certificate, result.certificate)],
    ['engine label', 'other-result', r.engineLabel === result.engineLabel],
    ['ingest run', 'other-snapshot', r.bindings.ingestRunSemantic === result.bindings.ingestRunSemantic],
    ['snapshot', 'other-snapshot', same(r.bindings.snapshot, result.bindings.snapshot)],
    ['specification', 'other-specification', same(r.bindings.spec, result.bindings.spec)],
    ['candidate', 'other-specification', same(r.bindings.candidate, result.bindings.candidate)],
    ['validate configuration', 'other-configuration', r.bindings.validateSemanticConfigDigest === manifest.semantic.semanticConfigDigest],
    ['ingest configuration', 'other-configuration', r.bindings.ingestSemanticConfigDigest === result.bindings.ingestSemanticConfigDigest],
    ['component versions', 'other-components', same(r.components, q.components)],
    ['build identity', 'other-build', same(r.build, q.build)],
    ['exposure', 'malformed-record', same(r.exposed, exposedLabelOf(r.engineLabel, r.verificationStatus))],
    ['verification status and checks', 'malformed-record', statusOf(r.checks, mandatory).status === r.verificationStatus],
  ];
  return checks.filter(([, , ok]) => !ok).map(([name, reason]) => ({ name, reason }));
}

/** Holds a decoded record against a validate run. */
export function bindPathRecord(q: PathRecordQuestion, value: unknown): VerificationBinding<VerificationRecord> {
  const r = VerificationRecord.safeParse(value);
  if (!r.success) return pending([unreadable(value, VERIFICATION_RECORD_SCHEMA)]);
  const different = pathRecordDifferences(q, r.data);
  return different.length === 0 ? { state: 'bound', record: r.data } : pending(different.map((d) => d.reason));
}
