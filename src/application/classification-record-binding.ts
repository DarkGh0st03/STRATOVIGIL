// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Whether a stored verification record counts for a stored classify run (M5;
 * MC4, MC8a), by the rules of `path-record-binding.ts`: only for exactly this
 * run, made by the running build under its own profile and configuration.
 * Neither the engine nor an evaluator is reachable from this module.
 */
import { CLASSIFICATION_CHECK_SCHEMA, ClassificationCheck, type AnalysisRunManifest, type BindingReason, type BuildIdentity, type CanonicalRef, type ClassificationRunManifest } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import { HISTORY_CLASSIFICATION_VERIFIER_VERSION, REQUEST_VERIFIER_VERSION } from '../verification/index.js';
import { analysisVersions, classifyConfiguration } from './analysis-run.js';
import { profileOfThisBuild } from './classification-objects.js';
import { pending, unreadable, type VerificationBinding } from './path-record-binding.js';

const equal = (a: unknown, b: unknown): boolean => {
  const [x, y] = [canonicalDigest(a), canonicalDigest(b)];
  return x.ok && y.ok && x.value === y.value;
};

/** The versions a verification of a classification by this build records. */
export const classificationCheckVersions = (): ReturnType<typeof analysisVersions> =>
  analysisVersions([
    { name: 'request-verifier', value: REQUEST_VERIFIER_VERSION },
    { name: 'history-classification-verifier', value: HISTORY_CLASSIFICATION_VERIFIER_VERSION },
  ]);

export interface ClassificationRecordQuestion {
  readonly manifest: AnalysisRunManifest;
  /** The classification the run names, and its reference. */
  readonly classificationRef: CanonicalRef;
  readonly classification: ClassificationRunManifest;
  /** The configuration of the ingest run the classify run rests on. */
  readonly ingestSemanticConfigDigest: string;
  readonly verifyManifest: AnalysisRunManifest;
  readonly build: BuildIdentity;
}

/** Holds a decoded record against a classify run. */
export function bindClassificationRecord(q: ClassificationRecordQuestion, value: unknown): VerificationBinding<ClassificationCheck> {
  const parsed = ClassificationCheck.safeParse(value);
  if (!parsed.success) return pending([unreadable(value, CLASSIFICATION_CHECK_SCHEMA)]);
  const r = parsed.data;
  const { semantic } = q.manifest;
  const by = q.verifyManifest.semantic;
  const on = (list: readonly { readonly role: string; readonly semanticDigest: string }[], role: string): string | undefined => list.find((d) => d.role === role)?.semanticDigest;
  const configuration = canonicalDigest(classifyConfiguration(q.ingestSemanticConfigDigest));
  const checks: readonly (readonly [BindingReason, boolean])[] = [
    ['other-result', r.classifyRunSemantic === q.manifest.semanticDigest && on(by.dependsOn, 'classify-run') === q.manifest.semanticDigest && equal(r.classification, q.classificationRef)],
    ['other-snapshot', on(by.dependsOn, 'ingest-run') === on(semantic.dependsOn, 'ingest-run')],
    ['other-configuration', configuration.ok && semantic.configuration.sha256 === configuration.value && semantic.semanticConfigDigest === configuration.value],
    ['other-profile', equal(q.classification.profile, profileOfThisBuild()) && equal(by.profile, semantic.profile)],
    ['other-components', equal(by.versions, classificationCheckVersions())],
    ['other-build', equal(r.build, q.build) && equal(q.classification.build, q.build)],
    // The run that published it says the same, and a verified outcome is the one of the classification.
    ['malformed-record', by.outcome === r.verificationStatus && (r.verificationStatus !== 'VERIFIED' || (r.outcome === q.classification.outcome && r.outcome === semantic.outcome))],
  ];
  const different = checks.filter(([, ok]) => !ok).map(([reason]) => reason);
  return different.length === 0 ? { state: 'bound', record: r } : pending(different);
}
