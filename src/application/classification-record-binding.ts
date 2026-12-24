// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Whether a stored verification record counts for a stored classify run (M5;
 * MC4, MC8a), by the rules of `path-record-binding.ts`: only for exactly this
 * run, made by the running build under its own profile and configuration.
 * Neither the engine nor an evaluator is reachable from this module.
 */
import { CLASSIFICATION_CHECK_SCHEMA, ClassificationCheck, VERIFY_CLASSIFICATION_CONFIG_SCHEMA, type AnalysisRunManifest, type BindingReason, type BuildIdentity, type CanonicalRef, type ClassificationRunManifest, type ClassificationStatus, type ClassificationVerification, type ExposedOutcome, type HistoryClassificationVerification, type HistoryStatus } from '../domain/index.js';
import { canonicalDigest } from '../foundation/index.js';
import { HISTORY_CLASSIFICATION_VERIFIER_VERSION, PATH_BINDING_VERIFIER_VERSION, REQUEST_VERIFIER_VERSION } from '../verification/index.js';
import { CLASSIFICATION_EVALUATION_DEADLINE_MS, analysisVersions, classifyConfiguration } from './analysis-run.js';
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
    { name: 'path-binding-verifier', value: PATH_BINDING_VERIFIER_VERSION },
  ]);

/** The configuration such a verification records. */
export const classificationCheckConfiguration = (classifyRunSemantic: string, build: BuildIdentity): unknown => ({ schema: VERIFY_CLASSIFICATION_CONFIG_SCHEMA, classifyRunSemantic, build, evaluationDeadlineMs: CLASSIFICATION_EVALUATION_DEADLINE_MS, versions: classificationCheckVersions() });

/** The outcome each claim can have when it is verified. None has another, and an unknown has none. */
const OUTCOME_OF: Readonly<Record<ClassificationStatus | HistoryStatus, ClassificationCheck['outcome']>> = {
  'allowed-in-every-region': 'VALIDATED',
  'allowed-at-every-position': 'VALIDATED',
  'denied-in-every-region': 'REJECTED',
  'denied-at-a-position': 'REJECTED',
  'constraint-violated': 'REJECTED',
  'depends-on-context': 'CONDITIONAL',
  unknown: 'UNKNOWN',
};
const follows = (status: ClassificationStatus | HistoryStatus | null, outcome: ClassificationCheck['outcome']): boolean => outcome === 'UNKNOWN' || (status !== null && OUTCOME_OF[status] === outcome);

export interface Claimed {
  readonly engineStatus: ClassificationStatus | HistoryStatus;
  readonly positions: readonly { readonly stepId: string | null; readonly engineStatus: ClassificationStatus | null }[];
}
/** What is read of either kind of stored verification. */
type StoredVerification = Pick<ClassificationVerification | HistoryClassificationVerification, 'classificationDigest' | 'engineStatus' | 'verificationStatus' | 'outcome'> & { readonly positions?: HistoryClassificationVerification['positions'] };

/** A record of a verified claim says no other outcome than the claim, the stored verification of it and each step do. */
export function recordAgrees(claimed: Claimed, v: StoredVerification, claimSha256: string, outcome: ClassificationCheck['outcome']): boolean {
  const step = (stepId: string): ClassificationStatus | null => claimed.positions.find((c) => c.stepId === stepId)?.engineStatus ?? null;
  return (
    follows(claimed.engineStatus, outcome) &&
    v.classificationDigest === claimSha256 &&
    v.engineStatus === claimed.engineStatus &&
    v.verificationStatus === 'VERIFIED' &&
    v.outcome === outcome &&
    (v.positions ?? []).every((p) => follows(step(p.stepId), p.outcome))
  );
}

export interface ClassificationRecordQuestion {
  readonly manifest: AnalysisRunManifest;
  /** The classification the run names, and its reference. */
  readonly classificationRef: CanonicalRef;
  readonly classification: ClassificationRunManifest;
  /** What the engine claims in it, as a whole and at each step of a history. */
  readonly claimed: Claimed;
  /** The verification it names. */
  readonly verification: StoredVerification;
  /** What the run is exposed as when it is verified: the outcome of its declared path, or of its classification. */
  readonly outcome: ExposedOutcome;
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
  const m = q.classification;
  const { semantic } = q.manifest;
  const by = q.verifyManifest.semantic;
  const on = (list: readonly { readonly role: string; readonly semanticDigest: string }[], role: string): string | undefined => list.find((d) => d.role === role)?.semanticDigest;
  const configuration = canonicalDigest(classifyConfiguration(q.ingestSemanticConfigDigest));
  const own = canonicalDigest(classificationCheckConfiguration(q.manifest.semanticDigest, r.build));
  const checks: readonly (readonly [BindingReason, boolean])[] = [
    ['other-result', r.classifyRunSemantic === q.manifest.semanticDigest && on(by.dependsOn, 'classify-run') === q.manifest.semanticDigest && equal(r.classification, q.classificationRef)],
    ['other-snapshot', on(by.dependsOn, 'ingest-run') === on(semantic.dependsOn, 'ingest-run')],
    ['other-configuration', configuration.ok && semantic.configuration.sha256 === configuration.value && semantic.semanticConfigDigest === configuration.value && own.ok && by.configuration.sha256 === own.value && by.semanticConfigDigest === own.value],
    ['other-profile', equal(q.classification.profile, profileOfThisBuild()) && equal(by.profile, semantic.profile)],
    ['other-components', equal(by.versions, classificationCheckVersions()) && equal(semantic.versions, analysisVersions())],
    ['other-build', equal(r.build, q.build) && equal(q.classification.build, q.build)],
    // The run that published it says the same, and a verified outcome is the one of the classification and of its claim. A declared path has the outcome of its history, or none.
    ['malformed-record', by.outcome === r.verificationStatus && (r.verificationStatus !== 'VERIFIED' || (r.outcome === q.outcome && r.outcome === semantic.outcome && [m.outcome, 'UNKNOWN'].includes(q.outcome) && recordAgrees(q.claimed, q.verification, m.classification.sha256, m.outcome)))],
  ];
  const different = checks.filter(([, ok]) => !ok).map(([reason]) => reason);
  return different.length === 0 ? { state: 'bound', record: r } : pending(different);
}
