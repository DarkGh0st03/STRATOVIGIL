// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a reader is shown of a run (M5; FR21, FR22, FR39, FR40, MC8a, ST06):
 * one bounded document made from the stored artefacts, for every form of a
 * report. A view repeats a result and never makes one: the label it shows is
 * the one of the exposing function of that artefact.
 *
 * It holds no policy document, no value of a condition or of the request
 * context and no parameter value. Those are named by digest. See
 * docs/phase-08/m5/RESULT_VIEW_MODEL.md.
 */
import { z } from 'zod';
import { ProfileUse } from './analysis-run.js';
import { ConditionalStatement } from './conditional-statement.js';
import { PolicyClass } from './evaluation.js';
import { ExposureSource, ExposureState, NOT_VALIDATED } from './exposure-evidence.js';
import { HistoryStatus } from './history-classification.js';
import { NETWORK_CONDITION_KEYS, NetworkKeyStatus } from './network-context.js';
import { BuildIdentity, EngineLabel, PathCertificate, VerificationStatus } from './path.js';
import { AccountId, Arn, IamUniqueId, LocalId, NameValue, Sha256Hex, Timestamp } from './primitives.js';
import { ClassificationStatus } from './request-classification.js';
import { AcquisitionStatus, EvidenceClass, Freshness } from './snapshot.js';
import { UNCERTAINTY_LIMITS, UncertaintyClass } from './uncertainty.js';

export const RESULT_VIEW_SCHEMA = 'stratovigil.result-view/v0.2';
export const RESULT_VIEW_LIMITS = Object.freeze({
  maxRules: 256,
  /** Entries of evidence that is missing, over all classes. */
  maxMissing: 256,
  maxSteps: 64,
  maxAssumptions: 1024,
  /** Resources of imported exposure. */
  maxExposure: 256,
  /** Canonical bytes of a view. A larger one is refused, never cut. */
  maxBytes: 8 * 1024 * 1024,
});
const L = RESULT_VIEW_LIMITS;

/** Why a verification record does not count for a run and the running build; the list is closed. */
export const BINDING_REASONS = [
  'no-record',
  'other-result',
  'other-certificate',
  'other-snapshot',
  'other-specification',
  'other-configuration',
  'other-profile',
  'other-components',
  'other-build',
  'malformed-record',
  'unsupported-version',
] as const;
export const BindingReason = z.enum(BINDING_REASONS);
export type BindingReason = z.infer<typeof BindingReason>;

/** The fixed sentences of a view. Everything else in it comes from an artefact. */
export const RESULT_VIEW_TEXTS = Object.freeze({
  refutationScope: 'The refutation is about this candidate, with these fixed parameters and in this domain. It says nothing about any other path to the same goal.',
  requestScope: 'The decision of the model on the one supplied request, over the recorded evidence and every state its context may be in.',
  historyScope: 'The decision of the model on the requests supplied for the steps of one supplied history, each on the hypothetical state before its step.',
  declaredPathScope: 'The decision of the model on one declared path of several steps: on the requests supplied for them, each on the hypothetical state before its step.',
  hypotheticalSteps: 'No step was performed. A state after a step is hypothetical.',
  suppliedOnly: 'Only what was supplied is judged. No other candidate or request was looked for.',
  authorizationOnly: 'The decision is about IAM authorization in the model, and not about whether a call succeeds.',
  modelVersion: 'It is relative to the listed versions, evidence, configuration and assumptions.',
});

const Text = z.string().max(2048);
const Count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
const Digest = z.union([Sha256Hex, z.null()]);
const Step = z.union([LocalId, z.null()]);
const tally = <T extends z.ZodType>(value: T) => z.array(z.strictObject({ value, count: Count })).max(32);

/** Where the request of a step comes from, by its input, and the state of each network key. */
const ViewNetwork = z.strictObject({
  stepId: Step,
  /** What the request says of its network path; null when no request was supplied for the step. */
  state: z.union([z.enum(['unknown', 'not-via-vpc-endpoint', 'via-vpc-endpoint', 'by-amazon-s3', 'from-vpc-subnet']), z.null()]),
  /** The assumption that it rests on; null when nothing is said. */
  assumptionId: z.union([LocalId, z.null()]),
  /** Every key, in one order. */
  keys: z.array(z.strictObject({ key: z.enum(NETWORK_CONDITION_KEYS), status: NetworkKeyStatus })).length(NETWORK_CONDITION_KEYS.length),
});

export const ViewSubject = z.strictObject({
  kind: z.enum(['path', 'request', 'history', 'declared-path']),
  /** The ids the caller gave, by role. */
  ids: z.array(z.strictObject({ role: z.enum(['candidate', 'specification', 'request', 'history']), id: LocalId })).min(1).max(L.maxSteps + 1),
  accountIds: z.array(AccountId).max(L.maxSteps * 4),
  arns: z.array(Arn).max(L.maxSteps * 4),
  /** IAM unique ids of the current incarnations of what the ARNs name. */
  uniqueIds: z.array(IamUniqueId).max(L.maxSteps * 4),
});

export const ViewOutcome = z
  .strictObject({
    /** The claim of the engine: a label for a path, a status for a classification. */
    engineLabel: z.union([EngineLabel, ClassificationStatus, HistoryStatus]),
    verificationStatus: VerificationStatus,
    exposed: z.strictObject({ label: EngineLabel, provisional: z.boolean(), blocker: z.union([z.enum(['verification-pending', 'verification-failed', 'verification-inconclusive']), z.null()]) }),
    /** The input was refused. This is none of the four labels. */
    inputError: z.boolean(),
    /** Whether the sections below were verified with the outcome, or are only what the run says. */
    content: z.enum(['verified', 'claimed']),
    /** `stored-record`: a record was named; it counts only when nothing is in `notBound`. */
    verification: z.enum(['none', 'stored-record']),
    notBound: z.array(BindingReason).max(BINDING_REASONS.length),
    /** The checks of the record that did not pass. */
    notPassed: z.array(z.string().max(256)).max(512),
    /** The kind of a refutation, and what a verified denial of a path rests on. */
    refutation: z.union([PathCertificate.options[1].shape.refutation.shape.kind, z.null()]),
  })
  .superRefine((o, ctx) => {
    const issue = (message: string, path: string): void => {
      ctx.addIssue({ code: 'custom', message, path: [path] });
    };
    if (o.inputError !== (o.engineLabel === 'INPUT_ERROR') || o.inputError !== (o.exposed.label === 'INPUT_ERROR')) issue('an input error is one for the engine and for the reader', 'inputError');
    if ((o.content === 'verified') !== (o.verificationStatus === 'VERIFIED' && o.engineLabel !== 'unknown')) issue('only a verified result that is not an unknown has verified content', 'content');
    if ((o.verificationStatus === 'PENDING') !== o.notBound.length > 0) issue('pending, and only then, there is a reason why no record counts', 'notBound');
    if (o.verification === 'none' && o.notBound.join() !== 'no-record') issue('without a named record that is the only reason', 'verification');
    if (o.verificationStatus !== 'VERIFIED' && (o.exposed.label === 'REJECTED' || (['VALIDATED', 'CONDITIONAL'].includes(o.exposed.label) && !o.exposed.provisional))) issue('a conclusion that was not verified is not shown as one', 'exposed');
    if (o.verificationStatus === 'FAILED' && !['UNKNOWN', 'INPUT_ERROR'].includes(o.exposed.label)) issue('a failed verification shows no conclusion', 'exposed');
  });

export const ViewTransition = z.strictObject({
  step: z.number().int().min(1).max(L.maxSteps),
  stepId: Step,
  /** Null when no request was supplied for the step. */
  actor: z.union([Arn, z.null()]),
  action: z.union([z.string().max(256), z.null()]),
  resource: z.union([Arn, z.null()]),
  preconditions: z.array(z.strictObject({ id: z.string().max(128), kind: z.enum(['state', 'operation', 'iam-decision']), status: z.enum(['satisfied', 'not-satisfied', 'unknown']) })).max(64),
  /** The effect in the model: named when it was applied; null for a single request, which has none. */
  effect: z.union([z.string().max(128), z.enum(['not-applied', 'hypothetical']), z.null()]),
  stateBefore: Digest,
  stateAfter: Digest,
  /** Outcome of the position in a history, when it was verified; null elsewhere. */
  outcome: z.union([z.enum(['VALIDATED', 'REJECTED', 'CONDITIONAL', 'UNKNOWN']), z.null()]),
});

/** A documentation page and the part of it that states the rule. The address is text for a reader, never fetched. */
const Citation = z.strictObject({ source: z.string().max(64), section: z.string().max(512), url: z.url({ protocol: /^https$/u }).max(512) });

export const ViewRules = z.strictObject({
  /** The statements a conclusion rests on. None are listed for a decision that depends on the context. */
  decisive: z.array(z.strictObject({ stepId: Step, policy: z.string().max(256), policyClass: PolicyClass, documentSha256: Digest, statement: z.number().int().min(0), sid: z.union([z.string().max(256), z.null()]) })).max(L.maxRules),
  registry: z.array(z.strictObject({ entryId: z.string().max(128), version: z.string().max(32), citations: z.array(Citation).max(64) })).max(16),
  catalog: z.array(z.strictObject({ familyId: z.string().max(128), version: z.string().max(32), citations: z.array(Citation).max(64) })).max(16),
});

export const ViewUncertainty = z.strictObject({
  class: UncertaintyClass,
  code: z.string().min(1).max(128),
  stage: z.string().max(32),
  stepId: Step,
  bearing: z.enum(['blocks', 'recorded']),
  /** What it is about and where it was found; null where the text of that code may repeat a value or a document. */
  subject: z.union([z.string().max(1024), z.null()]),
  source: z.union([z.string().max(4096), z.null()]),
});

const ClaimCounts = z.strictObject({ exposed: Count, notExposed: Count, undetermined: Count });

/**
 * Internet exposure as another tool reported it, only when the reader named
 * the run that imported it. It is not part of the result: nothing above rests
 * on it, and a verification says nothing about it.
 */
export const ViewExposure = z.strictObject({
  validation: z.literal(NOT_VALIDATED),
  runId: Sha256Hex,
  evidenceId: LocalId,
  evidenceSha256: Sha256Hex,
  source: ExposureSource,
  /** First those that the result names. */
  resources: z
    .array(
      z.strictObject({
        arn: Arn,
        inResult: z.boolean(),
        /** Null when no claim was supplied. */
        inSnapshot: z.union([z.boolean(), z.null()]),
        state: z.union([ExposureState, z.literal('not-supplied')]),
        /** Every claim by what it says, so that no state hides one: fresh, and older, undated or later than the analysis time. */
        current: ClaimCounts,
        notCurrent: ClaimCounts,
      }),
    )
    .max(L.maxExposure),
  omitted: Count,
  coverage: z.strictObject({ snapshotResources: Count, withClaim: Count, withoutClaim: Count }),
});

export const ResultView = z
  .strictObject({
    schema: z.literal(RESULT_VIEW_SCHEMA),
    subject: ViewSubject,
    outcome: ViewOutcome,
    scope: z.strictObject({ statement: Text, limitations: z.array(Text).max(48), authorization: z.literal('not-established') }),
    assumptions: z
      .array(
        z.strictObject({
          assumptionId: LocalId,
          /** The words of whoever declared it; null for an assumption of the model, which `usedFor` states. */
          statement: z.union([Text, z.null()]),
          usedFor: z.array(z.string().max(1024)).max(256),
          /** The analysed actor is assumed to hold the initial session. */
          initialPossession: z.boolean(),
        }),
      )
      .max(L.maxAssumptions),
    configuration: z.strictObject({
      semanticConfigDigest: Sha256Hex,
      ingestSemanticConfigDigest: Sha256Hex,
      analysisAsOf: Timestamp,
      profile: ProfileUse,
      freshness: z.strictObject({ policyVersion: z.string().max(64), defaultMaxAgeSeconds: Count, perClass: z.array(z.strictObject({ evidenceClass: EvidenceClass, maxAgeSeconds: Count })).max(32) }),
      consistencyWindowSeconds: Count,
      /** The declared domains of context keys: how many values, and the digest of the declaration. */
      domains: z.array(z.strictObject({ stepId: Step, key: z.string().max(1024), assumptionId: LocalId, absent: z.boolean(), empty: z.boolean(), values: Count, sha256: Sha256Hex })).max(4096),
      budgets: z.array(z.strictObject({ name: z.string().max(128), value: Count })).max(64),
      nonDefault: z.array(z.strictObject({ name: z.string().max(128), value: Count, default: Count })).max(96),
    }),
    transitions: z.array(ViewTransition).max(L.maxSteps),
    rules: ViewRules,
    coverage: z.strictObject({
      evidence: z.array(z.strictObject({ evidenceClass: EvidenceClass, status: tally(AcquisitionStatus), freshness: tally(z.union([Freshness, z.literal('not-applicable')])), completeness: tally(z.enum(['complete', 'incomplete', 'unknown', 'not-applicable'])) })).max(32),
      missing: z.array(z.strictObject({ evidenceClass: EvidenceClass, accountId: z.union([AccountId, z.null()]), region: z.union([z.string().max(64), z.null()]), selector: z.string().max(8192), status: AcquisitionStatus, completeness: z.enum(['complete', 'incomplete', 'unknown', 'not-applicable']) })).max(L.maxMissing),
      policySources: z.array(z.strictObject({ stepId: Step, policyClass: PolicyClass, applicability: z.enum(['applicable', 'not-applicable', 'unknown']), completeness: z.enum(['complete', 'incomplete', 'unknown', 'not-applicable']) })).max(L.maxSteps * 16),
      network: z.array(ViewNetwork).max(L.maxSteps),
    }),
    uncertainty: z.array(ViewUncertainty).max(UNCERTAINTY_LIMITS.maxEntries),
    conditional: z.union([ConditionalStatement, z.null()]),
    /** Left out when no import was named. */
    exposure: ViewExposure.optional(),
    provenance: z.strictObject({
      runId: Sha256Hex,
      runSemanticDigest: Sha256Hex,
      verificationRunId: Digest,
      ingestRunId: Sha256Hex,
      ingestRunSemanticDigest: Sha256Hex,
      inputs: z.array(z.strictObject({ role: z.string().max(64), sha256: Sha256Hex })).max(32),
      outputs: z.array(z.strictObject({ role: z.string().max(64), sha256: Sha256Hex })).max(32),
      versions: z.array(NameValue).max(64),
      /** The build that shows the result; a record counts only when it is of this build. */
      build: BuildIdentity,
    }),
    /** How many entries were left out of a list that may be shortened. */
    omitted: z.strictObject({ evidence: Count, rules: Count, uncertainty: Count }),
  })
  .superRefine((v, ctx) => {
    const issue = (message: string, path: string): void => {
      ctx.addIssue({ code: 'custom', message, path: [path] });
    };
    if ((v.conditional !== null) !== (v.outcome.exposed.label === 'CONDITIONAL' && v.subject.kind === 'request')) issue('a conditional request, and only one, has its statement', 'conditional');
    if ((v.omitted.evidence > 0 && v.coverage.missing.length < L.maxMissing) || (v.omitted.uncertainty > 0 && v.uncertainty.length < UNCERTAINTY_LIMITS.maxEntries)) issue('a list is shortened only at its bound', 'omitted');
    if (v.outcome.exposed.label === 'UNKNOWN' && v.outcome.exposed.blocker === null && !v.uncertainty.some((u) => u.bearing === 'blocks') && v.omitted.uncertainty === 0) issue('an unknown outcome has a reason', 'uncertainty');
  });

export type ResultView = z.infer<typeof ResultView>;
export type ViewOutcome = z.infer<typeof ViewOutcome>;
export type ViewTransition = z.infer<typeof ViewTransition>;
export type ViewUncertainty = z.infer<typeof ViewUncertainty>;
