// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Versioned path-validation contracts (M3.1; MC1, MC4, MC8, FR11, FR36).
 *
 * Scope of v0.1: one candidate, one abstract AssumeRole transition with a
 * fixed concrete request, no free choice and no environmental domain. The
 * contracts keep apart:
 *
 * - the explicit state (PathState): abstract role-session descriptors with
 *   their validity window and role incarnation, never credentials or secrets;
 * - the transition record: the concrete request, the operation and state
 *   preconditions, and the abstract effect, distinct from the IAM decision;
 * - the evaluation record: the M2b request specification, resolution, call,
 *   evaluator run and request conclusion of that one request;
 * - certificates (witness, direct refutation) that the independent verifier
 *   re-checks, and the path result with the engine label;
 * - the verification record, produced only by `verify`, and the exposed
 *   label (MC8a), derived from the engine label and the verification status.
 *
 * CONDITIONAL is a reserved label: it is part of the vocabulary so that the
 * contract can grow (M4) but v0.1 rejects it. No certificate states guard
 * sufficiency. Nothing here is a statement that an AWS API call succeeds.
 */
import { z } from 'zod';
import type { JsonLimits } from '../foundation/index.js';
import { MAX_STORED_OBJECT_BYTES } from './input-bounds.js';
import { Attribution, EvaluatorCall, PolicyClass, RequestConclusion, RequestSpec, ResolvedRequest } from './evaluation.js';
import { CanonicalRef, RawRef } from './refs.js';
import { AccountId, Arn, IamUniqueId, LocalId, NameValue, Sha256Hex, Timestamp } from './primitives.js';

export const PATH_CONTRACT_VERSION = '0.1.0';
export const VALIDATION_SPEC_SCHEMA = 'stratovigil.validation-spec/v0.1';
export const PATH_STATE_SCHEMA = 'stratovigil.path-state/v0.1';
export const TRANSITION_RECORD_SCHEMA = 'stratovigil.transition-record/v0.1';
export const EVALUATION_RECORD_SCHEMA = 'stratovigil.evaluation-record/v0.1';
export const PATH_CERTIFICATE_SCHEMA = 'stratovigil.path-certificate/v0.1';
export const PATH_RESULT_SCHEMA = 'stratovigil.path-result/v0.1';
export const VERIFICATION_RECORD_SCHEMA = 'stratovigil.verification-record/v0.1';
export const VALIDATE_CONFIG_SCHEMA = 'stratovigil.validate-config/v0.1';
export const VERIFY_CONFIG_SCHEMA = 'stratovigil.verify-config/v0.1';

/** Application bounds of the path contracts (not AWS limits). */
export const PATH_LIMITS = Object.freeze({
  /** Validation specification file (bytes). */
  maxSpecBytes: 64 * 1024,
  /** Path result, certificate, state and record objects read by the verifier (bytes). */
  maxArtefactBytes: 8 * 1024 * 1024,
  maxParameters: 16,
  maxAssumptions: 32,
  maxSessions: 8,
  maxPreconditions: 32,
  maxBlockers: 64,
  maxChecks: 128,
  maxMessageLength: 1024,
  minDeadlineMs: 100,
  maxDeadlineMs: 120_000,
});

/** Bounded decoding of a validation specification file. */
export const SPEC_JSON_LIMITS: JsonLimits = Object.freeze({
  maxBytes: PATH_LIMITS.maxSpecBytes,
  maxDepth: 16,
  maxStringLength: 4_096,
  maxMembers: 64,
  maxElements: 1_000,
  maxNodes: 100_000,
  maxNumberLength: 32,
});

/**
 * Bounded decoding of a snapshot, and of what an ingest run is checked from.
 * The byte bound is the one of the store: a snapshot that could be stored can
 * be read by every later command.
 */
export const SNAPSHOT_JSON_LIMITS: JsonLimits = Object.freeze({
  maxBytes: MAX_STORED_OBJECT_BYTES,
  maxDepth: 64,
  maxStringLength: MAX_STORED_OBJECT_BYTES,
  maxMembers: 100_000,
  maxElements: 10_000_000,
  maxNodes: 50_000_000,
  maxNumberLength: 64,
});

/** Bounded decoding of path artefacts read back as untrusted input (TB8). */
export const ARTEFACT_JSON_LIMITS: JsonLimits = Object.freeze({
  maxBytes: PATH_LIMITS.maxArtefactBytes,
  maxDepth: 64,
  maxStringLength: 1024 * 1024,
  maxMembers: 10_000,
  maxElements: 100_000,
  maxNodes: 5_000_000,
  maxNumberLength: 64,
});

const Message = z.string().max(PATH_LIMITS.maxMessageLength);
const SessionName = z.string().regex(/^[\w+=,.@-]{2,64}$/, 'invalid role session name');

/** Abstract session attributes that v0.1 models: only their absence. */
const NoneOnly = z.literal('none');

// ---------------------------------------------------------------------------
// Validation specification (input of `validate`)

export const AssumptionDeclaration = z.strictObject({ assumptionId: LocalId, statement: z.string().min(1).max(2048) });

export const ValidationSpec = z
  .strictObject({
    schema: z.literal(VALIDATION_SPEC_SCHEMA),
    specId: LocalId,
    candidateId: LocalId,
    initialState: z.strictObject({
      session: z.strictObject({
        sessionArn: Arn,
        roleArn: Arn,
        roleUniqueId: IamUniqueId,
        sessionName: SessionName,
        issuedAt: Timestamp,
        expiresAt: Timestamp,
        sessionPolicy: NoneOnly,
        sessionTags: NoneOnly,
        sourceIdentity: NoneOnly,
        attributesAssumption: LocalId,
      }),
      possession: z.strictObject({ assumptionId: LocalId }),
    }),
    transition: z.strictObject({
      step: z.literal(1),
      family: z.literal('assume-role'),
      request: z.strictObject({
        action: z.literal('sts:AssumeRole'),
        roleArn: Arn,
        parameters: z.array(NameValue).max(PATH_LIMITS.maxParameters),
      }),
      network: z.discriminatedUnion('state', [
        z.strictObject({ state: z.literal('unknown') }),
        z.strictObject({ state: z.literal('not-via-vpc-endpoint'), assumptionId: LocalId }),
      ]),
    }),
    goal: z.strictObject({ kind: z.literal('role-session'), roleArn: Arn }),
    assumptions: z.array(AssumptionDeclaration).min(1).max(PATH_LIMITS.maxAssumptions),
    bounds: z.strictObject({
      maxSteps: z.literal(1),
      maxEvaluations: z.literal(1),
      evaluationDeadlineMs: z.number().int().min(PATH_LIMITS.minDeadlineMs).max(PATH_LIMITS.maxDeadlineMs),
    }),
  })
  .superRefine((spec, ctx) => {
    const declared = new Set<string>();
    for (const a of spec.assumptions) {
      if (declared.has(a.assumptionId)) ctx.addIssue({ code: 'custom', message: `assumption ${a.assumptionId} declared twice`, path: ['assumptions'] });
      declared.add(a.assumptionId);
    }
    const used = [spec.initialState.possession.assumptionId, spec.initialState.session.attributesAssumption];
    if (spec.transition.network.state === 'not-via-vpc-endpoint') used.push(spec.transition.network.assumptionId);
    for (const id of used) if (!declared.has(id)) ctx.addIssue({ code: 'custom', message: `assumption ${id} is used but not declared`, path: ['assumptions'] });
    const names = spec.transition.request.parameters.map((p) => p.name);
    if (new Set(names).size !== names.length) ctx.addIssue({ code: 'custom', message: 'request parameter repeated', path: ['transition', 'request', 'parameters'] });
  });

// ---------------------------------------------------------------------------
// Explicit state

/** Where a session descriptor comes from: a declared, evidence-checked initial capability or a modelled effect. */
export const SessionOrigin = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('declared-initial'),
    possessionAssumption: LocalId,
    attributesAssumption: LocalId,
    /** Observation ids of the session and role evidence it was checked against. */
    evidence: z.array(z.string().min(1).max(256)).min(1).max(64),
  }),
  z.strictObject({ kind: z.literal('transition-effect'), step: z.number().int().min(1).max(1), effect: z.string().min(1).max(128), fromSession: LocalId }),
]);

/** Abstract role session: an identity state, never a credential. */
export const SessionDescriptor = z.strictObject({
  sessionRef: LocalId,
  kind: z.literal('role-session'),
  principalArn: Arn,
  roleArn: Arn,
  accountId: AccountId,
  /** Snapshot identity of the role incarnation the session belongs to. */
  roleIdentity: z.string().min(1).max(4096),
  roleUniqueId: IamUniqueId,
  sessionName: SessionName,
  validity: z.strictObject({ issuedAt: Timestamp, expiresAt: Timestamp }),
  sessionPolicy: NoneOnly,
  sessionTags: NoneOnly,
  sourceIdentity: NoneOnly,
  /** Obtained by role chaining (a role session assuming a role). */
  chained: z.boolean(),
  origin: SessionOrigin,
});

export const PathState = z.strictObject({
  schema: z.literal(PATH_STATE_SCHEMA),
  stateId: LocalId,
  step: z.number().int().min(0).max(1),
  /** The base snapshot: never mutated; the state adds abstract facts on top of it. */
  snapshot: CanonicalRef,
  analysisAsOf: Timestamp,
  sessions: z.array(SessionDescriptor).min(1).max(PATH_LIMITS.maxSessions),
  /** Assumptions in force in this state (sorted, unique). */
  assumptions: z.array(LocalId).max(PATH_LIMITS.maxAssumptions),
});

// ---------------------------------------------------------------------------
// Transition and evaluation records

/** One precondition: operation (request validity), state (initial capability) or IAM decision, kept apart. */
export const PreconditionRecord = z.strictObject({
  preconditionId: z.string().min(1).max(128),
  kind: z.enum(['state', 'operation', 'iam-decision']),
  status: z.enum(['satisfied', 'not-satisfied', 'unknown']),
  detail: Message,
  evidence: z.array(z.string().min(1).max(4096)).max(64),
});

export const TransitionRecord = z.strictObject({
  schema: z.literal(TRANSITION_RECORD_SCHEMA),
  step: z.literal(1),
  family: z.literal('assume-role'),
  familyVersion: z.string().max(32),
  catalogVersion: z.string().max(32),
  actor: LocalId,
  fromState: Sha256Hex,
  request: z.strictObject({
    action: z.literal('sts:AssumeRole'),
    principalArn: Arn,
    resourceArn: Arn,
    resourceAccountId: AccountId,
    parameters: z.array(NameValue).max(PATH_LIMITS.maxParameters),
  }),
  preconditions: z.array(PreconditionRecord).max(PATH_LIMITS.maxPreconditions),
  effect: z.discriminatedUnion('state', [
    z.strictObject({ state: z.literal('applied'), effect: z.string().min(1).max(128), sessionRef: LocalId, toState: Sha256Hex }),
    z.strictObject({ state: z.literal('not-applied'), reason: Message }),
  ]),
});

/** The single IAM request of the transition, through the production M2b pipeline. */
export const EvaluationRecord = z.strictObject({
  schema: z.literal(EVALUATION_RECORD_SCHEMA),
  step: z.literal(1),
  requestSpec: RequestSpec,
  specDigest: Sha256Hex,
  resolved: ResolvedRequest,
  call: z.union([EvaluatorCall, z.null()]),
  callDigest: z.union([Sha256Hex, z.null()]),
  conclusion: RequestConclusion,
  counters: z.strictObject({ evaluatorCalls: z.number().int().min(0).max(1) }),
});

// ---------------------------------------------------------------------------
// Labels, certificates, results

/** MC1 labels; INPUT_ERROR is outside the four classes. CONDITIONAL is reserved (rejected in v0.1). */
export const EngineLabel = z.enum(['VALIDATED', 'CONDITIONAL', 'UNKNOWN', 'REJECTED', 'INPUT_ERROR']);
export const VerificationStatus = z.enum(['PENDING', 'VERIFIED', 'FAILED', 'INCONCLUSIVE']);

/** Exposed label (MC8a): what a report may show, given the engine label and the verification status. */
export const ExposedLabel = z.strictObject({
  label: EngineLabel,
  provisional: z.boolean(),
  blocker: z.union([z.enum(['verification-pending', 'verification-failed', 'verification-inconclusive']), z.null()]),
});

export const PathBlocker = z.strictObject({ code: z.string().min(1).max(128), message: Message, evidence: z.array(z.string().max(4096)).max(64) });

/** What a conclusion is conditional on: declared assumptions and the fixed values of request parameters. */
export const PathConditions = z.strictObject({
  assumptions: z.array(LocalId).max(PATH_LIMITS.maxAssumptions),
  fixedParameters: z.array(NameValue).max(PATH_LIMITS.maxParameters),
});

export const ComponentVersions = z.strictObject({
  product: z.string().max(64),
  pathContract: z.literal(PATH_CONTRACT_VERSION),
  evaluationContract: z.string().max(32),
  catalog: z.string().max(32),
  registry: z.string().max(32),
  keyApplicability: z.string().max(32),
  evaluator: z.strictObject({ name: z.string().max(64), version: z.string().max(32) }),
  adapter: z.strictObject({ name: z.string().max(64), version: z.string().max(32) }),
});

export const RefutationKind = z.enum(['robust-explicit-deny', 'required-resource-grant-absent', 'complete-filter', 'complete-grant-sources']);

const CertificateBase = {
  schema: z.literal(PATH_CERTIFICATE_SCHEMA),
  candidateId: LocalId,
  specId: LocalId,
  snapshot: CanonicalRef,
  initialState: CanonicalRef,
  transition: CanonicalRef,
  evaluation: CanonicalRef,
  conditions: PathConditions,
  scope: z.strictObject({ statement: Message, limitations: z.array(Message).max(32) }),
  versions: ComponentVersions,
};

export const PathCertificate = z.discriminatedUnion('kind', [
  z.strictObject({
    ...CertificateBase,
    kind: z.literal('witness'),
    finalState: CanonicalRef,
    goal: z.strictObject({ kind: z.literal('role-session'), roleArn: Arn, satisfiedBy: LocalId }),
    decisive: z.array(Attribution).min(1).max(256),
  }),
  z.strictObject({
    ...CertificateBase,
    kind: z.literal('direct-refutation'),
    refutation: z.strictObject({
      kind: RefutationKind,
      /** Verified decisive Deny statements (explicit Deny), or none (implicit denial). */
      decisive: z.array(Attribution).max(256),
      /** Classes whose complete coverage supports an implicit denial. */
      denyingClasses: z.array(PolicyClass).max(16),
    }),
  }),
]);

export const PathResult = z
  .strictObject({
    schema: z.literal(PATH_RESULT_SCHEMA),
    candidateId: LocalId,
    specId: LocalId,
    engineLabel: EngineLabel,
    /** The engine never claims verification: always PENDING here (MC4, MC8a). */
    verificationStatus: z.literal('PENDING'),
    exposed: ExposedLabel,
    blockers: z.array(PathBlocker).max(PATH_LIMITS.maxBlockers),
    certificate: z.union([CanonicalRef, z.null()]),
    records: z.strictObject({
      initialState: z.union([CanonicalRef, z.null()]),
      transition: z.union([CanonicalRef, z.null()]),
      evaluation: z.union([CanonicalRef, z.null()]),
      finalState: z.union([CanonicalRef, z.null()]),
    }),
    bindings: z.strictObject({
      /** Semantic digest of the ingest run (its run id hashes volatile metadata too). */
      ingestRunSemantic: Sha256Hex,
      snapshot: CanonicalRef,
      candidateRecords: CanonicalRef,
      candidate: z.union([CanonicalRef, z.null()]),
      spec: RawRef,
      ingestSemanticConfigDigest: Sha256Hex,
    }),
    conditions: PathConditions,
    scope: z.strictObject({ statement: Message, limitations: z.array(Message).max(32) }),
    counters: z.strictObject({
      steps: z.number().int().min(0).max(1),
      maxSteps: z.literal(1),
      evaluations: z.number().int().min(0).max(1),
      maxEvaluations: z.literal(1),
      /** No search exists in v0.1; any bound reached is a blocker, never a silent cut. */
      truncated: z.literal(false),
    }),
    versions: ComponentVersions,
  })
  .superRefine((r, ctx) => {
    if (r.engineLabel === 'CONDITIONAL') ctx.addIssue({ code: 'custom', message: 'CONDITIONAL is reserved and not produced by contract v0.1' });
    const certified = r.engineLabel === 'VALIDATED' || r.engineLabel === 'REJECTED';
    if (certified !== (r.certificate !== null)) ctx.addIssue({ code: 'custom', message: 'VALIDATED and REJECTED carry a certificate; other labels carry none' });
    if (!certified && r.blockers.length === 0) ctx.addIssue({ code: 'custom', message: 'UNKNOWN and INPUT_ERROR need at least one blocker' });
    if (certified && r.blockers.length > 0) ctx.addIssue({ code: 'custom', message: 'a certified label carries no blocker' });
    const expected = exposedLabelOf(r.engineLabel, r.verificationStatus);
    if (JSON.stringify(expected) !== JSON.stringify(r.exposed)) ctx.addIssue({ code: 'custom', message: 'exposed label does not follow MC8a' });
  });

export const BuildIdentity = z.strictObject({
  product: z.string().max(64),
  verifierVersion: z.string().max(32),
  /** SHA-256 of the lockfile the build was installed from. */
  lockfileSha256: Sha256Hex,
  /** Integrity string of the evaluator package in the lockfile. */
  evaluatorIntegrity: z.string().min(1).max(256),
  /** SHA-256 over the built verifier, transitions and adapter modules (names and bytes). */
  distributionSha256: Sha256Hex,
});

export const VerificationCheck = z.strictObject({
  checkId: z.string().min(1).max(128),
  status: z.enum(['pass', 'fail', 'inconclusive']),
  detail: Message,
});

export const VerificationRecord = z
  .strictObject({
    schema: z.literal(VERIFICATION_RECORD_SCHEMA),
    /** Semantic digest of the validate run. */
    validateRunSemantic: Sha256Hex,
    result: CanonicalRef,
    certificate: z.union([CanonicalRef, z.null()]),
    bindings: z.strictObject({
      ingestRunSemantic: Sha256Hex,
      snapshot: CanonicalRef,
      spec: RawRef,
      candidate: z.union([CanonicalRef, z.null()]),
      validateSemanticConfigDigest: Sha256Hex,
      ingestSemanticConfigDigest: Sha256Hex,
    }),
    components: ComponentVersions,
    build: BuildIdentity,
    engineLabel: EngineLabel,
    verificationStatus: z.enum(['VERIFIED', 'FAILED', 'INCONCLUSIVE']),
    exposed: ExposedLabel,
    checks: z.array(VerificationCheck).max(PATH_LIMITS.maxChecks),
    counters: z.strictObject({ evaluatorCalls: z.number().int().min(0).max(1) }),
  })
  .superRefine((v, ctx) => {
    const expected = exposedLabelOf(v.engineLabel, v.verificationStatus);
    if (JSON.stringify(expected) !== JSON.stringify(v.exposed)) ctx.addIssue({ code: 'custom', message: 'exposed label does not follow MC8a' });
    const anyFail = v.checks.some((c) => c.status === 'fail');
    const anyInconclusive = v.checks.some((c) => c.status === 'inconclusive');
    if (v.verificationStatus === 'VERIFIED' && (anyFail || anyInconclusive || v.checks.length === 0)) ctx.addIssue({ code: 'custom', message: 'VERIFIED needs passing checks only' });
    if (v.verificationStatus === 'FAILED' && !anyFail) ctx.addIssue({ code: 'custom', message: 'FAILED needs a failing check' });
  });

/**
 * The configuration object of a validate run (M3-R2): the parsed
 * specification, the verified ingest binding, the component versions and the
 * operative limits. Read by the verifier; the shape `validate` already stores.
 */
const Count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
export const ValidateConfiguration = z.strictObject({
  schema: z.literal(VALIDATE_CONFIG_SCHEMA),
  spec: ValidationSpec,
  ingestRunSemantic: Sha256Hex,
  ingestSemanticConfigDigest: Sha256Hex,
  versions: z.array(NameValue).max(64),
  limits: z.strictObject({
    maxSpecBytes: Count,
    maxArtefactBytes: Count,
    maxParameters: Count,
    maxAssumptions: Count,
    maxSessions: Count,
    maxPreconditions: Count,
    maxBlockers: Count,
    maxChecks: Count,
    maxMessageLength: Count,
    minDeadlineMs: Count,
    maxDeadlineMs: Count,
  }),
});

export type ValidationSpec = z.infer<typeof ValidationSpec>;
export type ValidateConfiguration = z.infer<typeof ValidateConfiguration>;
export type SessionDescriptor = z.infer<typeof SessionDescriptor>;
export type PathState = z.infer<typeof PathState>;
export type PreconditionRecord = z.infer<typeof PreconditionRecord>;
export type TransitionRecord = z.infer<typeof TransitionRecord>;
export type EvaluationRecord = z.infer<typeof EvaluationRecord>;
export type EngineLabel = z.infer<typeof EngineLabel>;
export type VerificationStatus = z.infer<typeof VerificationStatus>;
export type ExposedLabel = z.infer<typeof ExposedLabel>;
export type PathBlocker = z.infer<typeof PathBlocker>;
export type PathConditions = z.infer<typeof PathConditions>;
export type ComponentVersions = z.infer<typeof ComponentVersions>;
export type RefutationKind = z.infer<typeof RefutationKind>;
export type PathCertificate = z.infer<typeof PathCertificate>;
export type PathResult = z.infer<typeof PathResult>;
export type BuildIdentity = z.infer<typeof BuildIdentity>;
export type VerificationCheck = z.infer<typeof VerificationCheck>;
export type VerificationRecord = z.infer<typeof VerificationRecord>;

/**
 * MC8a exposure. REJECTED is exposed only when VERIFIED, otherwise UNKNOWN
 * with a verification blocker. VALIDATED is exposed as provisional unless
 * VERIFIED, and as UNKNOWN when verification FAILED: a failed verification is
 * never shown as a conclusion. UNKNOWN and INPUT_ERROR are exposed as they
 * are. CONDITIONAL (reserved) is treated like VALIDATED.
 */
export function exposedLabelOf(engineLabel: EngineLabel, status: VerificationStatus): ExposedLabel {
  const blockerOf = (s: VerificationStatus): ExposedLabel['blocker'] => (s === 'FAILED' ? 'verification-failed' : s === 'INCONCLUSIVE' ? 'verification-inconclusive' : 'verification-pending');
  switch (engineLabel) {
    case 'UNKNOWN':
    case 'INPUT_ERROR':
      return { label: engineLabel, provisional: false, blocker: null };
    case 'REJECTED':
      return status === 'VERIFIED' ? { label: 'REJECTED', provisional: false, blocker: null } : { label: 'UNKNOWN', provisional: false, blocker: blockerOf(status) };
    case 'VALIDATED':
    case 'CONDITIONAL':
      if (status === 'VERIFIED') return { label: engineLabel, provisional: false, blocker: null };
      if (status === 'FAILED') return { label: 'UNKNOWN', provisional: false, blocker: 'verification-failed' };
      return { label: engineLabel, provisional: true, blocker: null };
  }
}
