// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Versioned evaluation contracts (M2b.1; FR12, FR13, FR16, MC1–MC3, P1–P8).
 *
 * Two kinds of result are kept apart on purpose:
 *
 * - an evaluator observation is what the pinned IAM evaluator answered for one
 *   concrete Strict call (Allowed, explicitly or implicitly denied), or why it
 *   gave no answer (invalid input, unsupported construct, evaluator error,
 *   operational failure). It is never a conclusion about the request;
 * - a request conclusion (ALLOW, DENY, UNKNOWN) is evidence-aware: it combines
 *   the observation with policy-source coverage, context justifications and
 *   the acceptance obligations. A structured ERROR is separate from the three
 *   conclusions and is never a decision.
 *
 * No path label, certification or universal statement is expressed here.
 * Schemas validate shape and bounds in both directions (caller to adapter and
 * adapter to caller); completeness is never accepted from a caller, it is
 * resolved from validated artefacts.
 */
import { z } from 'zod';
import { CanonicalRef, RawRef } from './refs.js';
import { AccountId, Arn, LocalId, Partition, Sha256Hex } from './primitives.js';

export const EVALUATION_CONTRACT_VERSION = '0.2.0';
export const REQUEST_SPEC_SCHEMA = 'stratovigil.request-spec/v0.1';
export const RESOLVED_REQUEST_SCHEMA = 'stratovigil.resolved-request/v0.2';
export const EVALUATOR_CALL_SCHEMA = 'stratovigil.evaluator-call/v0.1';
export const EVALUATOR_RUN_SCHEMA = 'stratovigil.evaluator-observation/v0.1';
export const REQUEST_CONCLUSION_SCHEMA = 'stratovigil.request-conclusion/v0.2';

/**
 * Deterministic bounds of the evaluation contracts. They are application
 * bounds, not AWS limits: a valid AWS input outside them is UNKNOWN or an
 * operational error, never "invalid AWS".
 */
/**
 * Policy name of the AWS managed RCPFullAWSAccess in an attribution when the
 * evaluator adds that policy itself at an RCP level of the call (it is never
 * part of the call). It is a filter pass, not a grant; the conclusion accepts
 * it only when the resolver verified the AWS managed RCP at every level (P4).
 */
export const EVALUATOR_MANAGED_RCP = 'aws-managed-rcp:RCPFullAWSAccess';

export const EVALUATION_LIMITS = Object.freeze({
  maxContextEntries: 256,
  maxContextValues: 64,
  maxContextValueLength: 2048,
  maxContextKeyLength: 256,
  maxPoliciesPerClass: 64,
  maxOrgLevels: 8,
  maxPoliciesPerLevel: 16,
  maxStatementsPerPolicy: 512,
  /** The size of the policy of a VPC endpoint that AWS allows. */
  maxEndpointPolicyLength: 20_480,
  maxPatternLength: 2048,
  maxWildcardsPerPattern: 64,
  maxConditionValues: 256,
  maxIssues: 64,
  maxAttributions: 256,
  maxIgnoredKeys: 256,
  maxBlockers: 256,
  maxMessageLength: 1024,
  /** Serialised evaluator call (UTF-8 bytes of the JSON sent to the worker). */
  maxCallBytes: 4 * 1024 * 1024,
  /** Serialised worker response (UTF-8 bytes of the JSON received from the worker). */
  maxResponseBytes: 1024 * 1024,
});

const Message = z.string().max(EVALUATION_LIMITS.maxMessageLength);
export const ContextKey = z
  .string()
  .min(1)
  .max(EVALUATION_LIMITS.maxContextKeyLength)
  .regex(/^[\x21-\x7e]+$/, 'context key must be printable ASCII without spaces');
const ContextScalar = z.string().max(EVALUATION_LIMITS.maxContextValueLength);
const IamAction = z.string().max(256).regex(/^[a-z0-9-]+:[A-Za-z0-9]+$/, 'expected service:Action');

/**
 * Policy classes the registry and the adapter know (MC1). `identity-group`
 * stands for the policies an IAM user inherits from its groups. The
 * M1 evidence model records no group membership: without group evidence the
 * class is never complete for a user (M4c). The evaluator has no such class:
 * the policies reach it as identity policies.
 */
export const PolicyClass = z.enum(['identity', 'identity-group', 'resource', 'trust', 'permissions-boundary', 'session', 'scp', 'rcp', 'vpc-endpoint']);

// ---------------------------------------------------------------------------
// Request context (MC2, MC3, FR13)

/** Value states of one context key, kept distinct (FR13); unknown never becomes absent. */
export const ContextValue = z.discriminatedUnion('state', [
  z.strictObject({
    state: z.literal('present'),
    value: z.union([ContextScalar, z.array(ContextScalar).max(EVALUATION_LIMITS.maxContextValues)]),
  }),
  z.strictObject({ state: z.literal('known-absent') }),
  z.strictObject({ state: z.literal('present-unknown-value') }),
  z.strictObject({ state: z.literal('unknown-presence') }),
]);

/** D determined, A attacker-controllable, V environmental, U unknown (default). */
export const ContextClassification = z.enum(['D', 'A', 'V', 'U']);

/** Justification of one context key (MC2): every value carries where it comes from. */
export const ContextJustification = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('evidence'), refs: z.array(z.string().min(1).max(4096)).min(1).max(64), rule: z.string().max(128) }),
  z.strictObject({ kind: z.literal('known-absent'), refs: z.array(z.string().min(1).max(4096)).min(1).max(64), rule: z.string().max(128) }),
  z.strictObject({ kind: z.literal('declared-assumption'), assumptionId: LocalId }),
  /** A choice the catalog permits for this request context (M2b-R3): `rule` names the catalog rule that admits it. */
  z.strictObject({ kind: z.literal('attacker-choice'), variable: LocalId, rule: z.string().min(1).max(128) }),
  z.strictObject({ kind: z.literal('transition-effect'), step: z.number().int().min(0).max(1024), effect: z.string().max(256) }),
  z.strictObject({
    kind: z.literal('environment'),
    variable: LocalId,
    scope: z.enum(['per-request', 'history-scoped', 'monotone']),
  }),
  z.strictObject({ kind: z.literal('blocker'), reason: Message }),
]);

/**
 * One key of a built request context. Rules (MC2/MC3):
 * - U is the default and always has a blocker justification;
 * - D needs evidence, known absence, a declared assumption or a modelled effect;
 * - A needs an attacker-choice justification, V an environment justification;
 * - only D or A keys with a concrete value or known absence reach Strict.
 */
export const ContextEntry = z
  .strictObject({
    key: ContextKey,
    value: ContextValue,
    classification: ContextClassification,
    justification: ContextJustification,
  })
  .superRefine((entry, ctx) => {
    const kind = entry.justification.kind;
    const allowed: Record<string, readonly string[]> = {
      D: ['evidence', 'known-absent', 'declared-assumption', 'transition-effect'],
      A: ['attacker-choice'],
      V: ['environment'],
      U: ['blocker'],
    };
    if (!(allowed[entry.classification] ?? []).includes(kind)) {
      ctx.addIssue({ code: 'custom', message: `classification ${entry.classification} cannot be justified by ${kind}`, path: ['justification'] });
    }
    if (kind === 'known-absent' && entry.value.state !== 'known-absent') {
      ctx.addIssue({ code: 'custom', message: 'a known-absent justification needs a known-absent value', path: ['value'] });
    }
    if (entry.classification === 'U' && (entry.value.state === 'present' || entry.value.state === 'known-absent')) {
      ctx.addIssue({ code: 'custom', message: 'an unknown key cannot carry a concrete value or a known absence', path: ['value'] });
    }
  });

export const RequestContext = z
  .strictObject({
    entries: z.array(ContextEntry).max(EVALUATION_LIMITS.maxContextEntries),
  })
  .superRefine((context, ctx) => {
    const seen = new Set<string>();
    for (const entry of context.entries) {
      const lower = entry.key.toLowerCase();
      if (seen.has(lower)) ctx.addIssue({ code: 'custom', message: `duplicate context key (case-insensitive): ${entry.key}` });
      seen.add(lower);
    }
  });

// ---------------------------------------------------------------------------
// Request specification (input to the resolver)

/** A context value a caller declares; it is recorded as an assumption, choice or environment, never as evidence. */
export const DeclaredContextEntry = z.strictObject({
  key: ContextKey,
  value: z.discriminatedUnion('state', [
    z.strictObject({ state: z.literal('present'), value: z.union([ContextScalar, z.array(ContextScalar).max(EVALUATION_LIMITS.maxContextValues)]) }),
    z.strictObject({ state: z.literal('known-absent') }),
  ]),
  justification: z.discriminatedUnion('kind', [
    z.strictObject({ kind: z.literal('declared-assumption'), assumptionId: LocalId }),
    z.strictObject({ kind: z.literal('attacker-choice'), variable: LocalId }),
    z.strictObject({ kind: z.literal('environment'), variable: LocalId, scope: z.enum(['per-request', 'history-scoped', 'monotone']) }),
  ]),
});

export const PolicyDocumentRef = z.strictObject({ raw: z.union([RawRef, z.null()]), canonical: CanonicalRef });

/**
 * One concrete request to resolve and evaluate. Session policies and the
 * network path are request-time facts that the M1 snapshot does not record;
 * they are explicit declarations (assumptions), and unknown is the default.
 */
export const RequestSpec = z.strictObject({
  schema: z.literal(REQUEST_SPEC_SCHEMA),
  requestId: LocalId,
  principalArn: Arn,
  action: IamAction,
  resourceArn: Arn,
  resourceAccountId: AccountId,
  sessionPolicy: z.discriminatedUnion('state', [
    z.strictObject({ state: z.literal('unknown') }),
    z.strictObject({ state: z.literal('none'), assumptionId: LocalId }),
    z.strictObject({ state: z.literal('declared'), assumptionId: LocalId, document: PolicyDocumentRef }),
  ]),
  network: z.discriminatedUnion('state', [
    z.strictObject({ state: z.literal('unknown') }),
    z.strictObject({ state: z.literal('not-via-vpc-endpoint'), assumptionId: LocalId }),
    /** Through one VPC endpoint, with the text of its policy: no evidence holds either. */
    z.strictObject({ state: z.literal('via-vpc-endpoint'), assumptionId: LocalId, endpointId: z.string().regex(/^vpce-[0-9a-z]{1,64}$/u), policy: z.string().min(1).max(EVALUATION_LIMITS.maxEndpointPolicyLength) }),
    /** From one subnet: whether it goes through a VPC endpoint is derived from the evidence. */
    z.strictObject({ state: z.literal('from-vpc-subnet'), assumptionId: LocalId, subnetArn: z.string().regex(/^arn:(?:aws|aws-cn|aws-us-gov):ec2:[a-z0-9-]{1,32}:[0-9]{12}:subnet\/subnet-[0-9a-z]{1,32}$/u) }),
    /** Made by Amazon S3 with the permissions of the caller, for a request that the caller made to it. */
    z.strictObject({ state: z.literal('by-amazon-s3'), assumptionId: LocalId }),
  ]),
  declaredContext: z.array(DeclaredContextEntry).max(EVALUATION_LIMITS.maxContextEntries),
  /**
   * For an object of Amazon S3: that the account that owns the bucket owns the
   * object, or also that the bucket has ACLs disabled (Object Ownership
   * "bucket owner enforced"). No evidence says it. Left out, it is unknown.
   */
  objectOwner: z.strictObject({ state: z.enum(['bucket-owner', 'bucket-owner-enforced']), assumptionId: LocalId }).optional(),
  /** For a key of AWS KMS: that it has no grants. No evidence says it. Left out, it is unknown. */
  keyGrants: z.strictObject({ state: z.literal('none'), assumptionId: LocalId }).optional(),
});

// ---------------------------------------------------------------------------
// Request facts, applicable policy set and source coverage (MC1, MC6)

export const PrincipalKind = z.enum(['iam-user', 'iam-role', 'role-session']);

export const RequestFacts = z.strictObject({
  partition: Partition,
  service: z.string().min(1).max(64),
  action: IamAction,
  principal: z.strictObject({
    kind: PrincipalKind,
    arn: Arn,
    accountId: AccountId,
    /** The role of a role session, or the role itself; null for users. */
    roleArn: z.union([Arn, z.null()]),
    /** Role path `/aws-service-role/` (service-linked role), from the ARN. */
    serviceLinked: z.boolean(),
  }),
  resource: z.strictObject({
    arn: Arn,
    accountId: AccountId,
    service: z.string().min(1).max(64),
    type: z.string().max(128),
    /** What the request declares of the owner of an object. */
    objectOwner: RequestSpec.shape.objectOwner,
    /** What the request declares of the grants of a key. */
    keyGrants: RequestSpec.shape.keyGrants,
  }),
  sameAccount: z.boolean(),
});

/** Where a resolved policy comes from; always a validated artefact or a recorded declaration. */
export const PolicySource = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('inline-slot'), slotId: z.string().max(8192), owner: z.string().max(4096) }),
  z.strictObject({
    kind: z.literal('managed-policy'),
    slotId: z.string().max(8192),
    policyIdentity: z.string().max(4096),
    policyArn: Arn,
    versionId: z.string().regex(/^v[1-9][0-9]{0,4}$/),
    awsManaged: z.boolean(),
  }),
  z.strictObject({ kind: z.literal('resource-slot'), slotId: z.string().max(8192), owner: z.string().max(4096) }),
  z.strictObject({
    kind: z.literal('org-policy'),
    slotId: z.string().max(8192),
    policyIdentity: z.string().max(4096),
    policyId: z.string().max(160),
    target: z.string().max(4096),
    awsManaged: z.boolean(),
  }),
  z.strictObject({ kind: z.literal('declared'), assumptionId: LocalId }),
  /** A policy of a group of the user, from the group evidence (M4c). `group` is the identity id of the group. */
  z.strictObject({ kind: z.literal('group-inline'), group: z.string().max(4096), policyName: z.string().min(1).max(128) }),
  z.strictObject({
    kind: z.literal('group-managed'),
    group: z.string().max(4096),
    policyArn: Arn,
    policyIdentity: z.string().max(4096),
    versionId: z.string().regex(/^v[1-9][0-9]{0,4}$/),
    awsManaged: z.union([z.boolean(), z.literal('unknown')]),
  }),
]);

/**
 * One raw document that supports a resolved policy, with the observation that
 * carried it (M2b-R4). `observationId` is null for a declared document.
 */
export const DocumentSource = z.strictObject({ observationId: z.union([LocalId, z.null()]), raw: RawRef });

export const PolicyEntry = z.strictObject({
  entryId: z.string().min(1).max(256),
  policyClass: PolicyClass,
  /** Organisation level (root first) for SCP and RCP entries; null otherwise. */
  level: z.union([z.strictObject({ index: z.number().int().min(0).max(EVALUATION_LIMITS.maxOrgLevels), target: z.string().max(4096) }), z.null()]),
  source: PolicySource,
  /**
   * The evaluated document: its canonical form, and its raw bytes when exactly
   * one raw document supports it; null when several raw documents with the
   * same canonical form support it (never one picked arbitrarily, M2b-R4).
   */
  document: PolicyDocumentRef,
  /** Every raw document, with its observation, that supports this policy (M2b-R4). */
  documentSources: z.array(DocumentSource).max(64),
  evidence: z.array(z.string().max(256)).max(256),
});

/** Coverage of one policy class for this request (MC6): applicability and completeness are both explicit. */
export const SourceCoverage = z.strictObject({
  policyClass: PolicyClass,
  /** From the registry: what the class can do for this request context. */
  capability: z.strictObject({ grant: z.boolean(), deny: z.boolean(), filter: z.boolean() }),
  applicability: z.enum(['applicable', 'not-applicable', 'unknown']),
  applicabilityReason: Message,
  /** `complete` only when every relevant slot, listing and document is current, known and resolved. */
  completeness: z.enum(['complete', 'incomplete', 'unknown', 'not-applicable']),
  reasons: z.array(Message).max(64),
  evidence: z.array(z.string().max(4096)).max(256),
});

const OrgLevel = z.strictObject({ index: z.number().int().min(0).max(EVALUATION_LIMITS.maxOrgLevels), target: z.string().max(4096) });

export const EvaluationBlocker = z.strictObject({ code: z.string().min(1).max(128), message: Message, evidence: z.array(z.string().max(4096)).max(64) });

/** Output of the resolver and context builder: everything the evaluation and the conclusion are bound to. */
export const ResolvedRequest = z.strictObject({
  schema: z.literal(RESOLVED_REQUEST_SCHEMA),
  requestId: LocalId,
  specDigest: Sha256Hex,
  snapshot: z.strictObject({ semanticConfigDigest: Sha256Hex, analysisAsOf: z.string(), schema: z.string() }),
  registry: z.strictObject({ version: z.string(), entryId: z.union([z.string(), z.null()]) }),
  facts: z.union([RequestFacts, z.null()]),
  policies: z.array(PolicyEntry).max(EVALUATION_LIMITS.maxPoliciesPerClass * 8),
  /** Organisation levels (root first) of applicable SCP and RCP classes, including levels without customer policies. */
  orgLevels: z.strictObject({ scp: z.array(OrgLevel).max(EVALUATION_LIMITS.maxOrgLevels), rcp: z.array(OrgLevel).max(EVALUATION_LIMITS.maxOrgLevels) }),
  coverage: z.array(SourceCoverage).max(16),
  context: RequestContext,
  blockers: z.array(EvaluationBlocker).max(EVALUATION_LIMITS.maxBlockers),
  /** Input defects (malformed or contradictory request, invalid policy evidence): an ERROR, never a decision. */
  inputErrors: z.array(EvaluationBlocker).max(EVALUATION_LIMITS.maxBlockers),
});

// ---------------------------------------------------------------------------
// Evaluator call and observation (port contract, both directions)

const EvaluatorPolicy = z.strictObject({ name: z.string().min(1).max(256), document: z.unknown() });
const EvaluatorLevel = z.strictObject({ level: z.string().min(1).max(256), policies: z.array(EvaluatorPolicy).max(EVALUATION_LIMITS.maxPoliciesPerLevel) });

/** What the adapter sends to the evaluator: concrete Strict input only; unknown keys are absent from `context`. */
export const EvaluatorCall = z.strictObject({
  schema: z.literal(EVALUATOR_CALL_SCHEMA),
  mode: z.literal('Strict'),
  request: z.strictObject({
    principal: z.string().min(1).max(2048),
    action: z.string().min(1).max(256),
    resource: z.string().min(1).max(2048),
    resourceAccount: z.string().min(1).max(64),
    context: z
      .array(z.strictObject({ key: ContextKey, value: z.union([ContextScalar, z.array(ContextScalar).max(EVALUATION_LIMITS.maxContextValues)]) }))
      .max(EVALUATION_LIMITS.maxContextEntries),
  }),
  policies: z.strictObject({
    identity: z.array(EvaluatorPolicy).max(EVALUATION_LIMITS.maxPoliciesPerClass),
    resource: z.union([z.strictObject({ policyClass: z.enum(['resource', 'trust']), policy: EvaluatorPolicy }), z.null()]),
    permissionsBoundary: z.array(EvaluatorPolicy).max(1),
    session: z.union([EvaluatorPolicy, z.null()]),
    scp: z.array(EvaluatorLevel).max(EVALUATION_LIMITS.maxOrgLevels),
    rcp: z.array(EvaluatorLevel).max(EVALUATION_LIMITS.maxOrgLevels),
    vpcEndpoint: z.array(EvaluatorPolicy).max(EVALUATION_LIMITS.maxPoliciesPerClass),
  }),
});

/** Decisive statement attribution as reported by the evaluator (C7); unverified until mapped to a policy entry. */
export const Attribution = z.strictObject({
  policyClass: PolicyClass,
  policyName: z.union([z.string().max(256), z.null()]),
  level: z.union([z.string().max(256), z.null()]),
  statementId: z.union([z.string().max(256), z.null()]),
  statementIndex: z.number().int().min(0).max(EVALUATION_LIMITS.maxStatementsPerPolicy),
});

export const ValidationIssue = z.strictObject({
  code: z.string().min(1).max(128),
  policyClass: z.union([PolicyClass, z.null()]),
  policyName: z.union([z.string().max(256), z.null()]),
  path: z.union([z.string().max(512), z.null()]),
  message: Message,
});

export const OperationalErrorCode = z.enum([
  'timeout',
  'worker-crash',
  'worker-exit',
  'resource-limit',
  'oversize-input',
  'oversize-response',
  'malformed-response',
  'evaluator-exception',
  'disposed',
]);

/** Raw evaluator outcome for one Strict call: never a request conclusion. */
export const EvaluatorObservation = z.discriminatedUnion('kind', [
  z.strictObject({
    kind: z.literal('evaluated'),
    decision: z.enum(['Allowed', 'ExplicitlyDenied', 'ImplicitlyDenied']),
    sameAccount: z.boolean(),
    ignoredContextKeys: z.array(z.string().max(EVALUATION_LIMITS.maxContextKeyLength)).max(EVALUATION_LIMITS.maxIgnoredKeys),
    grants: z.array(Attribution).max(EVALUATION_LIMITS.maxAttributions),
    explicitDenials: z.array(Attribution).max(EVALUATION_LIMITS.maxAttributions),
    implicitDenials: z.array(z.string().max(64)).max(16),
    /** Strict must report no residual condition; anything else is an uncertainty, not a decision. */
    residualConditions: z.boolean(),
    ignoredConditions: z.boolean(),
    ignoredRoleSessionName: z.boolean(),
  }),
  /** P5: the input violates the documented grammar (or the evaluator rejected it as invalid). */
  z.strictObject({ kind: z.literal('invalid-input'), issues: z.array(ValidationIssue).min(1).max(EVALUATION_LIMITS.maxIssues) }),
  /** P5: valid AWS input the adapter or evaluator does not model. */
  z.strictObject({ kind: z.literal('unsupported'), issues: z.array(ValidationIssue).min(1).max(EVALUATION_LIMITS.maxIssues) }),
  z.strictObject({ kind: z.literal('evaluator-error'), message: Message }),
  z.strictObject({ kind: z.literal('operational-error'), code: OperationalErrorCode, message: Message }),
]);

export const EvaluatorRun = z.strictObject({
  schema: z.literal(EVALUATOR_RUN_SCHEMA),
  evaluator: z.strictObject({ name: z.literal('@actsecurity/iam-simulate'), version: z.string().max(32) }),
  adapter: z.strictObject({ name: z.literal('stratovigil-iam-adapter'), version: z.string().max(32) }),
  mode: z.literal('Strict'),
  callDigest: z.union([Sha256Hex, z.null()]),
  observation: EvaluatorObservation,
});

// ---------------------------------------------------------------------------
// Evidence-aware request conclusion

export const ObligationId = z.enum(['P1', 'P2', 'P3', 'P4', 'P5', 'P6', 'P7', 'P8']);

export const ObligationRecord = z.strictObject({
  obligation: ObligationId,
  disposition: z.enum(['satisfied', 'not-applicable', 'blocks-conclusion', 'error']),
  detail: Message,
});

export const ConclusionProvenance = z.strictObject({
  requestId: LocalId,
  specDigest: Sha256Hex,
  resolvedDigest: Sha256Hex,
  semanticConfigDigest: Sha256Hex,
  catalogVersion: z.string().max(32),
  registryVersion: z.string().max(32),
  registryEntry: z.union([z.string().max(128), z.null()]),
  contractVersion: z.literal(EVALUATION_CONTRACT_VERSION),
  run: z.union([EvaluatorRun, z.null()]),
  policies: z.array(z.strictObject({ entryId: z.string().max(256), policyClass: PolicyClass, document: PolicyDocumentRef })).max(EVALUATION_LIMITS.maxPoliciesPerClass * 8),
});

export const ConclusionConditions = z.strictObject({
  /** True when the conclusion relies on at least one assumption or attacker choice. */
  conditional: z.boolean(),
  assumptions: z.array(z.strictObject({ assumptionId: LocalId, subject: z.string().min(1).max(256) })).max(EVALUATION_LIMITS.maxContextEntries + 2),
  attackerChoices: z.array(z.strictObject({ key: ContextKey, variable: LocalId, rule: z.string().min(1).max(128) })).max(EVALUATION_LIMITS.maxContextEntries),
});

export const ConclusionScope = z.strictObject({
  kind: z.literal('iam-authorization'),
  statement: Message,
  /** Action-specific limits and unmodelled sources of the registry entry; empty only without an entry. */
  limitations: z.array(Message).max(32),
});

export const RequestConclusion = z
  .strictObject({
    schema: z.literal(REQUEST_CONCLUSION_SCHEMA),
    result: z.discriminatedUnion('kind', [
      z.strictObject({
        kind: z.literal('conclusion'),
        conclusion: z.enum(['ALLOW', 'DENY', 'UNKNOWN']),
        /** Why a DENY holds; null unless the conclusion is DENY. */
        denyBasis: z.union([z.enum(['robust-explicit-deny', 'implicit-deny-complete-grant-sources', 'implicit-deny-complete-filter', 'implicit-deny-required-resource-grant']), z.null()]),
        /** Decisive statements verified against the resolved policy set. */
        decisive: z.array(Attribution).max(EVALUATION_LIMITS.maxAttributions),
      }),
      z.strictObject({
        kind: z.literal('error'),
        stage: z.enum(['input', 'policy-validation', 'evaluator', 'operational']),
        code: z.string().min(1).max(128),
        message: Message,
      }),
    ]),
    blockers: z.array(EvaluationBlocker).max(EVALUATION_LIMITS.maxBlockers),
    obligations: z.array(ObligationRecord).max(16),
    /**
     * What the conclusion is conditional on (M2b-R3): declared assumptions
     * and catalogued attacker choices it used. A conclusion with entries here
     * holds only under them; it is never an unconditional fact about AWS.
     */
    conditions: ConclusionConditions,
    /** What the conclusion is about (M2b-R4): IAM authorization of one request, not operational feasibility. */
    scope: ConclusionScope,
    provenance: ConclusionProvenance,
  })
  .superRefine((value, ctx) => {
    const r = value.result;
    if (r.kind !== 'conclusion') return;
    if (r.conclusion === 'ALLOW' && value.blockers.length > 0) ctx.addIssue({ code: 'custom', message: 'ALLOW cannot carry blockers' });
    if (r.conclusion === 'UNKNOWN' && value.blockers.length === 0) ctx.addIssue({ code: 'custom', message: 'UNKNOWN needs at least one blocker' });
    if (r.conclusion === 'DENY' && r.denyBasis === null) ctx.addIssue({ code: 'custom', message: 'DENY needs a basis' });
    if (r.conclusion !== 'DENY' && r.denyBasis !== null) ctx.addIssue({ code: 'custom', message: 'only DENY has a basis' });
    if (value.provenance.run === null && r.conclusion !== 'UNKNOWN') ctx.addIssue({ code: 'custom', message: 'a decision needs an evaluator run' });
    const c = value.conditions;
    if (c.conditional !== (c.assumptions.length + c.attackerChoices.length > 0)) ctx.addIssue({ code: 'custom', message: 'conditional must reflect the recorded assumptions and choices' });
  });

export type PolicyClass = z.infer<typeof PolicyClass>;
export type ContextValue = z.infer<typeof ContextValue>;
export type ContextClassification = z.infer<typeof ContextClassification>;
export type ContextJustification = z.infer<typeof ContextJustification>;
export type ContextEntry = z.infer<typeof ContextEntry>;
export type RequestContext = z.infer<typeof RequestContext>;
export type DeclaredContextEntry = z.infer<typeof DeclaredContextEntry>;
export type PolicyDocumentRef = z.infer<typeof PolicyDocumentRef>;
export type RequestSpec = z.infer<typeof RequestSpec>;
export type PrincipalKind = z.infer<typeof PrincipalKind>;
export type RequestFacts = z.infer<typeof RequestFacts>;
export type PolicySource = z.infer<typeof PolicySource>;
export type PolicyEntry = z.infer<typeof PolicyEntry>;
export type SourceCoverage = z.infer<typeof SourceCoverage>;
export type EvaluationBlocker = z.infer<typeof EvaluationBlocker>;
export type ResolvedRequest = z.infer<typeof ResolvedRequest>;
export type EvaluatorCall = z.infer<typeof EvaluatorCall>;
export type Attribution = z.infer<typeof Attribution>;
export type ValidationIssue = z.infer<typeof ValidationIssue>;
export type OperationalErrorCode = z.infer<typeof OperationalErrorCode>;
export type EvaluatorObservation = z.infer<typeof EvaluatorObservation>;
export type EvaluatorRun = z.infer<typeof EvaluatorRun>;
export type ObligationId = z.infer<typeof ObligationId>;
export type ObligationRecord = z.infer<typeof ObligationRecord>;
export type ConclusionProvenance = z.infer<typeof ConclusionProvenance>;
export type RequestConclusion = z.infer<typeof RequestConclusion>;
export type DocumentSource = z.infer<typeof DocumentSource>;
export type ConclusionConditions = z.infer<typeof ConclusionConditions>;
export type ConclusionScope = z.infer<typeof ConclusionScope>;
