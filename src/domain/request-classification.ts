// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The classification of one supplied request over every state its context may
 * be in (M4c; FR12, FR13, FR16–FR18, FR40, MC1, MC4, MC8a).
 *
 * The artefact holds what the engine concluded and everything needed to
 * rebuild it: the participating policies, the possible states of the keys
 * with the declarations they rest on, the regions, and one evaluator
 * decision for each cell (one region of each key). It is a claim. Only a
 * verification of it may be exposed as a result, and no status says that a
 * request is authorized in a real system.
 *
 * See docs/phase-08/m4c/REQUEST_CLASSIFICATION_MODEL.md.
 */
import { z } from 'zod';
import { ConditionRegionProof, PossibleStates } from './condition-region-proof.js';
import { EVALUATION_LIMITS, PolicyClass } from './evaluation.js';
import { LocalId, Sha256Hex } from './primitives.js';

export const REQUEST_CLASSIFICATION_SCHEMA = 'stratovigil.request-classification/v0.2';

export const REQUEST_CLASSIFICATION_LIMITS = Object.freeze({
  /** Cells of one request, and so evaluator calls. A caller may lower it, never raise it. */
  maxCells: 256,
  maxPolicies: 64,
  maxKeys: 64,
  maxDomains: 64,
  maxDomainValues: 64,
  maxReasons: 256,
  maxAssumptions: 512,
  maxSerializedBytes: 16 * 1024 * 1024,
});
const L = REQUEST_CLASSIFICATION_LIMITS;

const Text = z.string().max(EVALUATION_LIMITS.maxMessageLength);

/**
 * The values a key may take, declared by the caller under an assumption.
 * Allowed only for a key nothing else determines. The assumption is listed
 * with the result; nothing here establishes it.
 */
export const DeclaredKeyDomain = z
  .strictObject({
    key: z.string().min(1).max(EVALUATION_LIMITS.maxContextKeyLength).regex(/^[\x21-\x7e]+$/u),
    valued: z.enum(['single', 'multi']),
    absent: z.boolean(),
    /** Multivalued keys only: whether the key may be present without values. */
    empty: z.boolean(),
    values: z.array(z.string().max(EVALUATION_LIMITS.maxContextValueLength)).max(L.maxDomainValues),
    assumptionId: LocalId,
  })
  .refine((d) => d.valued === 'multi' || !d.empty, { error: 'only a multivalued key may be empty', path: ['empty'] })
  .refine((d) => d.absent || d.empty || d.values.length > 0, { error: 'the domain holds no state', path: ['values'] });

/** What keeps a conclusion from being drawn, or limits it: a code, what it is about, where it was found, and at which stage. */
export const ClassificationReason = z.strictObject({
  code: z.string().min(1).max(128),
  subject: Text,
  source: Text,
  stage: z.enum(['input', 'sources', 'context', 'regions', 'budget', 'evaluation', 'verification']),
});

export const ClassifiedPolicy = z.strictObject({
  entryId: z.string().min(1).max(256),
  policyClass: PolicyClass,
  /** Organisation level, root first; null for other classes. */
  level: z.union([z.number().int().min(0).max(EVALUATION_LIMITS.maxOrgLevels), z.null()]),
  /** Digest of the canonical document. */
  sha256: Sha256Hex,
});

/** A key of the cells: one the regions of the proof split. A key with one known state is not one. */
export const ClassifiedKey = z.strictObject({ key: z.string().min(1).max(1024), classification: z.enum(['A', 'V', 'U']), regions: z.number().int().min(1).max(1024) });

export const ClassificationCell = z.strictObject({
  /** The index of the region of every key, in the order of `keys`. */
  regions: z.array(z.number().int().min(0).max(1023)).max(L.maxKeys),
  decision: z.enum(['allow', 'deny', 'unknown']),
  /** Why a denial holds; null for the others. */
  basis: z.union([z.enum(['explicit-deny', 'complete-grant-sources', 'complete-filter', 'required-resource-grant']), z.null()]),
  /** The statements that decide, by policy and place. */
  decisive: z.array(z.strictObject({ policy: z.number().int().min(0).max(L.maxPolicies - 1), statement: z.number().int().min(0).max(EVALUATION_LIMITS.maxStatementsPerPolicy) })).max(EVALUATION_LIMITS.maxAttributions),
});

export const ClassificationStatus = z.enum(['allowed-in-every-region', 'denied-in-every-region', 'depends-on-context', 'unknown']);

export const RequestClassification = z
  .strictObject({
    schema: z.literal(REQUEST_CLASSIFICATION_SCHEMA),
    binding: z.strictObject({
      specDigest: Sha256Hex,
      /** RFC 8785 digest of the snapshot. */
      snapshotDigest: Sha256Hex,
      semanticConfigDigest: Sha256Hex,
      profileDigest: Sha256Hex,
      domainsDigest: Sha256Hex,
      /** RFC 8785 digest of the group evidence the policies of the user's groups were read from; null when none was supplied. */
      groupEvidenceDigest: z.union([Sha256Hex, z.null()]),
    }),
    versions: z.strictObject({
      classifier: z.string().max(32),
      resolver: z.string().max(32),
      contextBuilder: z.string().max(32),
      conclusionRules: z.string().max(32),
      catalog: z.string().max(32),
      registry: z.string().max(32),
      keyApplicability: z.string().max(32),
      evaluationContract: z.string().max(32),
      /** Name and version of the evaluator and of its adapter; null when it was not called. */
      evaluator: z.union([z.string().max(128), z.null()]),
    }),
    limits: z.strictObject({ maxCells: z.number().int().min(1).max(L.maxCells) }),
    policies: z.array(ClassifiedPolicy).max(L.maxPolicies),
    coverage: z.array(z.strictObject({ policyClass: PolicyClass, applicability: z.enum(['applicable', 'not-applicable', 'unknown']), completeness: z.enum(['complete', 'incomplete', 'unknown', 'not-applicable']) })).max(16),
    /** The keys with exactly one known state, and that state: they have one region. */
    fixed: z.array(z.strictObject({ key: z.string().min(1).max(1024), states: PossibleStates })).max(EVALUATION_LIMITS.maxContextEntries),
    regions: z.union([ConditionRegionProof, z.null()]),
    keys: z.array(ClassifiedKey).max(L.maxKeys),
    /** The number of cells, or null when the regions were not established. */
    cellCount: z.union([z.number().int().min(0).max(Number.MAX_SAFE_INTEGER), z.null()]),
    /** Every cell in lexicographic order, or none. */
    cells: z.array(ClassificationCell).max(L.maxCells),
    assumptions: z.array(z.strictObject({ assumptionId: LocalId, subject: Text })).max(L.maxAssumptions),
    engineStatus: ClassificationStatus,
    reasons: z.array(ClassificationReason).max(L.maxReasons),
    /** Never anything else: a modelled conclusion is not an authorization. */
    authorization: z.literal('not-established'),
  })
  .superRefine((c, ctx) => {
    if (c.engineStatus === 'unknown' && c.reasons.length === 0) ctx.addIssue({ code: 'custom', message: 'unknown needs a reason', path: ['reasons'] });
    if (c.engineStatus !== 'unknown' && (c.cells.length === 0 || c.cells.length !== c.cellCount)) ctx.addIssue({ code: 'custom', message: 'a conclusion needs every cell', path: ['cells'] });
    for (const [i, cell] of c.cells.entries()) {
      if (cell.regions.length !== c.keys.length) ctx.addIssue({ code: 'custom', message: 'a cell needs one region for each key', path: ['cells', i] });
      if ((cell.decision === 'deny') !== (cell.basis !== null)) ctx.addIssue({ code: 'custom', message: 'a denial, and only one, has a basis', path: ['cells', i] });
    }
  });

/** What a consumer may see: the engine's status only when it was verified, UNKNOWN otherwise. */
export const ExposedOutcome = z.enum(['VALIDATED', 'REJECTED', 'CONDITIONAL', 'UNKNOWN']);

export const CLASSIFICATION_VERIFICATION_SCHEMA = 'stratovigil.classification-verification/v0.2';

/**
 * What the verifier found for one classification. A record of a check, not a
 * permission to skip it: a consumer verifies again.
 */
export const ClassificationVerification = z
  .strictObject({
    schema: z.literal(CLASSIFICATION_VERIFICATION_SCHEMA),
    /** RFC 8785 digest of the classification that was verified. */
    classificationDigest: Sha256Hex,
    binding: RequestClassification.shape.binding,
    verifierVersion: z.string().max(32),
    engineStatus: ClassificationStatus,
    verificationStatus: z.enum(['VERIFIED', 'FAILED', 'INCONCLUSIVE']),
    outcome: ExposedOutcome,
    dependsOn: z.union([z.string().min(1).max(1024), z.null()]),
    evaluatorCalls: z.number().int().min(0).max(L.maxCells),
    checks: z.array(z.strictObject({ id: z.string().min(1).max(128), status: z.enum(['pass', 'fail', 'inconclusive']), detail: z.string().max(512) })).min(1).max(L.maxCells + 64),
    authorization: z.literal('not-established'),
  })
  .superRefine((r, ctx) => {
    if (r.outcome !== 'UNKNOWN' && r.verificationStatus !== 'VERIFIED') ctx.addIssue({ code: 'custom', message: 'only a verified classification has an outcome', path: ['outcome'] });
    if ((r.outcome === 'CONDITIONAL') !== (r.dependsOn !== null)) ctx.addIssue({ code: 'custom', message: 'a conditional outcome, and only one, names its key', path: ['dependsOn'] });
    const status = r.checks.some((c) => c.status === 'fail') ? 'FAILED' : r.checks.some((c) => c.status === 'inconclusive') ? 'INCONCLUSIVE' : 'VERIFIED';
    if (status !== r.verificationStatus) ctx.addIssue({ code: 'custom', message: 'the status is not that of the checks', path: ['verificationStatus'] });
  });
export type ClassificationVerification = z.infer<typeof ClassificationVerification>;

export type DeclaredKeyDomain = z.infer<typeof DeclaredKeyDomain>;
export type ClassificationReason = z.infer<typeof ClassificationReason>;
export type ClassifiedPolicy = z.infer<typeof ClassifiedPolicy>;
export type ClassifiedKey = z.infer<typeof ClassifiedKey>;
export type ClassificationCell = z.infer<typeof ClassificationCell>;
export type ClassificationStatus = z.infer<typeof ClassificationStatus>;
export type RequestClassification = z.infer<typeof RequestClassification>;
export type ExposedOutcome = z.infer<typeof ExposedOutcome>;
