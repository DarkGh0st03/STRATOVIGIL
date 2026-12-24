// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Internet exposure of resources as another tool reported it. It is imported
 * with its source and its time and is never checked: STRATOVIGIL has no
 * reachability analysis and contacts nothing. No engine, verifier or graph
 * reads it, so no outcome depends on it. See
 * docs/phase-08/network/IMPORTED_EXPOSURE_MODEL.md.
 */
import { z } from 'zod';
import type { JsonLimits } from '../foundation/index.js';
import { DeclaredConfinement } from './analysis-run.js';
import { Arn, LocalId, NameValue, Sha256Hex, TimeOrUnknown, Timestamp } from './primitives.js';
import { CanonicalRef, RawRef } from './refs.js';
import { RunExecution } from './run-execution.js';
import { Freshness } from './snapshot.js';

export const EXPOSURE_EVIDENCE_SCHEMA = 'stratovigil.exposure-evidence/v0.1';
export const EXPOSURE_RECORD_SCHEMA = 'stratovigil.exposure-record/v0.1';
export const EXPOSURE_RUN_SCHEMA = 'stratovigil.exposure-run/v0.1';

export const EXPOSURE_LIMITS = Object.freeze({
  maxClaims: 10_000,
  /** Resources of the snapshot without a claim that a record lists; the others are counted. */
  maxListed: 256,
});
export const EXPOSURE_JSON_LIMITS: JsonLimits = Object.freeze({ maxBytes: 8 * 1024 * 1024, maxDepth: 8, maxStringLength: 4_096, maxMembers: 16, maxElements: 10_000, maxNodes: 200_000, maxNumberLength: 32 });

/** The only thing STRATOVIGIL says about the truth of a claim. */
export const NOT_VALIDATED = 'not-validated-by-stratovigil';

/** What a source calls itself may not be the name of the product: a report would read as if it spoke for itself. */
const foreign = (name: string): boolean => !/strato[^a-z0-9]*vigil/iu.test(name);
const FOREIGN = 'a name other than the one of the product';
/** A name or a version: letters, digits and few marks, so that it holds no address with a path and no markup. */
const Label = (max: number) => z.string().max(max).regex(/^[A-Za-z0-9][A-Za-z0-9 ._+-]*$/u).refine(foreign, FOREIGN);

/** What the source says of itself. STRATOVIGIL does none of it. */
export const ExposureSource = z.strictObject({
  tool: Label(64),
  toolVersion: Label(64),
  method: z.enum(['configuration-analysis', 'active-probe', 'manual', 'unknown']),
});

/** One resource by its exact ARN: a pattern would be a claim about resources that nobody listed. */
const ResourceArn = Arn.refine((arn) => !/[*?]/u.test(arn), 'an exact ARN, without a pattern');

export const ExposureClaimValue = z.enum(['exposed', 'not-exposed', 'undetermined']);

/** The file a caller supplies. It has no address, port or free text: an unknown member is refused. */
export const ExposureEvidence = z.strictObject({
  schema: z.literal(EXPOSURE_EVIDENCE_SCHEMA),
  evidenceId: LocalId.refine(foreign, FOREIGN),
  origin: z.literal('synthetic'),
  source: ExposureSource,
  claims: z
    .array(z.strictObject({ claimId: LocalId, resourceArn: ResourceArn, claim: ExposureClaimValue, observedAt: TimeOrUnknown }))
    .max(EXPOSURE_LIMITS.maxClaims)
    .refine((claims) => new Set(claims.map((c) => c.claimId)).size === claims.length, 'a claim id is used once'),
});

/** What the claims about one resource say together. None of them is a finding of STRATOVIGIL. */
export const ExposureState = z.enum(['reported-exposed', 'reported-not-exposed', 'conflicting', 'unknown']);

const Count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);

export const ExposureRecord = z.strictObject({
  schema: z.literal(EXPOSURE_RECORD_SCHEMA),
  validation: z.literal(NOT_VALIDATED),
  evidenceId: LocalId,
  source: ExposureSource,
  snapshot: CanonicalRef,
  analysisAsOf: Timestamp,
  /** In the order of the ARNs; the claims in the order of their ids. */
  resources: z
    .array(
      z.strictObject({
        resourceArn: Arn,
        /** The snapshot has what the ARN names, a resource or an IAM entity, and no evidence says that it is gone. */
        inSnapshot: z.boolean(),
        state: ExposureState,
        claims: z.array(z.strictObject({ claimId: LocalId, claim: ExposureClaimValue, observedAt: TimeOrUnknown, freshness: Freshness })).min(1),
      }),
    )
    .max(EXPOSURE_LIMITS.maxClaims),
  /** Over the resources of the snapshot. One without a claim is not reported as unexposed: nothing was said about it. */
  coverage: z.strictObject({ snapshotResources: Count, withClaim: Count, withoutClaim: Count, listed: z.array(Arn).max(EXPOSURE_LIMITS.maxListed) }),
});

/** The run that imported it: bound to one ingest run, with the bytes that were given and the record made from them. */
export const ExposureRunManifest = z.strictObject({
  schema: z.literal(EXPOSURE_RUN_SCHEMA),
  semantic: z.strictObject({
    command: z.literal('import-exposure'),
    inputs: z.tuple([z.strictObject({ role: z.literal('exposure-evidence'), ref: RawRef }), z.strictObject({ role: z.literal('snapshot'), ref: CanonicalRef })]),
    dependsOn: z.tuple([z.strictObject({ role: z.literal('ingest-run'), semanticDigest: Sha256Hex })]),
    /** That of the ingest run: the analysis time and the ages that count as fresh. */
    configuration: CanonicalRef,
    semanticConfigDigest: Sha256Hex,
    versions: z.array(NameValue).max(64),
    outputs: z.tuple([z.strictObject({ role: z.literal('exposure-record'), ref: CanonicalRef })]),
    /** Never an outcome about a path, a request or a resource. */
    outcome: z.literal('recorded-not-validated'),
  }),
  semanticDigest: Sha256Hex,
  execution: RunExecution.extend({ declaredConfinement: DeclaredConfinement }),
  provenance: z.strictObject({ dependsOnRuns: z.tuple([z.strictObject({ role: z.literal('ingest-run'), runId: Sha256Hex })]) }),
});

export type ExposureEvidence = z.infer<typeof ExposureEvidence>;
export type ExposureRecord = z.infer<typeof ExposureRecord>;
export type ExposureState = z.infer<typeof ExposureState>;
export type ExposureRunManifest = z.infer<typeof ExposureRunManifest>;
