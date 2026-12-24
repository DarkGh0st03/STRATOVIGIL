// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The classification of a supplied history (M4c): one supplied request for
 * each step, on the state before that step, and what the positions say
 * together. A status is a claim of the engine until it is verified; none is
 * an authorization, and none says that a step was or could be performed.
 *
 * The state of a position is a projected snapshot. It is hypothetical: the
 * constructors below give its parts one form, so that the engine and the
 * verifier can compare states they build separately. They decide nothing.
 * See docs/phase-08/m4c/HISTORY_CLASSIFICATION_MODEL.md.
 */
import { z } from 'zod';
import { LocalId, Sha256Hex } from './primitives.js';
import { CanonicalRef } from './refs.js';
import { ClassificationReason, ExposedOutcome, REQUEST_CLASSIFICATION_LIMITS, RequestClassification } from './request-classification.js';
import { DocumentDisposition, type PolicySlot, type ScopedIdentity, type SlotDocument, type Snapshot } from './snapshot.js';

export const HISTORY_CLASSIFICATION_SCHEMA = 'stratovigil.history-classification/v0.2';
export const HISTORY_CLASSIFICATION_VERIFICATION_SCHEMA = 'stratovigil.history-classification-verification/v0.1';

export const HISTORY_CLASSIFICATION_LIMITS = Object.freeze({
  maxPositions: 64,
  /** Documents supplied for written policies. */
  maxDocuments: 64,
  /** Cells of all positions together. */
  maxCells: 4096,
  maxReasons: 64,
});
const L = HISTORY_CLASSIFICATION_LIMITS;

/**
 * The permissions a role assumption needs beside `sts:AssumeRole`, when it
 * passes a source identity or tags. Each has a request and a position of its
 * own, named after the step.
 */
export const STEP_PARTS = Object.freeze({ 'set-source-identity': 'sts:SetSourceIdentity', 'tag-session': 'sts:TagSession' } as const);
export type StepPart = keyof typeof STEP_PARTS;
export const partId = (stepId: string, part: StepPart): string => `${stepId}.${part}`;
/**
 * The place of `ec2:RunInstances` on one resource of a launch, by the number
 * of the resource in its step, from 1. The place of the step itself is that
 * of `iam:PassRole`.
 */
export const launchPartId = (stepId: string, n: number): string => `${stepId}.resource-${String(n)}`;
/** The place of `kms:Decrypt` for a step that reads an object which a key encrypts. */
export const decryptPartId = (stepId: string): string => `${stepId}.decrypt`;

/** The request supplied for one step, or for a part of it by the name of that part; it is never derived from the step. */
export const PositionRequest = z.strictObject({ stepId: LocalId, spec: z.unknown(), domains: z.array(z.unknown()).max(REQUEST_CLASSIFICATION_LIMITS.maxDomains) });

/** The document of a policy a step writes, in the form M1 gives a slot document. */
export const WrittenDocument = z.strictObject({ state: z.literal('document'), document: DocumentDisposition.options[0] });

export const HistoryPosition = z
  .strictObject({
    stepId: LocalId,
    kind: z.enum(['operation', 'assume-role', 'launch-instance', 'read-object', 'part']),
    /** The classification on the projected state; null when there was nothing to classify. */
    classification: z.union([RequestClassification, z.null()]),
    /** Why there is no classification. */
    reasons: z.array(ClassificationReason).max(L.maxReasons),
  })
  .refine((p) => (p.classification === null) === p.reasons.length > 0, { error: 'a position has a classification, or the reasons why it has none' });

export const HistoryStatus = z.enum(['allowed-at-every-position', 'denied-at-a-position', 'constraint-violated', 'depends-on-context', 'unknown']);

export const HistoryClassification = z
  .strictObject({
    schema: z.literal(HISTORY_CLASSIFICATION_SCHEMA),
    binding: z.strictObject({
      suppliedHistory: CanonicalRef,
      /** The record of the verification the classification rests on. */
      historyVerification: CanonicalRef,
      /** RFC 8785 digests of the base snapshot, of the requests and of the written documents. */
      snapshotDigest: Sha256Hex,
      requestsDigest: Sha256Hex,
      documentsDigest: Sha256Hex,
      /** RFC 8785 digest of the group evidence, about the base snapshot and used at every position; null when none was supplied. */
      groupEvidenceDigest: z.union([Sha256Hex, z.null()]),
      profileDigest: Sha256Hex,
    }),
    classifier: z.string().max(32),
    limits: z.strictObject({ maxCells: z.number().int().min(1).max(L.maxCells) }),
    /** One for each step of the history, in its order, each followed by its parts; none when the history has no checked structure to walk. */
    positions: z.array(HistoryPosition).max(L.maxPositions),
    /** The cells of all positions. */
    cells: z.number().int().min(0).max(L.maxCells),
    engineStatus: HistoryStatus,
    /** The step a denial, a violation or a dependence is about. */
    decidedBy: z.union([LocalId, z.null()]),
    reasons: z.array(ClassificationReason).max(L.maxReasons),
    authorization: z.literal('not-established'),
  })
  .superRefine((c, ctx) => {
    if (c.engineStatus === 'unknown' && c.reasons.length === 0) ctx.addIssue({ code: 'custom', message: 'unknown needs a reason', path: ['reasons'] });
    if (['unknown', 'allowed-at-every-position'].includes(c.engineStatus) !== (c.decidedBy === null)) ctx.addIssue({ code: 'custom', message: 'a denial, a violation or a dependence, and only one of them, names its step', path: ['decidedBy'] });
  });

/** What the verifier found for one history classification: a record of a check, not a permission to skip it. */
export const HistoryClassificationVerification = z
  .strictObject({
    schema: z.literal(HISTORY_CLASSIFICATION_VERIFICATION_SCHEMA),
    classificationDigest: Sha256Hex,
    verifierVersion: z.string().max(32),
    engineStatus: HistoryStatus,
    verificationStatus: z.enum(['VERIFIED', 'FAILED', 'INCONCLUSIVE']),
    outcome: ExposedOutcome,
    dependsOn: z.union([z.string().min(1).max(1024), z.null()]),
    checks: z.array(z.strictObject({ id: z.string().min(1).max(256), status: z.enum(['pass', 'fail', 'inconclusive']), detail: z.string().max(512) })).min(1).max(L.maxPositions + 32),
    /** The verification of every position, also of those the outcome does not need. */
    positions: z.array(z.strictObject({ stepId: LocalId, status: z.enum(['VERIFIED', 'FAILED', 'INCONCLUSIVE']), outcome: ExposedOutcome, detail: z.string().max(512) })).max(L.maxPositions),
    authorization: z.literal('not-established'),
  })
  .superRefine((r, ctx) => {
    if (r.outcome !== 'UNKNOWN' && r.verificationStatus !== 'VERIFIED') ctx.addIssue({ code: 'custom', message: 'only a verified classification has an outcome', path: ['outcome'] });
    if ((r.outcome === 'CONDITIONAL') !== (r.dependsOn !== null)) ctx.addIssue({ code: 'custom', message: 'a conditional outcome, and only one, names its key', path: ['dependsOn'] });
    const status = r.checks.some((c) => c.status === 'fail') ? 'FAILED' : r.checks.some((c) => c.status === 'inconclusive') ? 'INCONCLUSIVE' : 'VERIFIED';
    if (status !== r.verificationStatus) ctx.addIssue({ code: 'custom', message: 'the status is not that of the checks', path: ['verificationStatus'] });
  });

export type PositionRequest = z.infer<typeof PositionRequest>;
export type WrittenDocument = z.infer<typeof WrittenDocument>;
export type HistoryPosition = z.infer<typeof HistoryPosition>;
export type HistoryStatus = z.infer<typeof HistoryStatus>;
export type HistoryClassification = z.infer<typeof HistoryClassification>;
export type HistoryClassificationVerification = z.infer<typeof HistoryClassificationVerification>;

// The form of a projected state ---------------------------------------------------------

/** A slot a step wrote: `id` is the one of the observed slot it replaces, or that of its place. */
export function projectedSlot(p: { readonly id: string; readonly owner: string; readonly slotClass: PolicySlot['slotClass']; readonly slotKey: PolicySlot['slotKey']; readonly status: 'present' | 'present-content-unknown' | 'known-absent'; readonly content: SlotDocument; readonly writeSetId: string }): PolicySlot {
  return {
    slotId: p.id,
    owner: p.owner,
    ownerResolution: 'resolved',
    ownerExistence: 'current',
    slotClass: p.slotClass,
    slotKey: p.slotKey,
    status: p.status,
    reason: 'hypothetical: written by a supplied step',
    content: p.content,
    absenceJustification: null,
    observedAt: 'unknown',
    freshness: 'fresh',
    applicability: { state: 'current', reason: 'hypothetical' },
    evidence: [p.writeSetId],
  };
}

/** The session a role assumption of the history opens. */
export function projectedSession(p: { readonly role: ScopedIdentity; readonly roleArn: string; readonly sessionArn: string; readonly sessionName: string; readonly stepId: string }): { readonly identity: Snapshot['identities'][number]; readonly alias: Snapshot['aliases'][number]; readonly effective: Snapshot['effective'] } {
  const identityId = `hypothetical-session:${p.sessionArn}`;
  const value = (predicate: string, text: string): Snapshot['effective'][number] => ({ subject: identityId, predicate, value: { state: 'present', value: text }, basis: 'single', assertions: [`hypothetical:${p.stepId}`] });
  return {
    identity: { identityId, provider: 'aws', partition: p.role.partition, accountId: p.role.accountId, region: null, entityType: 'session', nativeId: p.sessionArn, arn: p.sessionArn, uniqueId: 'not-applicable', lifecycle: 'observed', existence: 'current', existenceReason: 'hypothetical: opened by a supplied step', evidence: [p.stepId] },
    alias: { alias: `${p.role.partition}:session:${p.sessionArn}`, resolution: 'resolved', identities: [identityId], identified: identityId, existence: 'current', current: identityId, evidence: [p.stepId], note: 'hypothetical' },
    effective: [value('sts.roleArn', p.roleArn), value('sts.sessionName', p.sessionName)],
  };
}
