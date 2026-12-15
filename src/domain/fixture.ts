// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Synthetic fixture bundle (M1c input format, FR02/FR03).
 *
 * A neutral, offline format written for STRATOVIGIL. It does not reproduce
 * the schema of Prowler, Cartography or any AWS SDK response (NFR02). A bundle
 * lists observations: what was requested (`request`, `subject`), what the
 * transport reported (`transport`), when (`observedAt`, `collectedAt`), and,
 * only on success, what was returned (`content`). Policy documents are
 * separate raw files named by confined relative paths, so their exact bytes are
 * hashed and stored even when they are rejected.
 */
import { z } from 'zod';
import {
  AccountId,
  Arn,
  IamUniqueId,
  JsonScalar,
  LocalId,
  NameValue,
  OrgPolicyId,
  OrganizationId,
  OuId,
  Partition,
  Region,
  RootId,
  TimeOrUnknown,
} from './primitives.js';

export const FIXTURE_BUNDLE_SCHEMA = 'stratovigil.fixture-bundle/v0.1';

/** Relative file name inside the fixture directory; confinement is checked again at read time. */
export const FixtureFile = z.string().min(1).max(240);

export const SourceKind = z.enum(['synthetic-api', 'emulator', 'handwritten']);

export const SourceDeclaration = z.strictObject({
  sourceId: LocalId,
  sourceKind: SourceKind,
  tool: z.string().min(1).max(128),
  toolVersion: z.string().min(1).max(64),
  /** Operations the emulator is known not to implement faithfully (emulator gaps). */
  knownGaps: z.array(z.strictObject({ service: z.string().min(1).max(64), operation: z.string().min(1).max(128) })).max(1024),
});

export const PrincipalType = z.enum(['user', 'role']);

export const TargetRef = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('account'), accountId: AccountId }),
  z.strictObject({ kind: z.literal('org-root'), rootId: RootId }),
  z.strictObject({ kind: z.literal('organizational-unit'), ouId: OuId }),
  z.strictObject({
    kind: z.literal('principal'),
    principalType: PrincipalType,
    arn: Arn,
    /** Optional pinning to one incarnation; 'unknown' resolves by ARN only. */
    uniqueId: z.union([IamUniqueId, z.literal('unknown')]),
  }),
  z.strictObject({ kind: z.literal('resource'), resourceType: z.string().min(1).max(128), arn: Arn }),
]);

export const SlotClass = z.enum([
  'identity-inline',
  'identity-managed-attachment',
  'permissions-boundary',
  'trust-policy',
  'resource-policy',
  'scp-attachment',
  'rcp-attachment',
]);

/** Slot identity within its class: by name, by policy ARN, by Organizations id, or singleton. */
export const SlotKey = z.discriminatedUnion('by', [
  z.strictObject({ by: z.literal('name'), name: z.string().min(1).max(128) }),
  z.strictObject({ by: z.literal('policy-arn'), policyArn: Arn }),
  z.strictObject({ by: z.literal('org-policy-id'), policyId: OrgPolicyId }),
  z.strictObject({ by: z.literal('singleton') }),
]);

export const Subject = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('account'), accountId: AccountId }),
  z.strictObject({ kind: z.literal('organization'), organizationId: OrganizationId }),
  z.strictObject({ kind: z.literal('organizational-unit'), ouId: OuId }),
  z.strictObject({ kind: z.literal('account-membership'), accountId: AccountId }),
  z.strictObject({ kind: z.literal('principal'), principalType: PrincipalType, arn: Arn }),
  z.strictObject({ kind: z.literal('managed-policy'), arn: Arn }),
  z.strictObject({ kind: z.literal('org-policy'), policyId: OrgPolicyId }),
  z.strictObject({ kind: z.literal('policy-slot'), owner: TargetRef, slotClass: SlotClass, slotKey: SlotKey }),
  z.strictObject({ kind: z.literal('slot-listing'), owner: TargetRef, slotClass: SlotClass }),
  z.strictObject({ kind: z.literal('session'), sessionArn: Arn }),
  z.strictObject({ kind: z.literal('resource'), resourceType: z.string().min(1).max(128), arn: Arn }),
]);

const Unknown = z.literal('unknown');

export const AttributeInput = z.discriminatedUnion('state', [
  /** Present with a value; the value may be null, "" or another scalar, kept as given. */
  z.strictObject({ name: z.string().min(1).max(256), state: z.literal('present'), value: JsonScalar }),
  /** Present, but the value was not observed. */
  z.strictObject({ name: z.string().min(1).max(256), state: z.literal('present-unknown-value') }),
  /** Observed to be absent by the response itself. */
  z.strictObject({ name: z.string().min(1).max(256), state: z.literal('absent') }),
]);

export const ContentByKind = {
  account: z.strictObject({ displayName: z.union([z.string().max(256), z.null()]) }),
  organization: z.strictObject({
    managementAccountId: z.union([AccountId, Unknown]),
    rootId: z.union([RootId, Unknown]),
    /** Policy types of the root. `complete` says whether types not listed are known to be disabled. */
    policyTypes: z.strictObject({
      listing: z.enum(['complete', 'incomplete']),
      entries: z
        .array(
          z.strictObject({
            policyType: z.enum(['SERVICE_CONTROL_POLICY', 'RESOURCE_CONTROL_POLICY']),
            status: z.enum(['ENABLED', 'PENDING_ENABLE', 'PENDING_DISABLE']),
          }),
        )
        .max(16),
    }),
  }),
  'organizational-unit': z.strictObject({ parentId: z.union([RootId, OuId]), organizationId: OrganizationId }),
  'account-membership': z.discriminatedUnion('state', [
    z.strictObject({
      state: z.literal('member'),
      organizationId: OrganizationId,
      parentId: z.union([RootId, OuId, Unknown]),
    }),
    z.strictObject({ state: z.literal('not-member') }),
  ]),
  principal: z.strictObject({
    uniqueId: z.union([IamUniqueId, Unknown]),
    name: z.string().min(1).max(128),
    path: z.string().min(1).max(512),
  }),
  'managed-policy': z.strictObject({
    policyId: z.union([IamUniqueId, Unknown]),
    awsManaged: z.union([z.boolean(), Unknown]),
    defaultVersionId: z.union([z.string().regex(/^v[1-9][0-9]{0,4}$/), Unknown]),
    documentFile: z.union([FixtureFile, z.null()]),
  }),
  'org-policy': z.strictObject({
    policyType: z.enum(['SERVICE_CONTROL_POLICY', 'RESOURCE_CONTROL_POLICY']),
    /** Display name only: never used to identify a policy. */
    name: z.string().min(1).max(128),
    awsManaged: z.union([z.boolean(), Unknown]),
    documentFile: z.union([FixtureFile, z.null()]),
  }),
  /** Document-bearing slots name a file; attachment and boundary slots name the attached policy. */
  'policy-slot': z.strictObject({
    documentFile: z.union([FixtureFile, z.null()]),
    attachedPolicy: z.union([
      z.strictObject({ by: z.literal('policy-arn'), policyArn: Arn }),
      z.strictObject({ by: z.literal('org-policy-id'), policyId: OrgPolicyId }),
      z.null(),
    ]),
  }),
  'slot-listing': z.strictObject({
    pagination: z.strictObject({
      pagesFetched: z.number().int().min(0).max(100_000),
      truncated: z.union([z.boolean(), Unknown]),
    }),
    filters: z.array(NameValue).max(64),
    partialResults: z.union([z.boolean(), Unknown]),
    items: z.array(SlotKey).max(10_000),
  }),
  session: z.strictObject({ roleArn: Arn, sessionName: z.string().min(2).max(64) }),
  resource: z.strictObject({
    region: z.union([Region, z.null()]),
    attributes: z.array(AttributeInput).max(1024),
    networkAssociations: z.array(z.strictObject({ targetArn: Arn })).max(256),
  }),
} as const;

export const TransportOutcome = z.enum([
  'success',
  'access-denied',
  'not-found',
  'throttled',
  'error',
  'not-attempted',
]);

export const RequestIdentity = z.strictObject({
  service: z.string().regex(/^[a-z0-9-]{2,64}$/),
  operation: z.string().regex(/^[A-Za-z0-9]{2,128}$/),
  partition: Partition,
  accountId: z.union([AccountId, z.null()]),
  region: z.union([Region, z.null()]),
});

export const ObservationInput = z.strictObject({
  observationId: LocalId,
  sourceId: LocalId,
  request: RequestIdentity,
  subject: Subject,
  transport: z.strictObject({
    outcome: TransportOutcome,
    /** Provider error code as reported (e.g. AccessDenied, NoSuchEntity); data, not a decision. */
    code: z.union([z.string().regex(/^[A-Za-z0-9.]{1,128}$/), z.null()]),
  }),
  observedAt: TimeOrUnknown,
  collectedAt: TimeOrUnknown,
  /** Kind-specific content, required exactly when the outcome is success (checked by the normaliser). */
  content: z.unknown(),
});

export const FixtureBundle = z.strictObject({
  schema: z.literal(FIXTURE_BUNDLE_SCHEMA),
  bundleId: LocalId,
  origin: z.literal('synthetic'),
  description: z.string().max(4096),
  sources: z.array(SourceDeclaration).min(1).max(64),
  observations: z.array(ObservationInput).max(100_000),
});

export type SourceDeclaration = z.infer<typeof SourceDeclaration>;
export type TargetRef = z.infer<typeof TargetRef>;
export type SlotClass = z.infer<typeof SlotClass>;
export type SlotKey = z.infer<typeof SlotKey>;
export type Subject = z.infer<typeof Subject>;
export type ObservationInput = z.infer<typeof ObservationInput>;
export type FixtureBundle = z.infer<typeof FixtureBundle>;
export type TransportOutcome = z.infer<typeof TransportOutcome>;
export type AttributeInput = z.infer<typeof AttributeInput>;
export type ContentOf<K extends keyof typeof ContentByKind> = z.infer<(typeof ContentByKind)[K]>;
