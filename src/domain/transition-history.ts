// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Transition histories (M4a; FR15): an ordered list of supplied steps over one
 * variable environment, starting from one principal. A step is an operation
 * claim, a role assumption, the launch of an instance whose credentials the
 * next step uses, or the reading of an object. A history is checked for structure only: every
 * step bound to the one before it, the acting principal and session, and the
 * persistent constraints sessions carry. A consistent history is never a
 * statement that its steps are authorized, possible or executed. See
 * docs/phase-08/m4a/TRANSITION_HISTORY_MODEL.md.
 */
import { z } from 'zod';
import { LocalId, Sha256Hex } from './primitives.js';
import { IdentityId } from './snapshot.js';

export const TRANSITION_HISTORY_SCHEMA = 'stratovigil.transition-history/v0.1';
export const TRANSITION_HISTORY_CONTRACT_VERSION = '0.1.0';

export const TRANSITION_HISTORY_LIMITS = Object.freeze({
  maxSteps: 64,
  /** Session tags of one role assumption (STS AssumeRole: up to 50). */
  maxSessionTags: 50,
  maxTransitiveTagKeys: 50,
  maxLaunchResources: 16,
  /** Canonical size of one serialized history (claims included). */
  maxSerializedBytes: 8 * 1024 * 1024,
  maxIssues: 64,
});

const L = TRANSITION_HISTORY_LIMITS;

/** Who acts: an identity, with the session it acts in, or null for its own long-term credentials. */
export const HistoryActor = z.strictObject({ identityId: IdentityId, session: z.union([LocalId, z.null()]) });

/** A session tag key (STS: 1 to 128 characters). */
export const TagKey = z.string().regex(/^[\p{L}\p{Z}\p{N}_.:/=+\-@]{1,128}$/u, 'invalid tag key');

/** The session a history begins in, by the name its steps use for it. */
export const INITIAL_SESSION = 'initial-session';

export const OperationStep = z.strictObject({
  kind: z.literal('operation'),
  stepId: LocalId,
  actor: HistoryActor,
  /** An operation claim document, checked by its own checker. */
  claim: z.unknown(),
});

export const AssumeRoleStep = z.strictObject({
  kind: z.literal('assume-role'),
  stepId: LocalId,
  actor: HistoryActor,
  /** The role assumed, by its complete M1 identity id. */
  target: z.strictObject({ identityId: IdentityId }),
  /** RoleSessionName: 2 to 64 characters of `[\w+=,.@-]`. */
  sessionName: z.string().regex(/^[\w+=,.@-]{2,64}$/u, 'invalid role session name'),
  /** SourceIdentity: 2 to 256 characters of `[\w+=,.@-]`, not beginning with `aws:`; null when not passed. */
  sourceIdentity: z.union([z.string().regex(/^(?!aws:)[\w+=,.@-]{2,256}$/iu, 'invalid source identity'), z.null()]),
  /** Keys of the session tags passed. */
  sessionTags: z.array(TagKey).max(L.maxSessionTags),
  transitiveTagKeys: z.array(TagKey).max(L.maxTransitiveTagKeys),
  /** Whether session policies are passed. Their persistence into chained sessions is not documented. */
  sessionPolicy: z.boolean(),
});

/** The types of resource a launch of a history can have, by their names in an ARN. A launch template or a spot request may say more than the step does. */
const LAUNCH_TYPES = ['capacity-reservation', 'image', 'instance', 'key-pair', 'network-interface', 'placement-group', 'security-group', 'snapshot', 'subnet', 'volume'] as const;
/** The types AWS lists as required for `ec2:RunInstances` (service authorization reference). */
export const REQUIRED_LAUNCH_TYPES = Object.freeze(['image', 'instance', 'network-interface', 'security-group', 'subnet', 'volume'] as const);
const LaunchResource = z.string().max(2048).regex(new RegExp(`^arn:(?:aws|aws-us-gov):ec2:[a-z0-9-]{1,32}:(?:[0-9]{12})?:(?:${LAUNCH_TYPES.join('|')})/(?:[^/*?\\s]+|\\*)$`, 'u'), 'not a resource of a launch');
const partsOfArn = (arn: string): { readonly where: string; readonly account: string; readonly type: string } => {
  const [, partition = '', , region = '', account = '', resource = ''] = arn.split(':');
  return { where: `${partition}:${region}`, account, type: resource.split('/')[0] ?? '' };
};

/**
 * The launch of one instance of Amazon EC2 with the role of an instance
 * profile, after which whoever acts holds the credentials that the instance
 * has. The resources are supplied: nothing here works them out, and a launch
 * without one that AWS requires is refused. The launch gives no tags.
 */
export const LaunchInstanceStep = z
  .strictObject({
    kind: z.literal('launch-instance'),
    stepId: LocalId,
    actor: HistoryActor,
    /** The role that is passed, by its complete M1 identity id. */
    target: z.strictObject({ identityId: IdentityId }),
    /** The instance profile of the launch. That it holds the role is an assumption: no evidence says it. */
    instanceProfile: z.strictObject({ arn: z.string().max(2048).regex(/^arn:(?:aws|aws-us-gov):iam::[0-9]{12}:instance-profile\/(?:[!-~]*\/)?[\w+=,.@-]{1,128}$/u, 'invalid instance profile ARN'), assumptionId: LocalId }),
    /** Every resource the launch names or creates; what it creates ends in `/*`. */
    resources: z.array(LaunchResource).min(REQUIRED_LAUNCH_TYPES.length).max(L.maxLaunchResources),
  })
  .superRefine((s, ctx) => {
    const all = s.resources.map(partsOfArn);
    const refuse = (message: string): void => {
      ctx.addIssue({ code: 'custom', message, path: ['resources'] });
    };
    const missing = REQUIRED_LAUNCH_TYPES.filter((t) => !all.some((r) => r.type === t));
    if (missing.length > 0) refuse(`the launch has no ${missing.join(', ')}`);
    if (new Set(s.resources).size !== s.resources.length) refuse('a resource is named twice');
    if (all.filter((r) => r.type === 'instance').length > 1 || all.filter((r) => r.type === 'image').length > 1) refuse('one launch has one image and makes one kind of instance');
    if (new Set(all.map((r) => r.where)).size > 1 || s.instanceProfile.arn.split(':')[1] !== s.resources[0]?.split(':')[1]) refuse('the resources are of one region and partition');
    if (!s.resources.includes(`arn:${s.instanceProfile.arn.split(':')[1] ?? ''}:ec2:${s.resources[0]?.split(':')[3] ?? ''}:${s.instanceProfile.arn.split(':')[4] ?? ''}:instance/*`)) refuse('the instance is new, and of the account of its profile');
  });

/**
 * The name of the session of an instance that a step launches, in place of
 * the id that Amazon EC2 gives it later. Nothing that depends on this name is
 * ever decided.
 */
export const LAUNCHED_SESSION_NAME = 'i-00000000000000000';

/**
 * The reading of one object of Amazon S3. Nothing changes and the same caller
 * goes on. How the object is encrypted is an assumption: with a key of AWS
 * KMS the caller needs `kms:Decrypt` on that key too, which has a request of
 * its own.
 */
export const ReadObjectStep = z.strictObject({
  kind: z.literal('read-object'),
  stepId: LocalId,
  actor: HistoryActor,
  objectArn: z.string().max(2048).regex(/^arn:(?:aws|aws-us-gov|aws-cn):s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\/[^*?]+$/u, 'not one object of a bucket'),
  encryption: z.discriminatedUnion('state', [
    z.strictObject({ state: z.literal('without-kms'), assumptionId: LocalId }),
    z.strictObject({ state: z.literal('kms'), keyArn: z.string().regex(/^arn:(?:aws|aws-cn|aws-us-gov):kms:[a-z0-9-]{1,32}:[0-9]{12}:key\/[A-Za-z0-9-]{1,64}$/u, 'not one key'), assumptionId: LocalId }),
  ]),
});

/** An instance of Amazon EC2. */
const InstanceArn = z.string().regex(/^arn:(?:aws|aws-cn|aws-us-gov):ec2:[a-z0-9-]{1,32}:[0-9]{12}:instance\/i-[0-9a-f]{8,17}$/u, 'invalid instance ARN');

/**
 * A role session in which a history begins: whoever acts holds its
 * credentials already. What the session carries is declared, as no evidence
 * says it. Amazon EC2 names the sessions it gives to an instance after that
 * instance, and passes neither a source identity nor tags nor a policy.
 */
export const InitialSession = z
  .strictObject({
    origin: z.discriminatedUnion('kind', [z.strictObject({ kind: z.literal('assume-role') }), z.strictObject({ kind: z.literal('ec2-instance'), instanceArn: InstanceArn })]),
    sessionName: AssumeRoleStep.shape.sessionName,
    sourceIdentity: AssumeRoleStep.shape.sourceIdentity,
    transitiveTagKeys: z.array(TagKey).max(L.maxTransitiveTagKeys),
    sessionPolicy: z.boolean(),
  })
  .refine((s) => s.origin.kind !== 'ec2-instance' || (s.origin.instanceArn.endsWith(`/${s.sessionName}`) && s.sourceIdentity === null && s.transitiveTagKeys.length === 0 && !s.sessionPolicy), { error: 'the session of an instance has the id of the instance as its name and carries nothing else' });

export const TransitionHistory = z.strictObject({
  schema: z.literal(TRANSITION_HISTORY_SCHEMA),
  contractVersion: z.literal(TRANSITION_HISTORY_CONTRACT_VERSION),
  historyId: LocalId,
  /** The environment every step is checked in, and the overlay the first operation starts from. */
  pre: z.strictObject({ environmentDigest: Sha256Hex, overlayDigest: Sha256Hex }),
  /** Who acts at the start: a user with its long-term credentials, or a role in a session that is there already. */
  initial: z.strictObject({ identityId: IdentityId, session: InitialSession.optional() }),
  steps: z.array(z.unknown()).min(1).max(L.maxSteps),
});

export const TRANSITION_HISTORY_ISSUE_CODES = [
  'decode',
  'malformed',
  'bounds',
  'unsupported-version',
  /** The environment is not the claimed one, the M1 adapter output is not over its evidence state, or the history does not start at an overlay it names. */
  'pre-mismatch',
  /** The M1 adapter output, or the support of the environment, is missing or was not built or validated by its module (from checker 0.3.0). */
  'unvalidated-support',
  'duplicate-step',
  /** A step acts as another principal or session than the current one. */
  'actor-mismatch',
  /** An operation does not start from the post-state of the operation before it (or from the history's pre-state). */
  'binding-mismatch',
  /** The claim of an operation step is refused by its checker. */
  'claim-invalid',
  /** The role assumed or passed is not a role of the M1 adapter output, or the initial principal is not a user of it (a role when the history begins in a session). */
  'target-invalid',
] as const;

export const TransitionHistoryIssue = z.strictObject({
  code: z.enum(TRANSITION_HISTORY_ISSUE_CODES),
  pointer: z.string().max(512),
  message: z.string().max(1024),
  /** The issue code of the claim checker, for `claim-invalid`. */
  claimCode: z.union([z.string().max(64), z.null()]),
});

export type HistoryActor = z.infer<typeof HistoryActor>;
export type OperationStep = z.infer<typeof OperationStep>;
export type AssumeRoleStep = z.infer<typeof AssumeRoleStep>;
export type LaunchInstanceStep = z.infer<typeof LaunchInstanceStep>;
export type ReadObjectStep = z.infer<typeof ReadObjectStep>;
export type InitialSession = z.infer<typeof InitialSession>;
export type TransitionHistory = z.infer<typeof TransitionHistory>;
export type TransitionHistoryIssueCode = (typeof TRANSITION_HISTORY_ISSUE_CODES)[number];
export type TransitionHistoryIssue = z.infer<typeof TransitionHistoryIssue>;
