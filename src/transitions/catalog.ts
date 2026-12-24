// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Transition catalog seed (M2b.1; FR11, FR37, 5.3).
 *
 * Declares the six FR37 families with their inputs, preconditions, required
 * evidence, request contexts and unsupported markers, and says what a step of
 * each does to the state or the principal of a supplied history. The effects
 * are applied elsewhere: here they are only named. A family or input marked
 * unsupported yields UNKNOWN with a blocker when it is relevant.
 *
 * Shared with the verifier (declared TCB). Defensive analysis only:
 * no family describes an operation to execute.
 */
import type { EvidenceClass } from '../domain/index.js';
import { LAUNCH_RESOURCES } from './registry.js';
import type { Citation } from './sources.js';

export const CATALOG_VERSION = '0.8.0';

export type FamilyStatus =
  /** The family's request contexts can be resolved and evaluated. */
  | 'request-context'
  /** Declared only: no request context; any use is UNKNOWN. */
  | 'unsupported';

export interface FamilyInput {
  readonly name: string;
  /** How the value is classified when it reaches the context builder (MC2). */
  readonly classification: 'D' | 'A' | 'V' | 'U';
  readonly note: string;
}

export interface TransitionFamily {
  readonly familyId: string;
  readonly version: string;
  readonly title: string;
  readonly status: FamilyStatus;
  readonly inputs: readonly FamilyInput[];
  readonly preconditions: readonly string[];
  readonly requiredEvidence: readonly EvidenceClass[];
  /** Registry entries whose request contexts the family needs. */
  readonly requestContexts: readonly { readonly registryEntry: string; readonly action: string; readonly resource: string }[];
  /** What a step of the family changes for the steps after it in a supplied history, if anything. */
  readonly effects: { readonly state: 'in-a-history' | 'none'; readonly what: string };
  readonly unsupported: readonly string[];
  readonly citations: readonly Citation[];
}

const PRINCIPAL_EVIDENCE: readonly EvidenceClass[] = [
  'principal',
  'identity-inline',
  'identity-managed-attachment',
  'managed-policy',
  'permissions-boundary',
  'slot-listing',
  'account-membership',
  'organization',
  'organizational-unit',
  'scp-attachment',
  'rcp-attachment',
  'org-policy',
];

export const CATALOG: readonly TransitionFamily[] = Object.freeze([
  {
    familyId: 'assume-role',
    version: '0.2.0',
    title: 'AssumeRole: a principal obtains a session of a role',
    status: 'request-context',
    inputs: [
      { name: 'caller principal ARN', classification: 'D', note: 'must resolve to a current identity in the snapshot' },
      { name: 'target role ARN', classification: 'D', note: 'must resolve to a current role with a known trust policy slot' },
      { name: 'role session name', classification: 'A', note: 'the RoleSessionName request parameter; A only through the attacker-choice rule assume-role/role-session-name and within its documented domain' },
      { name: 'session policy', classification: 'A', note: 'optional; declared with the request (none, a document, or unknown)' },
      { name: 'external id, source identity, session tags, MFA', classification: 'U', note: 'U unless declared; a source identity and session tags that the call passes each need a permission of their own' },
    ],
    preconditions: [
      'caller principal exists at the analysis time (current identity)',
      'target role exists at the analysis time (current identity)',
      'sts:AssumeRole on the target role ARN is authorised: trust policy, identity policies, boundary, session policy, SCPs, RCPs, endpoint policy',
    ],
    requiredEvidence: [...PRINCIPAL_EVIDENCE, 'trust-policy'],
    requestContexts: [{ registryEntry: 'sts-assume-role', action: 'sts:AssumeRole', resource: 'target role ARN' }],
    effects: { state: 'in-a-history', what: 'the session of the role is the next principal, with the source identity and the transitive tags that it keeps' },
    unsupported: ['role chaining limits and session duration', 'web identity and SAML federation'],
    citations: [
      { source: 'IAM-ROLEUSER', section: 'Granting a user permissions to switch roles' },
      { source: 'IAM-XA', section: 'Cross-account policy evaluation logic' },
    ],
  },
  {
    familyId: 'pass-role-run-instances',
    version: '0.4.0',
    title: 'iam:PassRole with ec2:RunInstances',
    status: 'request-context',
    inputs: [
      { name: 'caller principal ARN', classification: 'D', note: 'must resolve to a current identity' },
      { name: 'passed role ARN', classification: 'D', note: 'must resolve to a current role of the account of the caller' },
      { name: 'ARN of each resource of the launch', classification: 'D', note: 'supplied: the evidence does not hold it' },
    ],
    preconditions: ['caller and passed role exist at the analysis time', 'each call is authorised by the policies of the caller, its boundary, session policy, SCPs and endpoint policy', 'the trust policy of the passed role lets Amazon EC2 assume it'],
    requiredEvidence: [...PRINCIPAL_EVIDENCE, 'trust-policy'],
    requestContexts: [{ registryEntry: 'iam-pass-role', action: 'iam:PassRole', resource: 'passed role ARN' }, ...LAUNCH_RESOURCES.map((type) => ({ registryEntry: `ec2-launch-${type}`, action: 'ec2:RunInstances', resource: `${type} ARN` }))],
    effects: { state: 'in-a-history', what: 'the session of the instance is the next principal, and nothing of the caller goes with it' },
    unsupported: ['launch templates and Spot requests in a step of a path', 'ec2:CreateTags for the tags of a launch', 'resources that another account shares'],
    citations: [{ source: 'IAM-PASSROLE', section: 'Granting a user permissions to pass a role to an AWS service' }, { source: 'EC2-RUN', section: 'Launch instances (RunInstances)' }],
  },
  {
    familyId: 'instance-credentials',
    version: '0.3.0',
    title: 'Use of the instance profile credentials as a modelled identity state',
    status: 'unsupported',
    inputs: [],
    preconditions: [],
    requiredEvidence: ['resource', 'session'],
    requestContexts: [],
    effects: { state: 'none', what: 'the launch before it opens the session' },
    unsupported: ['no request and no step of its own: in a declared path, the step after a launch is made with the credentials of the instance'],
    citations: [{ source: 'IAM-EL', section: 'Policy evaluation logic' }],
  },
  {
    familyId: 's3-get-object',
    version: '0.4.0',
    title: 's3:GetObject on an object',
    status: 'request-context',
    inputs: [
      { name: 'caller principal ARN', classification: 'D', note: 'must resolve to a current identity' },
      { name: 'object ARN', classification: 'D', note: 'the bucket must resolve to a current resource' },
      { name: 'owner of the object', classification: 'A', note: 'needed for an authorisation: the account of the bucket, and whether the bucket has ACLs disabled' },
      { name: 'KMS key ARN', classification: 'A', note: 'the key that encrypts the object, or that none does' },
    ],
    preconditions: ['bucket exists at the analysis time', 's3:GetObject on the object ARN is authorised', 'kms:Decrypt on the key is authorised, when one encrypts the object'],
    requiredEvidence: [...PRINCIPAL_EVIDENCE, 'resource', 'resource-policy'],
    requestContexts: [{ registryEntry: 's3', action: 's3:GetObject', resource: 'object ARN' }, { registryEntry: 'kms-key', action: 'kms:Decrypt', resource: 'key ARN' }],
    effects: { state: 'none', what: 'a read changes neither a policy nor the principal' },
    unsupported: ['a bucket of another account', 'what an ACL grants', 'access points'],
    citations: [{ source: 'S3-ACL', section: 'ACL overview' }, { source: 'S3-BPA', section: 'Block Public Access' }, { source: 'S3-OBJECT-AUTH', section: 'How Amazon S3 authorizes a request for an object operation' }],
  },
  {
    familyId: 'iam-policy-modification',
    version: '0.3.0',
    title: 'Modification of a relevant IAM policy',
    status: 'request-context',
    inputs: [
      { name: 'caller principal ARN', classification: 'D', note: 'must resolve to a current identity' },
      { name: 'changed role or user ARN', classification: 'D', note: 'must resolve to a current identity of the account of the caller' },
    ],
    preconditions: ['caller and target exist at the analysis time', 'the call is authorised by the policies of the caller, its boundary, session policy, SCPs and endpoint policy'],
    requiredEvidence: PRINCIPAL_EVIDENCE,
    requestContexts: [{ registryEntry: 'iam-role-write', action: 'iam:PutRolePolicy', resource: 'changed role ARN' }, { registryEntry: 'iam-role-write', action: 'iam:DeleteRolePolicy', resource: 'changed role ARN' }, { registryEntry: 'iam-role-write', action: 'iam:AttachRolePolicy', resource: 'changed role ARN' }, { registryEntry: 'iam-role-write', action: 'iam:DetachRolePolicy', resource: 'changed role ARN' }, { registryEntry: 'iam-role-write', action: 'iam:PutRolePermissionsBoundary', resource: 'changed role ARN' }, { registryEntry: 'iam-user-write', action: 'iam:PutUserPolicy', resource: 'changed user ARN' }, { registryEntry: 'iam-user-write', action: 'iam:DeleteUserPolicy', resource: 'changed user ARN' }, { registryEntry: 'iam-user-write', action: 'iam:AttachUserPolicy', resource: 'changed user ARN' }, { registryEntry: 'iam-user-write', action: 'iam:DetachUserPolicy', resource: 'changed user ARN' }, { registryEntry: 'iam-user-write', action: 'iam:PutUserPermissionsBoundary', resource: 'changed user ARN' }],
    effects: { state: 'in-a-history', what: 'the write of the operation on the policies of the role or the user' },
    unsupported: ['managed policies and their versions, group policies and memberships', 'service-linked and reserved roles, which their service defines'],
    citations: [{ source: 'IAM-EL', section: 'Policy evaluation logic' }],
  },
  {
    familyId: 'boundary-removal',
    version: '0.3.0',
    title: 'Removal of a permissions boundary',
    status: 'request-context',
    inputs: [
      { name: 'caller principal ARN', classification: 'D', note: 'must resolve to a current identity' },
      { name: 'changed role or user ARN', classification: 'D', note: 'must resolve to a current identity of the account of the caller' },
    ],
    preconditions: ['caller and target exist at the analysis time', 'the call is authorised by the policies of the caller, its boundary, session policy, SCPs and endpoint policy'],
    requiredEvidence: PRINCIPAL_EVIDENCE,
    requestContexts: [{ registryEntry: 'iam-role-write', action: 'iam:DeleteRolePermissionsBoundary', resource: 'changed role ARN' }, { registryEntry: 'iam-user-write', action: 'iam:DeleteUserPermissionsBoundary', resource: 'changed user ARN' }],
    effects: { state: 'in-a-history', what: 'the write of the operation on the boundary of the role or the user' },
    unsupported: ['service-linked and reserved roles, which their service defines'],
    citations: [{ source: 'IAM-BND', section: 'Permissions boundaries' }],
  },
] satisfies readonly TransitionFamily[]);

export function familyById(familyId: string): TransitionFamily | null {
  return CATALOG.find((f) => f.familyId === familyId) ?? null;
}

/**
 * Attacker-choice rules (M2b-R3; MC2, MC3). A declared attacker choice for a
 * context key becomes A only when a rule here admits that key for the
 * request context and the declared value is in the rule's documented domain.
 * Any other declared choice stays U with a blocker: it is neither promoted to
 * A nor turned into an environmental variable V. The rules describe request
 * parameters the caller supplies; they do not explore choices (M4).
 */
export interface AttackerChoiceRule {
  readonly ruleId: string;
  readonly familyId: string;
  readonly registryEntry: string;
  /** Exact action (case-insensitive). */
  readonly action: string;
  /** Condition key (case-insensitive) whose value the request parameter sets. */
  readonly key: string;
  readonly parameter: string;
  /** Documented value domain: one string within the length bounds matching the pattern. */
  readonly domain: { readonly minLength: number; readonly maxLength: number; readonly pattern: string };
  readonly citations: readonly Citation[];
}

export const ATTACKER_CHOICE_RULES: readonly AttackerChoiceRule[] = Object.freeze([
  {
    ruleId: 'assume-role/role-session-name',
    familyId: 'assume-role',
    registryEntry: 'sts-assume-role',
    action: 'sts:AssumeRole',
    key: 'sts:RoleSessionName',
    parameter: 'RoleSessionName',
    domain: { minLength: 2, maxLength: 64, pattern: String.raw`^[\w+=,.@-]*$` },
    citations: [
      { source: 'STS-AR', section: String.raw`RoleSessionName: length 2 to 64, pattern [\w+=,.@-]*` },
      { source: 'SAR-STS', section: 'AssumeRole condition keys: sts:RoleSessionName' },
    ],
  },
] satisfies readonly AttackerChoiceRule[]);

/** The rule admitting an attacker choice of `key` in this request context, or null. */
export function attackerChoiceRule(key: string, registryEntry: string | null, action: string): AttackerChoiceRule | null {
  return ATTACKER_CHOICE_RULES.find((r) => r.registryEntry === registryEntry && r.action.toLowerCase() === action.toLowerCase() && r.key.toLowerCase() === key.toLowerCase()) ?? null;
}

/** Whether a declared value is one string in the rule's documented domain. */
export function inChoiceDomain(rule: AttackerChoiceRule, value: string | readonly string[]): boolean {
  if (typeof value !== 'string') return false;
  return value.length >= rule.domain.minLength && value.length <= rule.domain.maxLength && new RegExp(rule.domain.pattern, 'u').test(value);
}
