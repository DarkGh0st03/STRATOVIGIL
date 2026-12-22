// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Operation catalog (M4a; FR14, FR37, MC6).
 *
 * For a closed list of IAM operations, the documented effect of a successful
 * call on one M1 policy slot of an identified owner. The catalog is data: it
 * describes, it does not decide. It is read to check a supplied state change
 * against the documented effect; it never proposes, orders or searches
 * operations, and nothing here is executed.
 *
 * What the pages document, and only that:
 *
 * - put of an inline policy, of a boundary: "adds or updates": the slot is
 *   present with the written content, whatever it held before;
 * - attach of a managed policy: the attachment slot is present;
 * - delete, detach, boundary removal: the slot is absent.
 *
 * What they do not document stays outside the effect and is listed as an
 * undischarged precondition of every result: that the call is authorized,
 * that it succeeds (modifiable target, quotas, an attachable policy), what it
 * does when the slot already holds the post-state, and when the change is
 * visible (IAM is eventually consistent). Any operation not listed here is
 * unsupported; the engine reads that as UNKNOWN with a blocker.
 *
 * Shared with the future verifier (declared TCB). Defensive analysis only.
 */
import type { SlotClass, SlotKey } from '../domain/index.js';

export const OPERATION_CATALOG_VERSION = '0.1.0';

/** IAM API and STS pages read on 2026-12-22 for the operation catalog. */
export const OPERATION_SOURCES = Object.freeze({
  'IAM-API-PRP': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutRolePolicy.html',
  'IAM-API-DRP': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteRolePolicy.html',
  'IAM-API-ARP': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachRolePolicy.html',
  'IAM-API-DTRP': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_DetachRolePolicy.html',
  'IAM-API-PRPB': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutRolePermissionsBoundary.html',
  'IAM-API-DRPB': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteRolePermissionsBoundary.html',
  'IAM-API-PUP': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutUserPolicy.html',
  'IAM-API-DUP': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUserPolicy.html',
  'IAM-API-AUP': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachUserPolicy.html',
  'IAM-API-DTUP': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_DetachUserPolicy.html',
  'IAM-API-PUPB': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutUserPermissionsBoundary.html',
  'IAM-API-DUPB': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUserPermissionsBoundary.html',
  'IAM-API-AUG': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_AddUserToGroup.html',
  'IAM-API-RUG': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_RemoveUserFromGroup.html',
  'IAM-API-PGP': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_PutGroupPolicy.html',
  'IAM-API-AGP': 'https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachGroupPolicy.html',
  'STS-AR': 'https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html',
  'IAM-SI': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html',
  'IAM-GROUPS': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_groups.html',
  'IAM-EC': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_general.html#troubleshoot_general_eventual-consistency',
  'IAM-EL': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html',
} as const);

export type OperationSource = keyof typeof OPERATION_SOURCES;
export const OPERATION_SOURCES_READ = '2026-12-22';

export type OperationFamily = 'iam-policy-modification' | 'boundary-removal';
export type OperationTarget = 'role' | 'user';
export type ParameterDomain = 'iam-name' | 'policy-arn';

/** Preconditions no result discharges: they are listed, never decided. */
export type UndischargedPrecondition =
  /** The call is authorized (needs the evaluator). */
  | 'authorization'
  /** The call succeeds: modifiable target, quotas, an existing and attachable policy. */
  | 'call-succeeds'
  /** The slot may already hold the post-state; the pages do not say whether the call then fails. */
  | 'prior-state-undocumented'
  /** Later requests see the change (eventual consistency). */
  | 'visibility';

export interface OperationEntry {
  readonly operation: string;
  readonly family: OperationFamily;
  readonly target: OperationTarget;
  readonly slotClass: Extract<SlotClass, 'identity-inline' | 'identity-managed-attachment' | 'permissions-boundary'>;
  /** The parameter that names the slot, or null for the singleton position. */
  readonly slotParameter: { readonly name: string; readonly domain: ParameterDomain; readonly key: 'name' | 'policy-arn' } | null;
  readonly effect: 'set' | 'remove';
  /** For `set`: the parameter whose value is written, and whether it must equal the slot parameter or the boundary ARN. */
  readonly value: { readonly parameter: string; readonly equalsParameter: string | null } | null;
  /** Prior content of the slot for which the pages document the call: any content, or only the opposite of the post-state. */
  readonly documentedPrior: 'any' | 'opposite';
  readonly sources: readonly OperationSource[];
}

const POLICY_NAME = { name: 'PolicyName', domain: 'iam-name', key: 'name' } as const;
const POLICY_ARN = { name: 'PolicyArn', domain: 'policy-arn', key: 'policy-arn' } as const;

export const OPERATION_CATALOG: readonly OperationEntry[] = Object.freeze([
  { operation: 'iam:PutRolePolicy', family: 'iam-policy-modification', target: 'role', slotClass: 'identity-inline', slotParameter: POLICY_NAME, effect: 'set', value: { parameter: 'PolicyDocument', equalsParameter: null }, documentedPrior: 'any', sources: ['IAM-API-PRP'] },
  { operation: 'iam:PutUserPolicy', family: 'iam-policy-modification', target: 'user', slotClass: 'identity-inline', slotParameter: POLICY_NAME, effect: 'set', value: { parameter: 'PolicyDocument', equalsParameter: null }, documentedPrior: 'any', sources: ['IAM-API-PUP'] },
  { operation: 'iam:DeleteRolePolicy', family: 'iam-policy-modification', target: 'role', slotClass: 'identity-inline', slotParameter: POLICY_NAME, effect: 'remove', value: null, documentedPrior: 'opposite', sources: ['IAM-API-DRP'] },
  { operation: 'iam:DeleteUserPolicy', family: 'iam-policy-modification', target: 'user', slotClass: 'identity-inline', slotParameter: POLICY_NAME, effect: 'remove', value: null, documentedPrior: 'opposite', sources: ['IAM-API-DUP'] },
  { operation: 'iam:AttachRolePolicy', family: 'iam-policy-modification', target: 'role', slotClass: 'identity-managed-attachment', slotParameter: POLICY_ARN, effect: 'set', value: { parameter: 'PolicyArn', equalsParameter: 'PolicyArn' }, documentedPrior: 'opposite', sources: ['IAM-API-ARP'] },
  { operation: 'iam:AttachUserPolicy', family: 'iam-policy-modification', target: 'user', slotClass: 'identity-managed-attachment', slotParameter: POLICY_ARN, effect: 'set', value: { parameter: 'PolicyArn', equalsParameter: 'PolicyArn' }, documentedPrior: 'opposite', sources: ['IAM-API-AUP'] },
  { operation: 'iam:DetachRolePolicy', family: 'iam-policy-modification', target: 'role', slotClass: 'identity-managed-attachment', slotParameter: POLICY_ARN, effect: 'remove', value: null, documentedPrior: 'opposite', sources: ['IAM-API-DTRP'] },
  { operation: 'iam:DetachUserPolicy', family: 'iam-policy-modification', target: 'user', slotClass: 'identity-managed-attachment', slotParameter: POLICY_ARN, effect: 'remove', value: null, documentedPrior: 'opposite', sources: ['IAM-API-DTUP'] },
  { operation: 'iam:PutRolePermissionsBoundary', family: 'iam-policy-modification', target: 'role', slotClass: 'permissions-boundary', slotParameter: null, effect: 'set', value: { parameter: 'PermissionsBoundary', equalsParameter: 'PermissionsBoundary' }, documentedPrior: 'any', sources: ['IAM-API-PRPB', 'IAM-EL'] },
  { operation: 'iam:PutUserPermissionsBoundary', family: 'iam-policy-modification', target: 'user', slotClass: 'permissions-boundary', slotParameter: null, effect: 'set', value: { parameter: 'PermissionsBoundary', equalsParameter: 'PermissionsBoundary' }, documentedPrior: 'any', sources: ['IAM-API-PUPB', 'IAM-EL'] },
  { operation: 'iam:DeleteRolePermissionsBoundary', family: 'boundary-removal', target: 'role', slotClass: 'permissions-boundary', slotParameter: null, effect: 'remove', value: null, documentedPrior: 'opposite', sources: ['IAM-API-DRPB', 'IAM-EL'] },
  { operation: 'iam:DeleteUserPermissionsBoundary', family: 'boundary-removal', target: 'user', slotClass: 'permissions-boundary', slotParameter: null, effect: 'remove', value: null, documentedPrior: 'opposite', sources: ['IAM-API-DUPB', 'IAM-EL'] },
] satisfies readonly OperationEntry[]);

/** Operations named by the catalog without a supported effect, with the reason. Any other name is unsupported too. */
export const UNSUPPORTED_OPERATIONS: Readonly<Record<string, string>> = Object.freeze({
  'iam:PutGroupPolicy': 'group policies are not slots of the M1 adapter; no write path is specified',
  'iam:DeleteGroupPolicy': 'group policies are not slots of the M1 adapter; no write path is specified',
  'iam:AttachGroupPolicy': 'group policies are not slots of the M1 adapter; no write path is specified',
  'iam:DetachGroupPolicy': 'group policies are not slots of the M1 adapter; no write path is specified',
  'iam:AddUserToGroup': 'membership writes need identity-aware membership slots, which are not specified',
  'iam:RemoveUserFromGroup': 'membership writes need identity-aware membership slots, which are not specified',
  'iam:CreatePolicyVersion': 'managed-policy content is not a slot of the M1 adapter',
  'iam:SetDefaultPolicyVersion': 'managed-policy content is not a slot of the M1 adapter',
  'iam:PassRole': 'pass-role families have no registry entry',
  'ec2:RunInstances': 'compute identity effects are not modelled',
  'sts:AssumeRole': 'no slot effect: a session change is a history step, not an operation claim',
  's3:GetObject': 'no state effect',
});

const NAME = /^[\w+=,.@-]{1,128}$/u;
/** An ARN of 20 to 2048 printable characters (the documented length of PolicyArn and PermissionsBoundary). */
const ARN = /^arn:[\x21-\x7e]{16,2044}$/u;

/** Whether a parameter value is in its documented domain. */
export function inParameterDomain(domain: ParameterDomain, value: string): boolean {
  return domain === 'iam-name' ? NAME.test(value) : ARN.test(value);
}

/** The parameters an entry requires: identifying parameters, then the value parameter if it is not one of them. */
export function requiredParameters(entry: OperationEntry): { readonly identifying: readonly string[]; readonly values: readonly string[] } {
  const identifying = entry.slotParameter === null ? (entry.slotClass === 'permissions-boundary' && entry.effect === 'set' ? ['PermissionsBoundary'] : []) : [entry.slotParameter.name];
  const values = entry.value === null ? [] : [entry.value.parameter];
  return { identifying, values };
}

/** The domain of an identifying parameter of an entry. */
export function parameterDomain(entry: OperationEntry, name: string): ParameterDomain | null {
  if (entry.slotParameter !== null && entry.slotParameter.name === name) return entry.slotParameter.domain;
  if (name === 'PermissionsBoundary' && entry.slotClass === 'permissions-boundary' && entry.effect === 'set') return 'policy-arn';
  return null;
}

/** The M1 slot key an entry acts on, from its identifying parameters (validated by the caller). */
export function slotKeyOf(entry: OperationEntry, parameters: Readonly<Record<string, string>>): SlotKey {
  const p = entry.slotParameter;
  if (p === null) return { by: 'singleton' };
  const v = parameters[p.name] ?? '';
  return p.key === 'name' ? { by: 'name', name: v } : { by: 'policy-arn', policyArn: v };
}

/** The undischarged preconditions of a result, given the prior status of the slot. */
export function undischargedPreconditions(entry: OperationEntry, prior: 'present' | 'known-absent' | 'unknown' | 'conflicting'): readonly UndischargedPrecondition[] {
  const opposite = entry.effect === 'set' ? 'known-absent' : 'present';
  const documented = entry.documentedPrior === 'any' || prior === opposite;
  return documented ? ['authorization', 'call-succeeds', 'visibility'] : ['authorization', 'call-succeeds', 'prior-state-undocumented', 'visibility'];
}

export function operationEntry(operation: string): OperationEntry | null {
  return OPERATION_CATALOG.find((e) => e.operation === operation) ?? null;
}
