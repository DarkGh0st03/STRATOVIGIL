// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Condition-key applicability rules (M2b-R2; MC2, FR13, P7).
 *
 * Whether a non-global condition key can be in the request context of a
 * supported request, from cited documentation only. The prefix of a key is
 * never enough to infer its absence: AWS documents cross-service condition
 * keys, "a type of global condition key" with the prefix of the service that
 * sets them (for example `ec2:SourceInstanceArn`, `lambda:SourceFunctionArn`),
 * which can be in requests to other services, and IAM-KEYS has no statement
 * that a service-specific key is present only in requests to its own service.
 *
 * Rules, per request context:
 *
 * - `absent`: documented absence for this request context. The only rule of
 *   this version: Amazon SQS defines no service-specific condition key (the
 *   SAR-SQS condition-key table lists `aws:` keys only), so a key with the
 *   `sqs:` prefix is not in the context of an SQS request. A key with another
 *   service's prefix is not covered by this rule;
 * - `may-be-present`: a documented key of the request context (the action's
 *   service-specific keys in the SAR) or a documented cross-service key; its
 *   value must come from evidence or a declaration, otherwise it is U;
 * - `not-established`: anything else, including service-specific keys of
 *   other services: the key is U, and an ignored key has no proof of
 *   irrelevance (P7).
 *
 * Global `aws:` keys are not decided here (the context builder derives them
 * from evidence or leaves them U). Used by the context builder and by the P7
 * logic of the conclusion, so both apply the same rule. Shared with the
 * future verifier (declared TCB).
 */
import { LAUNCH_RESOURCES } from './registry.js';
import type { Citation } from './sources.js';

export const KEY_APPLICABILITY_VERSION = '0.4.0';

export type KeyApplicability =
  | { readonly kind: 'global' }
  | { readonly kind: 'absent'; readonly ruleId: string; readonly rule: string; readonly citations: readonly Citation[] }
  | { readonly kind: 'may-be-present'; readonly ruleId: string; readonly rule: string; readonly citations: readonly Citation[] }
  | { readonly kind: 'not-established'; readonly rule: string };

const C = (source: Citation['source'], section: string): Citation => ({ source, section });

/**
 * Cross-service keys named on IAM-KEYS (read 2026-12-08). Not exhaustive:
 * absence from this list never makes a key absent.
 */
export const CROSS_SERVICE_KEYS: ReadonlySet<string> = new Set(
  [
    'ec2:RoleDelivery',
    'ec2:SourceInstanceArn',
    'glue:RoleAssumedBy',
    'glue:CredentialIssuingService',
    'lambda:SourceFunctionArn',
    'ssm:SourceInstanceArn',
    'codebuild:BuildArn',
    'codebuild:ProjectArn',
    'identitystore:UserId',
  ].map((k) => k.toLowerCase()),
);

interface ServiceKeyRule {
  /** Registry entry and action (lower case) the rule applies to. */
  readonly registryEntry: string;
  readonly action: string;
  /**
   * `none-defined`: the service defines no service-specific key, so every key
   * with its prefix is absent; `listed`: the listed keys may be present, other
   * keys of the service are not established.
   */
  readonly kind: 'none-defined' | 'listed';
  readonly prefix: string;
  readonly keys: readonly string[];
  readonly citations: readonly Citation[];
}

/** The keys of the service that the documentation lists for a change of a role or a user. A role may also come from a template. */
const iamKeys = (kind: 'role' | 'user', action: string): ServiceKeyRule => ({
  registryEntry: `iam-${kind}-write`,
  action,
  kind: 'listed',
  prefix: 'iam',
  keys: ['iam:permissionsboundary', 'iam:resourcetag/', ...(/^(?:at|de)tach/u.test(action) ? ['iam:policyarn'] : []), ...(kind === 'role' && /^(?:attach|put)/u.test(action) ? ['iam:roletemplatearn'] : [])],
  citations: [C('SAR-IAM', 'ActionConditionKeys of the action, and ConditionKeys of its resource type')],
});
const IAM_CHANGES = ['put#policy', 'delete#policy', 'attach#policy', 'detach#policy', 'put#permissionsboundary', 'delete#permissionsboundary'];

/** The keys of the service that the documentation lists for a launch, for each type of resource. */
const LAUNCH_KEYS: Readonly<Record<(typeof LAUNCH_RESOURCES)[number], string>> = {
  'capacity-reservation': 'futurecapacityspecification islaunchtemplateresource launchtemplate',
  image: 'imageid imagetype islaunchtemplateresource launchtemplate owner public resourcetag/ rootdevicetype',
  instance: 'availabilityzone availabilityzoneid cpuoptionsamdsevsnp ebsoptimized instanceautorecovery instancebandwidthweighting instanceid instancemarkettype instancemetadatatags instanceprofile instancetype islaunchtemplateresource launchtemplate managedresourceoperator metadatahttpendpoint metadatahttpputresponsehoplimit metadatahttptokens placementgroup productcode rootdevicetype tenancy',
  'key-pair': 'islaunchtemplateresource keypairname keypairtype launchtemplate resourcetag/',
  'launch-template': 'islaunchtemplateresource launchtemplate managedresourceoperator resourcetag/',
  'network-interface': 'associatepublicipaddress authorizedservice availabilityzone islaunchtemplateresource launchtemplate managedresourceoperator networkinterfaceid subnet vpc',
  'placement-group': 'islaunchtemplateresource launchtemplate placementgroupname placementgroupstrategy resourcetag/',
  'security-group': 'islaunchtemplateresource launchtemplate resourcetag/ securitygroupid vpc',
  snapshot: 'islaunchtemplateresource launchtemplate owner parentvolume resourcetag/ snapshotid snapshottime volumesize',
  'spot-instances-request': '',
  subnet: 'availabilityzone availabilityzoneid islaunchtemplateresource launchtemplate resourcetag/ subnetid vpc',
  volume: 'availabilityzone availabilityzoneid encrypted islaunchtemplateresource launchtemplate managedresourceoperator parentsnapshot volumeid volumeinitializationrate volumeiops volumesize volumethroughput volumetype',
};
const launchKeys = (type: (typeof LAUNCH_RESOURCES)[number]): ServiceKeyRule => ({
  registryEntry: `ec2-launch-${type}`,
  action: 'runinstances',
  kind: 'listed',
  prefix: 'ec2',
  keys: ['region', ...LAUNCH_KEYS[type].split(' ').filter((k) => k !== '')].map((k) => `ec2:${k}`),
  citations: [C('SAR-EC2', 'RunInstances: ActionConditionKeys, and ConditionKeys of the resource type')],
});

export const SERVICE_KEY_RULES: readonly ServiceKeyRule[] = Object.freeze([
  {
    registryEntry: 'sqs-queue',
    action: 'sendmessage',
    kind: 'none-defined',
    prefix: 'sqs',
    keys: [],
    citations: [
      C('SAR-SQS', 'Condition keys for Amazon SQS: aws:RequestTag/${TagKey}, aws:ResourceTag/${TagKey}, aws:TagKeys only'),
      C('IAM-KEYS', 'cross-service condition keys include a prefix matching the name of the service'),
    ],
  },
  {
    registryEntry: 'sts-assume-role',
    action: 'assumerole',
    kind: 'listed',
    prefix: 'sts',
    keys: ['sts:ExternalId', 'sts:RequestContextProviders', 'sts:RoleSessionName', 'sts:SourceIdentity', 'sts:TransitiveTagKeys'].map((k) => k.toLowerCase()),
    citations: [C('SAR-STS', 'Actions defined by AWS STS: AssumeRole condition keys')],
  },
  ...(['role', 'user'] as const).flatMap((kind) => IAM_CHANGES.map((c) => iamKeys(kind, c.replace('#', kind)))),
  {
    registryEntry: 'iam-pass-role',
    action: 'passrole',
    kind: 'listed',
    prefix: 'iam',
    keys: ['iam:associatedresourcearn', 'iam:passedtoservice'],
    citations: [C('SAR-IAM', 'PassRole: ActionConditionKeys')],
  },
  {
    registryEntry: 's3',
    action: 'getobject',
    kind: 'listed',
    prefix: 's3',
    keys: ['s3:accessgrantsinstancearn', 's3:authtype', 's3:buckettag/', 's3:existingobjecttag/', 's3:resourceaccount', 's3:signatureage', 's3:signatureversion', 's3:tlsversion', 's3:x-amz-content-sha256'],
    citations: [C('SAR-S3', 'GetObject: ActionConditionKeys, and ConditionKeys of the object resource type')],
  },
  ...LAUNCH_RESOURCES.map(launchKeys),
] satisfies readonly ServiceKeyRule[]);

/** Applicability of a condition key in the context of a supported request (registry entry and action). */
export function keyApplicability(key: string, registryEntry: string | null, action: string): KeyApplicability {
  const lower = key.toLowerCase();
  const colon = lower.indexOf(':');
  const prefix = colon < 0 ? '' : lower.slice(0, colon);
  if (prefix === 'aws') return { kind: 'global' };
  const actionName = action.slice(action.indexOf(':') + 1).toLowerCase();
  for (const r of SERVICE_KEY_RULES) {
    if (r.registryEntry !== registryEntry || r.action !== actionName || r.prefix !== prefix) continue;
    if (r.kind === 'none-defined') {
      return { kind: 'absent', ruleId: `${KEY_APPLICABILITY_VERSION}:${r.registryEntry}:${r.prefix}:none-defined`, rule: `${r.prefix} defines no service-specific condition key (SAR); ${key} is not in this request context`, citations: r.citations };
    }
    if (r.keys.includes(lower) || r.keys.some((k) => k.endsWith('/') && lower.startsWith(k))) {
      return { kind: 'may-be-present', ruleId: `${KEY_APPLICABILITY_VERSION}:${r.registryEntry}:${lower}`, rule: `${key} is a documented condition key of ${action} (SAR)`, citations: r.citations };
    }
  }
  if (CROSS_SERVICE_KEYS.has(lower)) {
    return {
      kind: 'may-be-present',
      ruleId: `${KEY_APPLICABILITY_VERSION}:cross-service:${lower}`,
      rule: `${key} is a cross-service key: present depending on how the credentials were obtained (IAM-KEYS)`,
      citations: [C('IAM-KEYS', 'Properties of a role session: cross-service condition keys')],
    };
  }
  return { kind: 'not-established', rule: `applicability of ${key} to ${action} is not established by a cited rule (key applicability ${KEY_APPLICABILITY_VERSION})` };
}
