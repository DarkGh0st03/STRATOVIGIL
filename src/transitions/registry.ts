// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Policy-source registry, AC/DC seed (M2b.1; MC1, FR37 support data).
 *
 * For each supported request context the registry declares which policy
 * classes can grant (allow-capable, AC), which can deny or limit by the
 * absence of an Allow (deny-capable and filters, DC), under which documented
 * conditions each class applies, and which grant-capable or deny-capable
 * sources exist but are not modelled. There is no universal list and no
 * default: a request context without an entry, or a class whose
 * applicability cannot be established, is a blocker (UNKNOWN), never an
 * assumed answer. Applicability that depends on evidence (organisation
 * membership, account role, policy types) is resolved by the effective
 * policy resolver; the registry only states the documented rule.
 *
 * Action scope (M2b-R4): each entry lists the exact actions it supports for
 * definitive evaluation; another action of the same service and resource type
 * is evaluated only to detect invalid input and is otherwise UNKNOWN. An
 * entry also lists the action-specific limitations of a conclusion: a
 * conclusion is about IAM authorization of one request, not about whether the
 * operation succeeds.
 *
 * IAM groups (M2b-R1): the policies of the groups of an IAM user are
 * allow-capable and deny-capable identity sources. M1 records no group
 * membership, so for a user the class is applicable with unknown coverage;
 * roles and role sessions are never group members.
 *
 * Shared with the future verifier (declared TCB); contains no resolver or
 * context-builder logic.
 */
import type { PolicyClass, RequestFacts } from '../domain/index.js';
import type { Citation } from './sources.js';

export const REGISTRY_VERSION = '0.9.0';

/** Documented applicability rule of one policy class. Evidence-dependent parts are resolved by the resolver. */
export type ApplicabilityRule =
  /** Identity-based policies of the requesting user or role (for a role session: of its role). */
  | 'principal-identity'
  /** Identity-based policies of the groups of a requesting IAM user (not users' own policies; never roles). */
  | 'identity-group'
  /** Resource-based policy of the requested resource. */
  | 'resource-policy'
  /** Trust policy of the role being assumed. */
  | 'trust-policy'
  /** Permissions boundary of the requesting user or role, when one is set. */
  | 'permissions-boundary'
  /** Session policy, only for role sessions, from the request declaration. */
  | 'session-policy'
  /** SCPs of the principal's account: member accounts only, not the management account, not service-linked roles. */
  | 'scp'
  /** RCPs of the resource's account: member accounts only, supported services, not service-linked roles, not AWS managed KMS keys. */
  | 'rcp'
  /** VPC endpoint policy, only when the request goes through an endpoint. */
  | 'vpc-endpoint';

export interface ClassRule {
  readonly policyClass: PolicyClass;
  readonly capability: { readonly grant: boolean; readonly deny: boolean; readonly filter: boolean };
  readonly applicability: ApplicabilityRule;
  readonly citations: readonly Citation[];
}

/** A source that can grant or deny but is not modelled: it keeps AC or DC incomplete. */
export interface UnmodelledSource {
  readonly name: string;
  readonly capability: { readonly grant: boolean; readonly deny: boolean };
  /** When it takes no part: the caller is of the account of the resource, the bucket of the object is declared to have ACLs disabled, or the key to have no grants. */
  readonly without: 'nothing' | 'one-account' | 'acls-disabled' | 'no-grants';
  readonly reason: string;
  readonly citations: readonly Citation[];
}

/** A documented reason why an IAM conclusion is not a statement that the operation succeeds. */
export interface Limitation {
  readonly text: string;
  readonly citations: readonly Citation[];
}

export interface RegistryEntry {
  readonly entryId: string;
  readonly description: string;
  readonly service: string;
  /** Exact actions (case-insensitive) supported for definitive evaluation; never 'any' (M2b-R4). */
  readonly actions: readonly string[];
  /** Resource types (from the ARN) this entry covers. */
  readonly resourceTypes: readonly string[];
  /**
   * The entry is about its actions only. Another action on the same type of
   * resource has no entry: nothing is said about its policy sources.
   */
  readonly exact?: true;
  /** The entry is about a resource of the account of the caller: a request that names another has no decision. */
  readonly sameAccountOnly?: true;
  /** The resource is an object of Amazon S3. The policies of the account of its bucket grant access to it only when that account owns it, which the request has to declare. */
  readonly ownerDeclared?: true;
  /** A request can be made through a VPC endpoint whose policy is declared, or that the evidence gives for the subnet of the request. Of the others it is not modelled how one takes part. */
  readonly throughEndpoint?: true;
  /** The resource is a key of AWS KMS. A request can declare that the key has no grants, and that Amazon S3 makes the call for the caller. */
  readonly key?: true;
  /** The resource is an IAM identity that has to be current in the evidence. */
  readonly targetInEvidence?: true;
  /** The call changes the resource, which an AWS service may keep for itself. */
  readonly changesTarget?: true;
  /**
   * The resource is one of Amazon EC2: its ARN has a region, the one the call
   * is sent to, and its id. `creates` says whether the call makes it: always,
   * or when it names none. What a call makes has no id yet.
   */
  readonly launched?: { readonly creates: 'always' | 'never' | 'unless-named'; readonly idKey: string | null };
  /** Condition keys (lower case; one that ends in `/` stands for every key it begins) on which AWS says a policy of this action cannot rely. */
  readonly unreliableKeys?: readonly string[];
  /** Whether the resource-based (or trust) policy must grant: always, or only cross-account. */
  readonly resourceGrantRequired: 'always' | 'cross-account';
  readonly classes: readonly ClassRule[];
  readonly unmodelled: readonly UnmodelledSource[];
  /** Action-specific limitations of a conclusion (authorization, not operational feasibility). */
  readonly limitations: readonly Limitation[];
  readonly citations: readonly Citation[];
}

const C = (source: Citation['source'], section: string): Citation => ({ source, section });

const IDENTITY: ClassRule = {
  policyClass: 'identity',
  capability: { grant: true, deny: true, filter: false },
  applicability: 'principal-identity',
  citations: [C('IAM-EL', 'Identity-based policies'), C('IAM-XA', 'Cross-account policy evaluation logic')],
};
const IDENTITY_GROUP: ClassRule = {
  policyClass: 'identity-group',
  capability: { grant: true, deny: true, filter: false },
  applicability: 'identity-group',
  citations: [
    C('IAM-GROUPS', 'attach an identity-based policy to a user group so that all of the users in the user group receive the policy permissions'),
    C('IAM-GROUPS', 'user groups can contain only users; they cannot be nested'),
  ],
};
const AUTHORIZATION_ONLY: Limitation = {
  text: 'IAM authorization of this single request only: resource existence, quotas, throttling and service-side validation are not evaluated',
  citations: [C('IAM-EL', 'Policy evaluation logic')],
};
const BOUNDARY: ClassRule = {
  policyClass: 'permissions-boundary',
  capability: { grant: false, deny: true, filter: true },
  applicability: 'permissions-boundary',
  citations: [C('IAM-BND', 'Evaluating effective permissions with boundaries')],
};
const SESSION: ClassRule = {
  policyClass: 'session',
  capability: { grant: false, deny: true, filter: true },
  applicability: 'session-policy',
  citations: [C('IAM-AP', 'Session policies'), C('IAM-EL', 'Session policies')],
};
const SCP: ClassRule = {
  policyClass: 'scp',
  capability: { grant: false, deny: true, filter: true },
  applicability: 'scp',
  citations: [
    C('ORG-SCP', 'SCPs do not affect users or roles in the management account; SCPs do not affect any service-linked role; an SCP never grants permissions'),
    C('ORG-SCP', 'SCPs do not affect users or roles from accounts outside the organization'),
  ],
};
const RCP: ClassRule = {
  policyClass: 'rcp',
  capability: { grant: false, deny: true, filter: true },
  applicability: 'rcp',
  citations: [
    C('ORG-RCP', 'List of AWS services that support RCPs; RCPs do not affect resources in the management account; service-linked roles; AWS managed KMS keys'),
    C('ORG-RCPSYN', 'RCPFullAWSAccess is attached automatically to the root, every OU and every account and cannot be detached'),
  ],
};
const ENDPOINT: ClassRule = {
  policyClass: 'vpc-endpoint',
  capability: { grant: false, deny: true, filter: true },
  applicability: 'vpc-endpoint',
  citations: [C('VPCE', 'Control access to VPC endpoints using endpoint policies')],
};
const resourceRule = (policyClass: 'resource' | 'trust', citations: readonly Citation[]): ClassRule => ({
  policyClass,
  capability: { grant: true, deny: true, filter: false },
  applicability: policyClass === 'trust' ? 'trust-policy' : 'resource-policy',
  citations,
});

/**
 * A change of the policies or of the boundary of one role or user. The trust
 * policy of the role says who may assume it, and nothing about who may change
 * it. IAM is not among the services that support RCPs.
 */
const iamWrite = (kind: 'role' | 'user', actions: readonly string[]): RegistryEntry => ({
  entryId: `iam-${kind}-write`,
  description: `a change of the policies or of the permissions boundary of an IAM ${kind}`,
  service: 'iam',
  actions,
  resourceTypes: [kind],
  exact: true,
  sameAccountOnly: true,
  targetInEvidence: true,
  changesTarget: true,
  resourceGrantRequired: 'cross-account',
  classes: [IDENTITY, IDENTITY_GROUP, BOUNDARY, SESSION, SCP, RCP, ENDPOINT],
  unmodelled: [],
  limitations: [
    AUTHORIZATION_ONLY,
    { text: `whether the ${kind} can be modified, the quotas, and whether the policy exists and can be attached are not evaluated`, citations: [C('IAM-SLR', 'Service-linked roles: the service defines the permissions')] },
  ],
  citations: [C('SAR-IAM', `Actions on the ${kind} resource type`), C('IAM-EL', 'Policy evaluation logic'), C('IAM-BND', 'Permissions boundaries for IAM entities')],
});

/** The types of resource that a launch can name or create in Amazon EC2 itself. */
export const LAUNCH_RESOURCES = Object.freeze(['capacity-reservation', 'image', 'instance', 'key-pair', 'launch-template', 'network-interface', 'placement-group', 'security-group', 'snapshot', 'spot-instances-request', 'subnet', 'volume'] as const);

/**
 * The authorization of a launch for one of its resources. A launch needs it
 * for each resource it names or creates; no resource of these types has a
 * policy, and Amazon EC2 is not among the services that support RCPs.
 */
const ID_KEYS: Readonly<Partial<Record<(typeof LAUNCH_RESOURCES)[number], string>>> = { image: 'ec2:imageid', 'key-pair': 'ec2:keypairname', 'network-interface': 'ec2:networkinterfaceid', 'placement-group': 'ec2:placementgroupname', 'security-group': 'ec2:securitygroupid', snapshot: 'ec2:snapshotid', subnet: 'ec2:subnetid' };
const CREATED: ReadonlySet<string> = new Set(['instance', 'spot-instances-request', 'volume']);
const launch = (type: (typeof LAUNCH_RESOURCES)[number]): RegistryEntry => ({
  entryId: `ec2-launch-${type}`,
  description: `ec2:RunInstances on one ${type}`,
  service: 'ec2',
  actions: ['RunInstances'],
  resourceTypes: [type],
  exact: true,
  sameAccountOnly: true,
  launched: { creates: CREATED.has(type) ? 'always' : type === 'network-interface' ? 'unless-named' : 'never', idKey: ID_KEYS[type] ?? null },
  resourceGrantRequired: 'cross-account',
  classes: [IDENTITY, IDENTITY_GROUP, BOUNDARY, SESSION, SCP, RCP, ENDPOINT],
  unmodelled: [],
  limitations: [
    AUTHORIZATION_ONLY,
    { text: 'one resource of the launch only: the launch also needs the authorization for every other resource, iam:PassRole for the role of an instance profile, and ec2:CreateTags for the tags it gives', citations: [C('EC2-RUN', 'Launch instances (RunInstances)'), C('IAM-PASSROLE', 'Granting a user permissions to pass a role to an AWS service')] },
    { text: 'whether the account may use an image or a snapshot of another account is not evaluated', citations: [C('SAR-EC2', 'RunInstances: image, snapshot')] },
  ],
  citations: [C('SAR-EC2', `RunInstances: ${type}`), C('IAM-EL', 'Policy evaluation logic')],
});

/**
 * A permission that a role assumption needs beside `sts:AssumeRole` when it
 * passes something: no API call has this name. AWS lists the condition keys
 * of each; whether the other keys of the call are there too is not said.
 */
const besideAssumption = (entryId: string, action: string, what: string, notListed: readonly string[], section: string): RegistryEntry => ({
  entryId,
  description: `sts:${action} on an IAM role: the permission to pass ${what} when the role is assumed`,
  service: 'sts',
  actions: [action],
  resourceTypes: ['role'],
  exact: true,
  unreliableKeys: ['sts:externalid', 'sts:rolesessionname', ...notListed],
  resourceGrantRequired: 'always',
  classes: [IDENTITY, IDENTITY_GROUP, resourceRule('trust', [C('IAM-ROLEUSER', 'Granting a user permissions to switch roles: the trust policy and the identity policy'), C('IAM-XA', 'Cross-account policy evaluation logic')]), BOUNDARY, SESSION, SCP, RCP, ENDPOINT],
  unmodelled: [],
  limitations: [AUTHORIZATION_ONLY, { text: 'one permission of a role assumption, which also needs sts:AssumeRole', citations: [C('STS-AR', 'AssumeRole request parameters')] }],
  citations: [C('SAR-STS', `Permission-only actions: ${action}`), C(action === 'TagSession' ? 'IAM-SESSION-TAGS' : 'IAM-SOURCE-IDENTITY', section), C('ORG-RCP', 'AWS Security Token Service (sts) supports RCPs')],
});

export const REGISTRY: readonly RegistryEntry[] = Object.freeze([
  besideAssumption('sts-set-source-identity', 'SetSourceIdentity', 'a source identity', ['aws:tagkeys', 'aws:requesttag/', 'sts:transitivetagkeys'], 'permissions for sts:SetSourceIdentity are required in both the permissions policy of the principal who is assuming the role and in the role trust policy of the target role'),
  besideAssumption('sts-tag-session', 'TagSession', 'session tags', ['sts:sourceidentity'], 'you must have the sts:TagSession permissions-only action in your policy'),
  {
    entryId: 'sts-assume-role',
    description: 'sts:AssumeRole on an IAM role (the request context needed by the AssumeRole transition family)',
    service: 'sts',
    actions: ['AssumeRole'],
    resourceTypes: ['role'],
    resourceGrantRequired: 'always',
    classes: [
      IDENTITY,
      IDENTITY_GROUP,
      resourceRule('trust', [
        C('IAM-ROLEUSER', 'Granting a user permissions to switch roles: the trust policy and the identity policy'),
        C('IAM-XA', 'Cross-account policy evaluation logic'),
      ]),
      BOUNDARY,
      SESSION,
      SCP,
      RCP,
      ENDPOINT,
    ],
    unmodelled: [],
    limitations: [
      AUTHORIZATION_ONLY,
      { text: 'session duration, role chaining limits, session tags, source identity and external id requirements are not evaluated unless their keys are concrete', citations: [C('STS-AR', 'AssumeRole request parameters')] },
    ],
    citations: [C('IAM-ROLEUSER', 'Granting a user permissions to switch roles'), C('ORG-RCP', 'AWS Security Token Service (sts) supports RCPs')],
  },
  {
    entryId: 'sqs-queue',
    description: 'sqs:SendMessage on a queue',
    service: 'sqs',
    actions: ['SendMessage'],
    resourceTypes: ['queue'],
    resourceGrantRequired: 'cross-account',
    classes: [IDENTITY, IDENTITY_GROUP, resourceRule('resource', [C('IAM-EL', 'Resource-based policies'), C('IAM-XA', 'Cross-account policy evaluation logic')]), BOUNDARY, SESSION, SCP, RCP, ENDPOINT],
    unmodelled: [],
    limitations: [
      AUTHORIZATION_ONLY,
      { text: 'a queue encrypted with a KMS key also needs kms:GenerateDataKey and kms:Decrypt on the key for the producer; not evaluated here', citations: [C('SQS-KMS', 'Configure AWS KMS permissions for producers')] },
    ],
    citations: [C('IAM-EL', 'Policy evaluation logic'), C('ORG-RCP', 'Amazon SQS (sqs) supports RCPs')],
  },
  {
    entryId: 'kms-key',
    description: 'kms:Decrypt on a key; the key policy must always allow',
    service: 'kms',
    actions: ['Decrypt'],
    resourceTypes: ['key'],
    key: true,
    resourceGrantRequired: 'always',
    classes: [IDENTITY, IDENTITY_GROUP, resourceRule('resource', [C('KMS-KP', 'Key policies: every KMS key must have exactly one key policy')]), BOUNDARY, SESSION, SCP, RCP, ENDPOINT],
    unmodelled: [
      {
        name: 'kms-grants',
        capability: { grant: true, deny: false },
        without: 'no-grants',
        reason: 'KMS grants can allow use of a key; grants are not in the M1 evidence model, so grant sources are complete only when the key is declared to have none',
        citations: [C('KMS-KP', 'Key policies, IAM policies and grants')],
      },
    ],
    limitations: [
      AUTHORIZATION_ONLY,
      { text: 'the key state is not evaluated: an operation on a disabled, pending-deletion or unavailable key fails whatever the authorization', citations: [C('KMS-STATE', 'Key states and their effect on operations')] },
      { text: 'the encryption context is what the request declares, and whether the key encrypted the data is not evaluated', citations: [C('KMS-KP', 'Key policies')] },
    ],
    citations: [C('KMS-KP', 'Key policies'), C('KMS-KEYS', 'kms:CallerAccount; kms:ViaService'), C('IAM-FAS', 'Forward access sessions'), C('ORG-RCP', 'AWS Key Management Service (kms) supports RCPs; not AWS managed keys')],
  },
  {
    entryId: 's3',
    description: 's3:GetObject on an object; what ACLs grant and what Block Public Access denies to other accounts are not modelled',
    service: 's3',
    actions: ['GetObject'],
    resourceTypes: ['object'],
    ownerDeclared: true,
    throughEndpoint: true,
    resourceGrantRequired: 'cross-account',
    classes: [IDENTITY, IDENTITY_GROUP, resourceRule('resource', [C('IAM-EL', 'Resource-based policies')]), BOUNDARY, SESSION, SCP, RCP, ENDPOINT],
    unmodelled: [
      {
        name: 's3-acl',
        capability: { grant: true, deny: false },
        without: 'acls-disabled',
        reason: 'bucket and object ACLs can grant access; not modelled, so S3 grant sources are complete only when ACLs are declared disabled',
        citations: [C('S3-ACL', 'Access control list (ACL) overview'), C('S3-OBJECT-AUTH', 'Object context: with the bucket owner enforced setting, ACLs are no longer considered')],
      },
      {
        name: 's3-block-public-access',
        capability: { grant: false, deny: true },
        without: 'one-account',
        reason: 'Block Public Access settings can deny access to a caller of another account; not modelled, so S3 deny-capable sources are complete only in one account',
        citations: [C('S3-BPA', 'RestrictPublicBuckets: only AWS service principals and authorized users within the bucket owner\'s account')],
      },
    ],
    limitations: [
      AUTHORIZATION_ONLY,
      { text: 'an object encrypted with a KMS key also needs kms:Decrypt on the key, which is a request of its own', citations: [C('S3-SSEKMS', 'Permissions: to download an object encrypted with an AWS KMS key')] },
      { text: 'whether a declared VPC endpoint exists, has that policy and reaches the bucket is not evaluated', citations: [C('VPCE', 'Control access to VPC endpoints using endpoint policies')] },
      {
        text: 'for a request that declares its subnet, the evidence has to give a gateway endpoint or a way out by an internet gateway; whether security groups and network ACLs let the traffic pass is not evaluated',
        citations: [
          C('VPC-GATEWAY', 'Gateway endpoints: routing; the most specific route that matches the traffic is used'),
          C('VPC-S3', 'Private DNS: an interface endpoint can take the name of the service'),
          C('VPC-ROUTES', 'A subnet without an explicit association uses the main route table'),
          C('ROUTE53-PRIVATE', 'A private hosted zone or a Resolver rule can answer for the name'),
          C('ROUTE53-PROFILES', 'A Profile associates zones, rules and interface endpoints with a VPC'),
        ],
      },
      { text: 'object existence and versions are not evaluated, and who owns the object is what the request declares', citations: [C('S3-OBJECT-AUTH', 'Object context: the requester must have permissions from the object owner')] },
    ],
    citations: [C('IAM-EL', 'Policy evaluation logic'), C('ORG-RCP', 'Amazon S3 (s3) supports RCPs')],
  },
  iamWrite('role', ['PutRolePolicy', 'DeleteRolePolicy', 'AttachRolePolicy', 'DetachRolePolicy', 'PutRolePermissionsBoundary', 'DeleteRolePermissionsBoundary']),
  iamWrite('user', ['PutUserPolicy', 'DeleteUserPolicy', 'AttachUserPolicy', 'DetachUserPolicy', 'PutUserPermissionsBoundary', 'DeleteUserPermissionsBoundary']),
  {
    entryId: 'iam-pass-role',
    description: 'iam:PassRole on an IAM role: the permission to give a role to an AWS service of the same account',
    service: 'iam',
    actions: ['PassRole'],
    resourceTypes: ['role'],
    exact: true,
    sameAccountOnly: true,
    targetInEvidence: true,
    unreliableKeys: ['aws:resourcetag/', 'iam:resourcetag/'],
    resourceGrantRequired: 'cross-account',
    classes: [IDENTITY, IDENTITY_GROUP, BOUNDARY, SESSION, SCP, RCP, ENDPOINT],
    unmodelled: [],
    limitations: [
      AUTHORIZATION_ONLY,
      { text: 'whether the trust policy of the role lets the service assume it is not evaluated', citations: [C('IAM-PASSROLE', 'a trust policy for the role that allows the service to assume the role')] },
    ],
    citations: [C('IAM-PASSROLE', 'Granting a user permissions to pass a role to an AWS service'), C('SAR-IAM', 'PassRole'), C('IAM-EL', 'Policy evaluation logic')],
  },
  ...LAUNCH_RESOURCES.map(launch),
] satisfies readonly RegistryEntry[]);

/**
 * Service prefixes listed as supporting RCPs on ORG-RCP (read 2026-12-08).
 * A service outside this list: RCPs do not apply (documented); the list can
 * grow, so it is versioned with the registry.
 */
export const RCP_SUPPORTED_SERVICES: ReadonlySet<string> = new Set([
  'appflow', 'app-integrations', 'appstream', 'dsql', 'bedrock-agentcore', 'clouddirectory', 'cloudfront', 'cloudsearch', 'cloudwatch',
  'internetmonitor', 'logs', 'networkmonitor', 'rum', 'cognito-identity', 'cognito-idp', 'comprehend', 'comprehendmedical', 'firehose',
  'devops-guru', 'dynamodb', 'dax', 'autoscaling', 'ebs', 'ecr', 'ecr-public', 'elasticfilesystem', 'schemas', 'gamelift', 'inspector-scan',
  'kendra', 'kinesisvideo', 'lexv2-runtime', 'macie2', 'managedblockchain', 'grafana', 'memorydb', 'aoss', 'personalize', 'polly', 's3',
  'securitylake', 'sns', 'swf', 'sqs', 'textract', 'timestream-influxdb', 'transcribe', 'translate', 'workspaces', 'agent-registry',
  'amplify', 'appconfig', 'application-autoscaling', 'auditmanager', 'autoscaling-plans', 'backup', 'budgets', 'cleanrooms',
  'servicediscovery', 'cloudtrail-data', 'codeartifact', 'codebuild', 'codecommit', 'codepipeline', 'compute-optimizer',
  'cost-optimization-hub', 'events', 'fms', 'fis', 'health', 'rolesanywhere', 'kms', 'refactor-spaces', 'opensearch', 'pricing',
  'pca-connector-ad', 'acm-pca', 'resiliencehub', 'resource-groups', 'secretsmanager', 'ssm-incidents', 'sts', 'signin', 'signer',
  'support', 'transfer', 'notifications', 'wafv2', 'xray',
]);

/**
 * The registry entry of the service and resource type, and whether the action
 * is supported for definitive evaluation (M2b-R4); null without an entry.
 */
export function registryContextFor(facts: Pick<RequestFacts, 'service' | 'action' | 'resource'>): { readonly entry: RegistryEntry; readonly actionSupported: boolean } | null {
  const action = facts.action.slice(facts.action.indexOf(':') + 1).toLowerCase();
  for (const entry of REGISTRY) {
    if (entry.service !== facts.service) continue;
    if (!entry.resourceTypes.includes(facts.resource.type)) continue;
    const actionSupported = entry.actions.some((a) => a.toLowerCase() === action);
    if (entry.exact === true && !actionSupported) continue;
    return { entry, actionSupported };
  }
  return null;
}

/** The registry entry for a supported request context, or null (outside the supported scope). */
export function registryEntryFor(facts: Pick<RequestFacts, 'service' | 'action' | 'resource'>): RegistryEntry | null {
  const context = registryContextFor(facts);
  return context?.actionSupported === true ? context.entry : null;
}

/** Whether AWS says that a policy of this entry cannot rely on the key. */
export function unreliableKey(entry: RegistryEntry | null, key: string): boolean {
  const k = key.toLowerCase();
  return entry?.unreliableKeys?.some((u) => (u.endsWith('/') ? k.startsWith(u) : k === u)) ?? false;
}

/** What a declaration about the owner of an object is about. */
export const OBJECT_OWNER_SUBJECT = Object.freeze({
  'bucket-owner': 'the account of the bucket owns the object',
  'bucket-owner-enforced': 'the account of the bucket owns the object, and the bucket has ACLs disabled',
} as const);
/** What a declaration about the grants of a key is about. */
export const KEY_GRANTS_SUBJECT = 'the key has no grants';

/** The assumption of every request about a resource that the call makes. AWS gives it an id only afterwards. */
export const CREATED_NAME_ASSUMPTION = 'model-created-resource-name';
export const CREATED_NAME_SUBJECT = 'a resource that the call creates is authorized under the ARN of its type that ends in /*';

/** The region and the id in the ARN of a resource of Amazon EC2, and whether the ARN stands for one still to be made. */
export function launchedResource(arn: string): { readonly region: string; readonly id: string; readonly created: boolean; readonly owned: boolean } | null {
  const m = /^arn:[a-z-]+:ec2:([a-z0-9-]+):([0-9]{12})?:[a-z-]+\/([^/]+)$/u.exec(arn);
  const id = m?.[3] ?? '';
  return m === null || (id !== '*' && /[*?]/u.test(id)) ? null : { region: m[1] ?? '', id, created: id === '*', owned: m[2] !== undefined };
}

/** Documented RCP service applicability: whether the service is listed as supporting RCPs. */
export function rcpSupportsService(service: string): boolean {
  return RCP_SUPPORTED_SERVICES.has(service);
}
