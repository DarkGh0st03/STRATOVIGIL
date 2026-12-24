// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * AWS documentation cited by the catalog and the registry (threat model S5:
 * every entry cites its source). Pages were read on the date given; a claim
 * is relative to these pages, not to verified AWS behaviour (R10).
 */
export const DOC_SOURCES = Object.freeze({
  'IAM-EL': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html',
  'IAM-XA': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html',
  'IAM-BND': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html',
  'IAM-AP': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html',
  'IAM-COND': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html',
  'IAM-KEYS': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html',
  'IAM-GRAMMAR': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html',
  'IAM-PRIN': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html',
  'IAM-VARS': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html',
  'IAM-ROLEUSER': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user.html',
  'IAM-SLR': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/using-service-linked-roles.html',
  'ORG-SCP': 'https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html',
  'ORG-SCPSYN': 'https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_syntax.html',
  'ORG-RCP': 'https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html',
  'ORG-RCPSYN': 'https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps_syntax.html',
  VPCE: 'https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html',
  'VPC-GATEWAY': 'https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html',
  'VPC-S3': 'https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-s3.html',
  'VPC-ROUTES': 'https://docs.aws.amazon.com/vpc/latest/userguide/subnet-route-tables.html',
  'ROUTE53-PRIVATE': 'https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-private-considerations.html',
  'ROUTE53-PROFILES': 'https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/profiles.html',
  'KMS-KP': 'https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html',
  'S3-OBJECT-AUTH': 'https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-auth-workflow-object-operation.html',
  'S3-ACL': 'https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html',
  'S3-BPA': 'https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html',
  /** M2b-R1..R4 corrections, read 2026-12-08. */
  'IAM-GROUPS': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_groups.html',
  'IAM-NOTPRIN': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html',
  'SAR-SQS': 'https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonsqs.html',
  'IAM-SOURCE-IDENTITY': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html',
  'IAM-SESSION-TAGS': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html',
  'SAR-STS': 'https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssecuritytokenservice.html',
  /** The machine-readable form of the page for IAM, which the page itself is too long to be read whole. */
  'SAR-IAM': 'https://servicereference.us-east-1.amazonaws.com/v1/iam/iam.json',
  /** The same form for Amazon EC2. */
  'SAR-EC2': 'https://servicereference.us-east-1.amazonaws.com/v1/ec2/ec2.json',
  'IAM-PASSROLE': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html',
  'EC2-RUN': 'https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ExamplePolicies_EC2.html',
  'SAR-S3': 'https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html',
  'STS-AR': 'https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html',
  'KMS-KEYS': 'https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html',
  'IAM-FAS': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/access_forward_access_sessions.html',
  'KMS-STATE': 'https://docs.aws.amazon.com/kms/latest/developerguide/key-state.html',
  'S3-SSEKMS': 'https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html',
  'SQS-KMS': 'https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-key-management.html',
} as const);

export type DocSource = keyof typeof DOC_SOURCES;

/** Dates on which the pages were read. */
export const DOC_READ = Object.freeze({
  /** IAM and Organizations pages used by the frozen M2a vectors. */
  m2a: '2026-12-07',
  /** ORG-SCP, ORG-SCPSYN, ORG-RCP, ORG-RCPSYN, IAM-KEYS (PrincipalOrgID, ResourceOrgID), IAM-SLR, re-read for M2b. */
  m2b: '2026-12-08',
  /** IAM-KEYS (cross-service keys), IAM-GROUPS, SAR-SQS, SAR-STS, SAR-S3, STS-AR, KMS-STATE, S3-SSEKMS, SQS-KMS, read for the M2b-R corrections. */
  m2bR: '2026-12-08',
  /** SAR-IAM, SAR-EC2, IAM-PASSROLE and EC2-RUN, and IAM-BND, IAM-SLR and ORG-RCP again, for the requests that change IAM policies, pass a role or launch an instance; KMS-KEYS, IAM-FAS and S3-SSEKMS for the use of a key. */
  m4d: '2026-12-24',
  /** VPC-GATEWAY, VPC-S3, VPC-ROUTES, ROUTE53-PRIVATE, ROUTE53-PROFILES, and IAM-KEYS (network keys) again, for the way of a request to Amazon S3. */
  fr41: '2026-12-24',
});

export interface Citation {
  readonly source: DocSource;
  readonly section: string;
}
