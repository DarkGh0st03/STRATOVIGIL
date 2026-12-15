"""Generates the frozen M2a conformance vector file iam-conformance-vectors.v0.1.json.

Usage: python generate_vectors.py <output-file>  (writes UTF-8 with LF line endings; output is byte-identical).

Expected outcomes come from the AWS documentation cited per vector, never from
the evaluator. The output JSON is the committed, frozen artefact.
"""
import json, sys

A = '111111111111'
B = '222222222222'
USER = f'arn:aws:iam::{A}:user/alice'
ROLE = f'arn:aws:iam::{A}:role/AppRole'
SESSION = f'arn:aws:sts::{A}:assumed-role/AppRole/app-session'
ROLE_B_SESSION = SESSION
Q = f'arn:aws:sqs:us-east-1:{A}:orders'
Q2 = f'arn:aws:sqs:us-east-1:{A}:audit'
QB = f'arn:aws:sqs:us-east-1:{B}:shared'
KEY = f'arn:aws:kms:us-east-1:{A}:key/1234abcd-12ab-34cd-56ef-1234567890ab'
TARGET_ROLE = f'arn:aws:iam::{A}:role/TargetRole'
OBJ_B = 'arn:aws:s3:::example-shared-bucket/report.csv'
OBJ_A = 'arn:aws:s3:::example-own-bucket/report.csv'
ORG = 'o-aaaaaaaaaa'
OTHER_ORG = 'o-bbbbbbbbbb'

SOURCES = {
    'IAM-EL': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html',
    'IAM-BASICS': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-basics.html',
    'IAM-DA': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html',
    'IAM-XA': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html',
    'IAM-BND': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html',
    'IAM-AP': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html',
    'IAM-COND': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html',
    'IAM-MV': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html',
    'IAM-MULTI': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html',
    'IAM-KEYS': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html',
    'IAM-ACTION': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html',
    'IAM-RESOURCE': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html',
    'IAM-NOTACTION': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html',
    'IAM-NOTRESOURCE': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notresource.html',
    'IAM-EFFECT': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_effect.html',
    'IAM-GRAMMAR': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html',
    'IAM-VALIDATOR': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_policy-validator.html',
    'IAM-PRIN': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html',
    'IAM-ROLEUSER': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user.html',
    'ORG-SCP': 'https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html',
    'ORG-SCPE': 'https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_evaluation.html',
    'ORG-RCP': 'https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html',
    'ORG-RCPSYN': 'https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps_syntax.html',
    'VPCE': 'https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html',
    'KMS-KP': 'https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html',
    'KMS-DEF': 'https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html',
    'STRATOVIGIL-G4B': 'docs/phase-07/IMPLEMENTATION_ROADMAP.md (M2a capability table) and docs/phase-08/M2A_ASSIGNMENT.md',
}


def stmt(sid, effect, action, resource='*', condition=None, principal=None, not_action=None, not_resource=None):
    s = {'Sid': sid, 'Effect': effect}
    if principal is not None:
        s['Principal'] = principal
    if not_action is not None:
        s['NotAction'] = not_action
    else:
        s['Action'] = action
    if not_resource is not None:
        s['NotResource'] = not_resource
    elif resource is not None:
        s['Resource'] = resource
    if condition is not None:
        s['Condition'] = condition
    return s


def pol(*statements):
    return {'Version': '2012-10-17', 'Statement': list(statements)}


def ident(name, *statements):
    return {'name': name, 'document': pol(*statements)}


def cite(source, section, anchor=None):
    c = {'source': source, 'section': section}
    if anchor:
        c['anchor'] = anchor
    return c


FULL_ACCESS_SCP = pol(stmt('FullAWSAccess', 'Allow', '*'))
RCP_FULL = {'name': 'RCPFullAWSAccess', 'document': pol(stmt('RCPFullAWSAccess', 'Allow', '*', principal='*'))}

VECTORS = []


def v(id, title, capabilities, mandatory, oracle, request, policies, expected, rationale, citations):
    ctx = request.setdefault('context', {})
    VECTORS.append({
        'id': id,
        'title': title,
        'capabilities': capabilities,
        'mandatory': mandatory,
        'oracleStrength': oracle,
        'request': request,
        'policies': policies,
        'expected': expected,
        'rationale': rationale,
        'citations': citations,
    })


def req(principal, action, resource, account, context=None):
    return {'principal': principal, 'action': action, 'resource': resource, 'resourceAccount': account,
            'context': context or {}}


def present(value):
    return {'state': 'present', 'value': value}


ABSENT = {'state': 'absent'}
UNKNOWN = {'state': 'unknown'}
VALUE_UNKNOWN = {'state': 'present-value-unknown'}

ALLOW = {'decision': 'Allow'}
DENY_I = {'decision': 'Deny', 'denyKind': 'implicit'}
DENY_E = {'decision': 'Deny', 'denyKind': 'explicit'}
UNK = {'decision': 'Unknown'}
ERR = {'decision': 'Error'}

C_DEFAULT_DENY = cite('IAM-DA', 'How AWS enforcement code logic evaluates requests to allow or deny access')
C_EXPLICIT_DENY = cite('IAM-DA', 'How AWS enforcement code logic evaluates requests to allow or deny access')
C_SAME_ACCOUNT = cite('IAM-BASICS', 'Example identity-based and resource-based policy evaluation')
C_UNION = cite('IAM-EL', 'Evaluating identity-based policies with resource-based policies')
C_XA = cite('IAM-XA', 'Determining whether a cross-account request is allowed', 'policy-eval-cross-account')
C_BND = cite('IAM-BND', 'Evaluating effective permissions with boundaries', 'access_policies_boundaries-eval-logic')
C_SESSION = cite('IAM-AP', 'Session policies', 'policies_session')
C_SCP_ALLOW = cite('ORG-SCPE', 'How SCPs work with Allow', 'how_scps_allow')
C_SCP_DENY = cite('ORG-SCPE', 'How SCPs work with Deny', 'how_scps_deny')
C_SCP_GRANT = cite('ORG-SCP', 'SCP effects on permissions')
C_RCP = cite('ORG-RCP', 'RCP effects on permissions')
C_RCP_DENY = cite('IAM-AP', 'AWS Organizations resource control policies (RCPs)')
C_RCPSYN = cite('ORG-RCPSYN', 'Effect element; Principal element; Unsupported elements')
C_VPCE = cite('VPCE', 'Control access to VPC endpoints using endpoint policies')
C_VPCE_AP = cite('IAM-AP', 'VPC endpoint policies', 'policies_vpc-endpoint')
C_COND_ABSENT = cite('IAM-COND', 'Introductory note on missing condition keys (above "String condition operators")')
C_STRING = cite('IAM-COND', 'String condition operators', 'Conditions_String')
C_IFEXISTS = cite('IAM-COND', '...IfExists condition operators', 'Conditions_IfExists')
C_NULL = cite('IAM-COND', 'Condition operator to check existence of condition keys', 'Conditions_Null')
C_NUMERIC = cite('IAM-COND', 'Numeric condition operators', 'Conditions_Numeric')
C_DATE = cite('IAM-COND', 'Date condition operators', 'Conditions_Date')
C_IP = cite('IAM-COND', 'IP address condition operators', 'Conditions_IPAddress')
C_BOOL = cite('IAM-COND', 'Boolean condition operators', 'Conditions_Boolean')
C_ARN = cite('IAM-COND', 'Amazon Resource Name (ARN) condition operators', 'Conditions_ARN')
C_MULTI = cite('IAM-MULTI', 'Evaluation logic for multiple context keys or values', 'reference_policies_multiple-conditions-eval')
C_NOR = cite('IAM-MULTI', 'Evaluation logic for negated matching condition operators', 'reference_policies_multiple-conditions-negated-matching-eval')
C_ANY = cite('IAM-MV', 'ForAnyValue', 'reference_policies_condition-foranyvalue')
C_ALL = cite('IAM-MV', 'ForAllValues', 'reference_policies_condition-forallvalues')
C_ACTION = cite('IAM-ACTION', 'IAM JSON policy elements: Action')
C_RES = cite('IAM-RESOURCE', 'IAM JSON policy elements: Resource; Using wildcards in resource ARNs', 'reference_policies_elements_resource_wildcards')
C_KMS = cite('KMS-KP', 'Key policies in AWS KMS')
C_KMS_DEF = cite('KMS-DEF', 'Allows access to the AWS account and enables IAM policies', 'key-policy-default-allow-root-enable-iam')
C_PRIN_ACCOUNT = cite('IAM-PRIN', 'AWS account principals')
C_ROLEUSER = cite('IAM-ROLEUSER', 'Creating an IAM role (console) / (AWS CLI)')
C_EFFECT = cite('IAM-EFFECT', 'IAM JSON policy elements: Effect')
C_GRAMMAR = cite('IAM-GRAMMAR', 'Policy grammar notes')
C_VALIDATOR = cite('IAM-VALIDATOR', 'Validation scope')
C_REQ = cite('STRATOVIGIL-G4B', 'Error/unsupported distinguishable; unknown evidence never becomes a decision')
C_KEYS = cite('IAM-KEYS', 'Per-key data type and value type', None)

SEND = 'sqs:SendMessage'

# ---------------------------------------------------------------- core decision
v('CORE-01', 'Same-account identity Allow, no other policy', ['C1-strict-concrete', 'C3-identity'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, Q))]},
  {**ALLOW, 'decisive': [{'policyClass': 'identity', 'sid': 'AllowSend'}]},
  'Within one account an Allow in either the identity-based or the resource-based policy suffices when no Deny applies.',
  [C_SAME_ACCOUNT, C_UNION])
v('CORE-02', 'No applicable policy', ['C1-strict-concrete'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': []}, DENY_I,
  'All requests are implicitly denied by default.', [C_DEFAULT_DENY])
v('CORE-03', 'Identity Allow and identity Deny for the same request', ['C1-strict-concrete', 'C3-identity', 'C7-attribution'], True, 'explicit',
  req(USER, SEND, Q, A),
  {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, Q)), ident('Guard', stmt('DenySend', 'Deny', SEND, Q))]},
  {**DENY_E, 'decisive': [{'policyClass': 'identity', 'sid': 'DenySend'}]},
  'An explicit Deny overrides an explicit Allow.', [C_EXPLICIT_DENY])
v('CORE-04', 'Allow for a different action only', ['C1-strict-concrete'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('Recv', stmt('AllowReceive', 'Allow', 'sqs:ReceiveMessage', Q))]}, DENY_I,
  'No statement matches the requested action, so no Allow applies; default implicit deny.', [C_DEFAULT_DENY])
v('CORE-05', 'Allow for a different resource only', ['C1-strict-concrete'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, Q2))]}, DENY_I,
  'No statement matches the requested resource; default implicit deny.', [C_DEFAULT_DENY])
v('CORE-06', 'Action name matching is case-insensitive', ['C1-strict-concrete'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('Send', stmt('AllowSend', 'Allow', 'SQS:sendmessage', Q))]}, ALLOW,
  'The service prefix and the action name are case insensitive.', [C_ACTION])
v('CORE-07', 'Action wildcard', ['C1-strict-concrete'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('Send', stmt('AllowSendStar', 'Allow', 'sqs:Send*', Q))]}, ALLOW,
  'Wildcards (* or ?) may be used as part of the action name.', [C_ACTION])
v('CORE-08', 'Resource ARN wildcard within a segment', ['C1-strict-concrete'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, f'arn:aws:sqs:us-east-1:{A}:ord*'))]}, ALLOW,
  'Wildcards (* and ?) may be used within the individual segments of an ARN.', [C_RES])
v('CORE-09', 'NotAction with Allow matches an unlisted action', ['C1-strict-concrete'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('NA', stmt('AllowAllButDelete', 'Allow', None, Q, not_action=['sqs:DeleteQueue']))]}, ALLOW,
  'NotAction with Allow matches every applicable action except the listed ones.', [cite('IAM-NOTACTION', 'NotAction with Allow')])
v('CORE-10', 'NotAction with Allow does not match a listed action', ['C1-strict-concrete'], True, 'derived',
  req(USER, 'sqs:DeleteQueue', Q, A), {'identity': [ident('NA', stmt('AllowAllButDelete', 'Allow', None, Q, not_action=['sqs:DeleteQueue']))]}, DENY_I,
  'The listed action is not matched by the statement; no other Allow applies, so the default implicit deny holds.',
  [cite('IAM-NOTACTION', 'NotAction with Allow'), C_DEFAULT_DENY])
v('CORE-11', 'NotResource with Allow matches an unlisted resource', ['C1-strict-concrete'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('NR', stmt('AllowAllButAudit', 'Allow', SEND, None, not_resource=[Q2]))]}, ALLOW,
  'NotResource matches every resource except those listed.', [cite('IAM-NOTRESOURCE', 'NotResource with other elements')])
v('CORE-12', 'NotResource with Allow does not match a listed resource', ['C1-strict-concrete'], True, 'derived',
  req(USER, SEND, Q2, A), {'identity': [ident('NR', stmt('AllowAllButAudit', 'Allow', SEND, None, not_resource=[Q2]))]}, DENY_I,
  'The listed resource is not matched; no other Allow applies, so the default implicit deny holds.',
  [cite('IAM-NOTRESOURCE', 'NotResource with other elements'), C_DEFAULT_DENY])
v('CORE-13', 'IAM user name in a Resource ARN is case sensitive', ['C1-strict-concrete'], True, 'explicit',
  req(USER, 'iam:GetUser', f'arn:aws:iam::{A}:user/alice', A),
  {'identity': [ident('GetUser', stmt('AllowGetUser', 'Allow', 'iam:GetUser', f'arn:aws:iam::{A}:user/Alice'))]}, DENY_I,
  'In the Resource element the IAM user name is case sensitive, so user/Alice does not match user/alice.', [C_RES, C_DEFAULT_DENY])

# ---------------------------------------------------------------- same account, resource policies
v('RES-01', 'Same-account resource policy names the IAM user; no identity policy', ['C3-resource', 'C4-account'], True, 'explicit',
  req(USER, SEND, Q, A),
  {'identity': [], 'resource': pol(stmt('QueueAllowAlice', 'Allow', SEND, Q, principal={'AWS': USER}))},
  {**ALLOW, 'decisive': [{'policyClass': 'resource', 'sid': 'QueueAllowAlice'}]},
  'Within one account, an Allow in the resource-based policy for the principal is sufficient for most resources.',
  [C_SAME_ACCOUNT, cite('IAM-DA', 'How AWS enforcement code logic evaluates requests to allow or deny access (Resource-based policies)')])
v('RES-02', 'Same-account resource Allow, identity explicit Deny', ['C3-resource', 'C4-account'], True, 'explicit',
  req(USER, SEND, Q, A),
  {'identity': [ident('Guard', stmt('DenySend', 'Deny', SEND, Q))],
   'resource': pol(stmt('QueueAllowAlice', 'Allow', SEND, Q, principal={'AWS': USER}))},
  DENY_E, 'An explicit deny in either policy overrides the allow.', [C_UNION])
v('RES-03', 'Same-account resource explicit Deny, identity Allow', ['C3-resource', 'C4-account', 'C7-attribution'], True, 'explicit',
  req(USER, SEND, Q, A),
  {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, Q))],
   'resource': pol(stmt('QueueDenyAll', 'Deny', SEND, Q, principal='*'))},
  {**DENY_E, 'decisive': [{'policyClass': 'resource', 'sid': 'QueueDenyAll'}]},
  'An explicit deny in either policy overrides the allow.', [C_UNION])
v('RES-04', 'Same-account resource policy names the account principal; no identity policy', ['C3-resource', 'C4-account'], False, 'ambiguous',
  req(USER, SEND, Q, A),
  {'identity': [], 'resource': pol(stmt('QueueAllowAccount', 'Allow', SEND, Q, principal={'AWS': f'arn:aws:iam::{A}:root'}))},
  DENY_I,
  'The access-policies example states that when a policy trusts only the account, users must still be granted permissions; '
  'the same page also states that a same-account resource-based grant needs no identity policy. Documentation is ambiguous: diagnostic only.',
  [cite('IAM-AP', 'Resource-based policies; Examples of JSON policy syntax'), C_PRIN_ACCOUNT])

# ---------------------------------------------------------------- cross-account
v('XACCT-01', 'Cross-account: identity Allow and resource Allow naming the role', ['C4-account', 'C3-resource'], True, 'explicit',
  req(SESSION, SEND, QB, B),
  {'identity': [ident('Send', stmt('AllowSendShared', 'Allow', SEND, QB))],
   'resource': pol(stmt('SharedAllowAppRole', 'Allow', SEND, QB, principal={'AWS': ROLE}))},
  ALLOW, 'A cross-account request is allowed only if both the identity-based and the resource-based evaluation allow it.', [C_XA])
v('XACCT-02', 'Cross-account: identity Allow only', ['C4-account'], True, 'explicit',
  req(SESSION, SEND, QB, B), {'identity': [ident('Send', stmt('AllowSendShared', 'Allow', SEND, QB))]}, DENY_I,
  'Without an Allow in the resource-based policy of the trusting account the cross-account request is not allowed.', [C_XA])
v('XACCT-03', 'Cross-account: resource Allow only', ['C4-account'], True, 'explicit',
  req(SESSION, SEND, QB, B),
  {'identity': [], 'resource': pol(stmt('SharedAllowAppRole', 'Allow', SEND, QB, principal={'AWS': ROLE}))}, DENY_I,
  'Without an Allow in the identity-based policy of the trusted account the cross-account request is not allowed.', [C_XA])
v('XACCT-04', 'Cross-account: both Allow, resource explicit Deny', ['C4-account', 'C7-attribution'], True, 'explicit',
  req(SESSION, SEND, QB, B),
  {'identity': [ident('Send', stmt('AllowSendShared', 'Allow', SEND, QB))],
   'resource': pol(stmt('SharedAllowAppRole', 'Allow', SEND, QB, principal={'AWS': ROLE}),
                   stmt('SharedDenyAll', 'Deny', SEND, QB, principal='*'))},
  {**DENY_E, 'decisive': [{'policyClass': 'resource', 'sid': 'SharedDenyAll'}]},
  'An explicit deny in any applicable policy overrides any allow.', [C_EXPLICIT_DENY, C_XA])
v('XACCT-05', 'Cross-account: resource policy trusts the whole requesting account, identity Allow', ['C4-account'], True, 'explicit',
  req(SESSION, SEND, QB, B),
  {'identity': [ident('Send', stmt('AllowSendShared', 'Allow', SEND, QB))],
   'resource': pol(stmt('SharedAllowAccountA', 'Allow', SEND, QB, principal={'AWS': f'arn:aws:iam::{A}:root'}))},
  ALLOW, 'The account principal delegates to the account; the identity in that account must then be granted access, which it is.',
  [C_PRIN_ACCOUNT, C_XA])
v('XACCT-06', 'Cross-account S3: bucket policy names the role, identity Allow', ['C4-account', 'C3-resource'], True, 'explicit',
  req(SESSION, 's3:GetObject', OBJ_B, B),
  {'identity': [ident('Get', stmt('AllowGet', 'Allow', 's3:GetObject', OBJ_B))],
   'resource': pol(stmt('BucketAllowAppRole', 'Allow', 's3:GetObject', 'arn:aws:s3:::example-shared-bucket/*', principal={'AWS': ROLE}))},
  ALLOW, 'Both the identity-based and the resource-based evaluations allow the cross-account request.', [C_XA])
v('XACCT-07', 'Cross-account S3: identity Allow only', ['C4-account'], True, 'explicit',
  req(SESSION, 's3:GetObject', OBJ_B, B),
  {'identity': [ident('Get', stmt('AllowGet', 'Allow', 's3:GetObject', OBJ_B))]}, DENY_I,
  'Without a bucket policy Allow the cross-account request is not allowed.', [C_XA])
v('XACCT-08', 'Same-account S3: identity Allow, no bucket policy', ['C1-strict-concrete', 'C4-account'], True, 'explicit',
  req(SESSION, 's3:GetObject', OBJ_A, A),
  {'identity': [ident('Get', stmt('AllowGet', 'Allow', 's3:GetObject', OBJ_A))]}, ALLOW,
  'Within one account an identity-based Allow suffices when no Deny applies.', [C_SAME_ACCOUNT])

# ---------------------------------------------------------------- KMS and STS exceptions
KP_OTHER = pol(stmt('KeyAdminOnly', 'Allow', 'kms:*', '*', principal={'AWS': f'arn:aws:iam::{A}:role/KeyAdmin'}))
KP_ROOT = pol(stmt('EnableIamPolicies', 'Allow', 'kms:*', '*', principal={'AWS': f'arn:aws:iam::{A}:root'}))
v('KMS-01', 'KMS: identity Allow, key policy does not enable IAM policies', ['C3-resource', 'C4-account'], True, 'explicit',
  req(USER, 'kms:Decrypt', KEY, A),
  {'identity': [ident('Decrypt', stmt('AllowDecrypt', 'Allow', 'kms:Decrypt', KEY))], 'resource': KP_OTHER}, DENY_I,
  'Unless the key policy explicitly allows it, IAM policies cannot allow access to a KMS key.', [C_KMS, C_KMS_DEF])
v('KMS-02', 'KMS: key policy enables IAM policies, identity Allow', ['C3-resource', 'C4-account'], True, 'explicit',
  req(USER, 'kms:Decrypt', KEY, A),
  {'identity': [ident('Decrypt', stmt('AllowDecrypt', 'Allow', 'kms:Decrypt', KEY))], 'resource': KP_ROOT}, ALLOW,
  'The account statement in the key policy lets IAM policies delegate access; the identity policy allows the action.', [C_KMS_DEF])
v('KMS-03', 'KMS: key policy enables IAM policies, no identity Allow', ['C3-resource', 'C4-account'], True, 'explicit',
  req(USER, 'kms:Decrypt', KEY, A), {'identity': [], 'resource': KP_ROOT}, DENY_I,
  'The account statement does not itself give any IAM principal permission to use the key.', [C_KMS_DEF])
v('KMS-04', 'KMS: key policy enables IAM policies, identity explicit Deny', ['C3-resource'], True, 'explicit',
  req(USER, 'kms:Decrypt', KEY, A),
  {'identity': [ident('Decrypt', stmt('AllowDecrypt', 'Allow', 'kms:Decrypt', KEY)), ident('Guard', stmt('DenyDecrypt', 'Deny', 'kms:Decrypt', KEY))],
   'resource': KP_ROOT}, DENY_E,
  'IAM policies that deny access to the key are still effective.', [C_KMS_DEF])
v('STS-01', 'AssumeRole: identity Allow, trust policy does not name the caller or its account', ['C3-resource', 'C4-account'], True, 'explicit',
  req(USER, 'sts:AssumeRole', TARGET_ROLE, A),
  {'identity': [ident('Assume', stmt('AllowAssume', 'Allow', 'sts:AssumeRole', TARGET_ROLE))],
   'resource': pol(stmt('TrustOtherRole', 'Allow', 'sts:AssumeRole', None, principal={'AWS': f'arn:aws:iam::{A}:role/Deployer'}))}, DENY_I,
  'Role trust policies are an exception to same-account union logic: they must explicitly allow access for principals.',
  [cite('IAM-DA', 'How AWS enforcement code logic evaluates requests to allow or deny access (Resource-based policies)')])
v('STS-02', 'AssumeRole: trust policy trusts the account, identity Allow', ['C3-resource', 'C4-account'], True, 'explicit',
  req(USER, 'sts:AssumeRole', TARGET_ROLE, A),
  {'identity': [ident('Assume', stmt('AllowAssume', 'Allow', 'sts:AssumeRole', TARGET_ROLE))],
   'resource': pol(stmt('TrustAccount', 'Allow', 'sts:AssumeRole', None, principal={'AWS': f'arn:aws:iam::{A}:root'}))}, ALLOW,
  'A trust policy naming the account root lets users of the account assume the role when their identity policy grants sts:AssumeRole on the role.',
  [C_ROLEUSER, C_PRIN_ACCOUNT])
v('STS-03', 'AssumeRole: trust policy trusts the account, no identity Allow', ['C3-resource', 'C4-account'], True, 'explicit',
  req(USER, 'sts:AssumeRole', TARGET_ROLE, A),
  {'identity': [], 'resource': pol(stmt('TrustAccount', 'Allow', 'sts:AssumeRole', None, principal={'AWS': f'arn:aws:iam::{A}:root'}))}, DENY_I,
  'Trusting the account requires an administrator to also grant the identity permission to assume the role.',
  [C_ROLEUSER, C_PRIN_ACCOUNT])
v('STS-04', 'AssumeRole: trust policy names the user directly, no identity policy', ['C3-resource', 'C4-account'], True, 'derived',
  req(USER, 'sts:AssumeRole', TARGET_ROLE, A),
  {'identity': [], 'resource': pol(stmt('TrustAlice', 'Allow', 'sts:AssumeRole', None, principal={'AWS': USER}))}, ALLOW,
  'Resource-based policies that grant permissions to an IAM user ARN are not limited by an implicit deny in an identity-based policy; '
  'the trust policy explicitly allows this principal.',
  [cite('IAM-DA', 'How AWS enforcement code logic evaluates requests to allow or deny access (Resource-based policies: IAM user)')])

# ---------------------------------------------------------------- permissions boundary
PB_SEND = {'name': 'BoundarySend', 'document': pol(stmt('BoundaryAllowSend', 'Allow', SEND, '*'))}
PB_OTHER = {'name': 'BoundaryReceive', 'document': pol(stmt('BoundaryAllowReceive', 'Allow', 'sqs:ReceiveMessage', '*'))}
PB_DENY = {'name': 'BoundaryDeny', 'document': pol(stmt('BoundaryAllowAll', 'Allow', '*', '*'), stmt('BoundaryDenySend', 'Deny', SEND, '*'))}
v('PB-01', 'Boundary allows, identity allows', ['C3-boundary'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, Q))], 'permissionsBoundary': [PB_SEND]}, ALLOW,
  'Effective permissions are the intersection of identity-based policy and boundary.', [C_BND])
v('PB-02', 'Boundary does not allow, identity allows', ['C3-boundary'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, Q))], 'permissionsBoundary': [PB_OTHER]}, DENY_I,
  'Effective permissions are the intersection of identity-based policy and boundary.', [C_BND])
v('PB-03', 'Boundary allows, no identity Allow', ['C3-boundary'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [], 'permissionsBoundary': [PB_SEND]}, DENY_I,
  'A boundary limits permissions but does not provide permissions on its own.', [C_BND])
v('PB-04', 'Boundary explicit Deny', ['C3-boundary', 'C7-attribution'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, Q))], 'permissionsBoundary': [PB_DENY]},
  {**DENY_E, 'decisive': [{'policyClass': 'permissionsBoundary', 'sid': 'BoundaryDenySend'}]},
  'An explicit deny in either of these policies overrides the allow.', [C_BND])
v('PB-05', 'Same-account resource policy names the user; boundary does not allow; no identity policy', ['C3-boundary', 'C3-resource'], True, 'explicit',
  req(USER, SEND, Q, A),
  {'identity': [], 'permissionsBoundary': [PB_OTHER], 'resource': pol(stmt('QueueAllowAlice', 'Allow', SEND, Q, principal={'AWS': USER}))},
  ALLOW, 'Resource-based policies granting permissions to an IAM user ARN are not limited by an implicit deny in a permissions boundary.',
  [cite('IAM-DA', 'How AWS enforcement code logic evaluates requests to allow or deny access (Resource-based policies: IAM user)'), C_BND])
v('PB-06', 'Same-account resource policy names the role ARN; boundary does not allow', ['C3-boundary', 'C3-resource'], True, 'explicit',
  req(SESSION, SEND, Q, A),
  {'identity': [], 'permissionsBoundary': [PB_OTHER], 'resource': pol(stmt('QueueAllowRole', 'Allow', SEND, Q, principal={'AWS': ROLE}))},
  DENY_I, 'Resource-based policies granting permissions to an IAM role ARN are limited by an implicit deny in a permissions boundary.',
  [cite('IAM-DA', 'How AWS enforcement code logic evaluates requests to allow or deny access (Resource-based policies: IAM role)'), C_BND])
v('PB-07', 'Same-account resource policy names the role session ARN; boundary does not allow', ['C3-boundary', 'C3-resource'], True, 'explicit',
  req(SESSION, SEND, Q, A),
  {'identity': [], 'permissionsBoundary': [PB_OTHER], 'resource': pol(stmt('QueueAllowSession', 'Allow', SEND, Q, principal={'AWS': SESSION}))},
  ALLOW, 'Resource-based policies granting permissions directly to the assumed-role session are not limited by an implicit deny in a permissions boundary.',
  [cite('IAM-DA', 'How AWS enforcement code logic evaluates requests to allow or deny access (Resource-based policies: IAM role session)')])
v('PB-08', 'Same-account resource policy names the user; boundary explicit Deny', ['C3-boundary', 'C3-resource'], True, 'explicit',
  req(USER, SEND, Q, A),
  {'identity': [], 'permissionsBoundary': [PB_DENY], 'resource': pol(stmt('QueueAllowAlice', 'Allow', SEND, Q, principal={'AWS': USER}))},
  DENY_E, 'Only an implicit deny is bypassed; an explicit deny in any applicable policy overrides any allow.', [C_EXPLICIT_DENY, C_BND])

# ---------------------------------------------------------------- session policies
SP_SEND = pol(stmt('SessionAllowSend', 'Allow', SEND, '*'))
SP_OTHER = pol(stmt('SessionAllowReceive', 'Allow', 'sqs:ReceiveMessage', '*'))
v('SESS-01', 'Session policy allows, identity allows', ['C3-session'], True, 'explicit',
  req(SESSION, SEND, Q, A), {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, Q))], 'session': SP_SEND}, ALLOW,
  'Session permissions are the intersection of the identity-based policy and the session policy.', [C_SESSION])
v('SESS-02', 'Session policy does not allow, identity allows', ['C3-session'], True, 'explicit',
  req(SESSION, SEND, Q, A), {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, Q))], 'session': SP_OTHER}, DENY_I,
  'Session permissions are the intersection of the identity-based policy and the session policy.', [C_SESSION])
v('SESS-03', 'Session policy allows, no identity Allow', ['C3-session'], True, 'explicit',
  req(SESSION, SEND, Q, A), {'identity': [], 'session': SP_SEND}, DENY_I,
  'Session policies limit permissions; they do not grant permissions on their own.', [C_SESSION])
v('SESS-04', 'Resource policy names the session ARN; session policy does not allow; no identity Allow', ['C3-session', 'C3-resource'], True, 'explicit',
  req(SESSION, SEND, Q, A),
  {'identity': [], 'session': SP_OTHER, 'resource': pol(stmt('QueueAllowSession', 'Allow', SEND, Q, principal={'AWS': SESSION}))},
  ALLOW, 'When the resource-based policy specifies the session ARN, its permissions are not limited by the session policy.', [C_SESSION])
v('SESS-05', 'Resource policy names the role ARN; session policy does not allow; identity allows', ['C3-session', 'C3-resource'], True, 'explicit',
  req(SESSION, SEND, Q, A),
  {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, Q))], 'session': SP_OTHER,
   'resource': pol(stmt('QueueAllowRole', 'Allow', SEND, Q, principal={'AWS': ROLE}))},
  DENY_I, 'When the resource-based policy specifies the role ARN, the session policy limits the total permissions granted.', [C_SESSION])
v('SESS-06', 'Session policy explicit Deny', ['C3-session'], True, 'explicit',
  req(SESSION, SEND, Q, A),
  {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, Q))],
   'session': pol(stmt('SessionAllowAll', 'Allow', '*', '*'), stmt('SessionDenySend', 'Deny', SEND, '*'))}, DENY_E,
  'An explicit deny in any applicable policy overrides any allow.', [C_EXPLICIT_DENY])


# ---------------------------------------------------------------- SCP
def scp(*levels):
    return [{'level': name, 'policies': [{'name': f'{name}-{i}', 'document': d} for i, d in enumerate(docs)]} for name, docs in levels]


SEND_ID = [ident('Send', stmt('AllowSend', 'Allow', SEND, Q))]
v('SCP-01', 'SCP allows at every level, identity allows', ['C3-scp'], True, 'explicit',
  req(USER, SEND, Q, A),
  {'identity': SEND_ID, 'scp': scp(('r-root', [FULL_ACCESS_SCP]), ('ou-team', [FULL_ACCESS_SCP]), (A, [FULL_ACCESS_SCP]))}, ALLOW,
  'An explicit Allow at every level from the root to the account, plus an identity Allow, allows the request.', [C_SCP_ALLOW])
v('SCP-02', 'SCP lacks an Allow at the OU level', ['C3-scp'], True, 'explicit',
  req(USER, SEND, Q, A),
  {'identity': SEND_ID, 'scp': scp(('r-root', [FULL_ACCESS_SCP]), ('ou-team', [pol(stmt('OnlyS3', 'Allow', 's3:*'))]), (A, [FULL_ACCESS_SCP]))},
  DENY_I, 'There must be an explicit Allow at every level; SCP evaluation is deny-by-default.', [C_SCP_ALLOW])
v('SCP-03', 'SCP explicit Deny at the account level', ['C3-scp', 'C7-attribution'], True, 'explicit',
  req(USER, SEND, Q, A),
  {'identity': SEND_ID, 'scp': scp(('r-root', [FULL_ACCESS_SCP]), ('ou-team', [FULL_ACCESS_SCP]),
                                   (A, [FULL_ACCESS_SCP, pol(stmt('ScpDenySend', 'Deny', SEND))]))},
  {**DENY_E, 'decisive': [{'policyClass': 'scp', 'sid': 'ScpDenySend'}]},
  'Any SCP from the root through each OU to the account can deny a permission.', [C_SCP_DENY])
v('SCP-04', 'SCP allows everywhere, no identity Allow', ['C3-scp'], True, 'explicit',
  req(USER, SEND, Q, A),
  {'identity': [], 'scp': scp(('r-root', [FULL_ACCESS_SCP]), (A, [FULL_ACCESS_SCP]))}, DENY_I,
  'An SCP never grants permissions.', [C_SCP_GRANT])

# ---------------------------------------------------------------- RCP
RCP_ORG_GUARD = pol(stmt('RcpDenyOutsideOrg', 'Deny', 'sqs:*', '*', principal='*',
                         condition={'StringNotEquals': {'aws:PrincipalOrgID': ORG}}))


def rcp(*levels):
    return [{'level': name, 'policies': [RCP_FULL] + [{'name': f'{name}-custom-{i}', 'document': d} for i, d in enumerate(docs)]}
            for name, docs in levels]


v('RCP-01', 'RCP denies principals outside the organization', ['C3-rcp', 'C5-operators', 'C7-attribution'], True, 'explicit',
  req(USER, SEND, Q, A, {'aws:PrincipalOrgID': present(OTHER_ORG)}),
  {'identity': SEND_ID, 'rcp': rcp(('r-root', []), (A, [RCP_ORG_GUARD]))},
  {**DENY_E, 'decisive': [{'policyClass': 'rcp', 'sid': 'RcpDenyOutsideOrg'}]},
  'An explicit deny in any applicable RCP overrides an allow in other policies; StringNotEquals matches a different value.',
  [C_RCP_DENY, C_RCP, C_STRING])
v('RCP-02', 'RCP guard does not match a principal inside the organization', ['C3-rcp', 'C5-operators'], True, 'explicit',
  req(USER, SEND, Q, A, {'aws:PrincipalOrgID': present(ORG)}),
  {'identity': SEND_ID, 'rcp': rcp(('r-root', []), (A, [RCP_ORG_GUARD]))}, ALLOW,
  'The negated condition is false for the matching organization ID, so the RCP Deny does not apply; RCPFullAWSAccess does not restrict.',
  [C_RCP, C_STRING, C_RCPSYN])
v('RCP-03', 'RCP guard with the organization ID key absent', ['C3-rcp', 'C2-absent-unknown', 'C5-operators'], True, 'explicit',
  req(USER, SEND, Q, A, {'aws:PrincipalOrgID': ABSENT}),
  {'identity': SEND_ID, 'rcp': rcp(('r-root', []), (A, [RCP_ORG_GUARD]))}, DENY_E,
  'For a negated operator with the key not present, the condition is true; the RCP Deny applies.', [C_COND_ABSENT, C_RCP_DENY])
v('RCP-04', 'RCPs never grant permissions', ['C3-rcp'], True, 'explicit',
  req(USER, SEND, Q, A, {'aws:PrincipalOrgID': present(ORG)}),
  {'identity': [], 'rcp': rcp(('r-root', []), (A, [RCP_ORG_GUARD]))}, DENY_I,
  'An RCP never grants permissions.', [C_RCP])

# ---------------------------------------------------------------- VPC endpoint
VPCE_SEND = {'name': 'EndpointSend', 'document': pol(stmt('EndpointAllowSend', 'Allow', SEND, '*', principal='*'))}
VPCE_OTHER = {'name': 'EndpointReceive', 'document': pol(stmt('EndpointAllowReceive', 'Allow', 'sqs:ReceiveMessage', '*', principal='*'))}
VPCE_DENY = {'name': 'EndpointDeny', 'document': pol(stmt('EndpointAllowAll', 'Allow', '*', '*', principal='*'),
                                                     stmt('EndpointDenySend', 'Deny', SEND, '*', principal='*'))}
v('VPCE-01', 'Endpoint policy allows, identity allows', ['C3-vpce'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': SEND_ID, 'vpcEndpoint': [VPCE_SEND]}, ALLOW,
  'Requests through the endpoint must be allowed by the endpoint policy and by the other applicable policies.', [C_VPCE, C_VPCE_AP])
v('VPCE-02', 'Endpoint policy does not allow, identity allows', ['C3-vpce'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': SEND_ID, 'vpcEndpoint': [VPCE_OTHER]}, DENY_I,
  'Endpoint policies act as an additional access boundary for traffic that traverses the endpoint.', [C_VPCE_AP])
v('VPCE-03', 'Endpoint policy explicit Deny', ['C3-vpce', 'C7-attribution'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': SEND_ID, 'vpcEndpoint': [VPCE_DENY]},
  {**DENY_E, 'decisive': [{'policyClass': 'vpcEndpoint', 'sid': 'EndpointDenySend'}]},
  'An explicit deny in any applicable policy overrides any allow.', [C_EXPLICIT_DENY, C_VPCE_AP])
v('VPCE-04', 'Endpoint policy allows, no identity Allow', ['C3-vpce'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [], 'vpcEndpoint': [VPCE_SEND]}, DENY_I,
  'An endpoint policy does not override or replace identity-based policies.', [C_VPCE])


# ---------------------------------------------------------------- condition operators (strict, concrete)
def cond_vec(id, title, condition, context, expected, rationale, citations, caps=None, effect='Allow', oracle='explicit'):
    statements = [stmt('Conditional', effect, SEND, Q, condition=condition)]
    if effect == 'Deny':
        statements.insert(0, stmt('AllowSend', 'Allow', SEND, Q))
    v(id, title, caps or ['C5-operators', 'C1-strict-concrete'], True, oracle,
      req(USER, SEND, Q, A, context), {'identity': [ident('Cond', *statements)]}, expected, rationale, citations)


TEAM = 'aws:PrincipalTag/team'
cond_vec('OP-01', 'StringEquals exact match', {'StringEquals': {TEAM: 'blue'}}, {TEAM: present('blue')}, ALLOW,
         'StringEquals is exact, case-sensitive matching.', [C_STRING])
cond_vec('OP-02', 'StringEquals is case sensitive', {'StringEquals': {TEAM: 'blue'}}, {TEAM: present('Blue')}, DENY_I,
         'StringEquals is exact, case-sensitive matching.', [C_STRING])
cond_vec('OP-03', 'StringEqualsIgnoreCase ignores case', {'StringEqualsIgnoreCase': {TEAM: 'blue'}}, {TEAM: present('Blue')}, ALLOW,
         'StringEqualsIgnoreCase is exact matching ignoring case.', [C_STRING])
cond_vec('OP-04', 'StringLike multi-character wildcard', {'StringLike': {TEAM: 'app-*'}}, {TEAM: present('app-prod')}, ALLOW,
         'StringLike values can include multi-character match wildcards (*).', [C_STRING])
cond_vec('OP-05', 'StringLike single-character wildcard', {'StringLike': {TEAM: 'app-?'}}, {TEAM: present('app-12')}, DENY_I,
         'The ? wildcard matches exactly one character.', [C_STRING])
cond_vec('OP-06', 'StringEquals with the key absent', {'StringEquals': {TEAM: 'blue'}}, {TEAM: ABSENT}, DENY_I,
         'If the key is not present in the request context, the values do not match and the condition is false.',
         [C_COND_ABSENT], ['C5-operators', 'C2-absent-unknown'])
cond_vec('OP-07', 'StringNotEquals in an Allow with the key absent', {'StringNotEquals': {TEAM: 'red'}}, {TEAM: ABSENT}, ALLOW,
         'For negated operators with the key not present, the condition is true.', [C_COND_ABSENT], ['C5-operators', 'C2-absent-unknown'])
cond_vec('OP-08', 'StringNotEquals in a Deny with the key absent', {'StringNotEquals': {TEAM: 'blue'}}, {TEAM: ABSENT}, DENY_E,
         'For negated operators with the key not present, the condition is true, so the Deny applies.',
         [C_COND_ABSENT], ['C5-operators', 'C2-absent-unknown'], effect='Deny')
cond_vec('OP-09', 'StringEqualsIfExists with the key absent', {'StringEqualsIfExists': {TEAM: 'blue'}}, {TEAM: ABSENT}, ALLOW,
         'With ...IfExists, a key not present in the request context makes the condition true.', [C_IFEXISTS], ['C5-operators', 'C2-absent-unknown'])
cond_vec('OP-10', 'StringEqualsIfExists with a non-matching present key', {'StringEqualsIfExists': {TEAM: 'blue'}}, {TEAM: present('red')}, DENY_I,
         'When the key is present, ...IfExists evaluates the condition as specified.', [C_IFEXISTS])
cond_vec('OP-11', 'Null true with the key absent', {'Null': {TEAM: 'true'}}, {TEAM: ABSENT}, ALLOW,
         'Null "true" means the key does not exist.', [C_NULL], ['C5-operators', 'C2-absent-unknown'])
cond_vec('OP-12', 'Null true with the key present', {'Null': {TEAM: 'true'}}, {TEAM: present('blue')}, DENY_I,
         'Null "true" means the key does not exist; it exists here.', [C_NULL])
cond_vec('OP-13', 'Null false with the key absent', {'Null': {TEAM: 'false'}}, {TEAM: ABSENT}, DENY_I,
         'Null "false" means the key exists and is not null; it does not exist here.', [C_NULL], ['C5-operators', 'C2-absent-unknown'])
MFA_AGE = 'aws:MultiFactorAuthAge'
cond_vec('OP-14', 'NumericLessThan satisfied', {'NumericLessThan': {MFA_AGE: '3600'}}, {MFA_AGE: present('300')}, ALLOW,
         'NumericLessThan is "less than" matching; aws:MultiFactorAuthAge is numeric.', [C_NUMERIC, C_KEYS])
cond_vec('OP-15', 'NumericLessThan not satisfied', {'NumericLessThan': {MFA_AGE: '3600'}}, {MFA_AGE: present('7200')}, DENY_I,
         'NumericLessThan is "less than" matching.', [C_NUMERIC])
NOW = 'aws:CurrentTime'
cond_vec('OP-16', 'DateGreaterThan satisfied', {'DateGreaterThan': {NOW: '2026-01-01T00:00:00Z'}}, {NOW: present('2026-06-01T00:00:00Z')}, ALLOW,
         'DateGreaterThan matches after a specific date and time.', [C_DATE])
cond_vec('OP-17', 'DateGreaterThan not satisfied', {'DateGreaterThan': {NOW: '2026-01-01T00:00:00Z'}}, {NOW: present('2025-06-01T00:00:00Z')}, DENY_I,
         'DateGreaterThan matches after a specific date and time.', [C_DATE])
IP = 'aws:SourceIp'
cond_vec('OP-18', 'IpAddress inside the CIDR range', {'IpAddress': {IP: '203.0.113.0/24'}}, {IP: present('203.0.113.10')}, ALLOW,
         'IpAddress matches the specified CIDR range.', [C_IP])
cond_vec('OP-19', 'IpAddress outside the CIDR range', {'IpAddress': {IP: '203.0.113.0/24'}}, {IP: present('198.51.100.10')}, DENY_I,
         'IpAddress matches the specified CIDR range.', [C_IP])
cond_vec('OP-20', 'IpAddress without a prefix defaults to /32', {'IpAddress': {IP: '203.0.113.10'}}, {IP: present('203.0.113.11')}, DENY_I,
         'Without a prefix the value is a single /32 address.', [C_IP])
cond_vec('OP-21', 'NotIpAddress outside the range', {'NotIpAddress': {IP: '203.0.113.0/24'}}, {IP: present('198.51.100.10')}, ALLOW,
         'NotIpAddress matches an address outside the range.', [C_IP])
MFA = 'aws:MultiFactorAuthPresent'
cond_vec('OP-22', 'Bool true matches', {'Bool': {MFA: 'true'}}, {MFA: present('true')}, ALLOW,
         'Bool is Boolean matching.', [C_BOOL])
cond_vec('OP-23', 'Bool true does not match false', {'Bool': {MFA: 'true'}}, {MFA: present('false')}, DENY_I,
         'Bool is Boolean matching.', [C_BOOL])
cond_vec('OP-24', 'Multiple values for one key are ORed', {'StringEquals': {TEAM: ['red', 'blue']}}, {TEAM: present('blue')}, ALLOW,
         'Multiple values for a single key are evaluated with logical OR.', [C_MULTI])
cond_vec('OP-25', 'Multiple keys are ANDed', {'StringEquals': {TEAM: 'blue'}, 'IpAddress': {IP: '203.0.113.0/24'}},
         {TEAM: present('blue'), IP: present('198.51.100.10')}, DENY_I,
         'Multiple condition operators are evaluated with logical AND.', [C_MULTI])
cond_vec('OP-26', 'Negated operator with multiple values is NOR (value listed)', {'StringNotEquals': {TEAM: ['red', 'blue']}}, {TEAM: present('blue')}, DENY_I,
         'Multiple values with a negated operator are evaluated with logical NOR.', [C_NOR])
cond_vec('OP-27', 'Negated operator with multiple values is NOR (value not listed)', {'StringNotEquals': {TEAM: ['red', 'blue']}}, {TEAM: present('green')}, ALLOW,
         'Multiple values with a negated operator are evaluated with logical NOR.', [C_NOR])
VIA = 'aws:CalledVia'
cond_vec('OP-28', 'ForAnyValue with one matching member', {'ForAnyValue:StringEquals': {VIA: 'cloudformation.amazonaws.com'}},
         {VIA: present(['athena.amazonaws.com', 'cloudformation.amazonaws.com'])}, ALLOW,
         'ForAnyValue is true when at least one context value matches.', [C_ANY])
cond_vec('OP-29', 'ForAnyValue with the key absent', {'ForAnyValue:StringEquals': {VIA: 'cloudformation.amazonaws.com'}}, {VIA: ABSENT}, DENY_I,
         'For ForAnyValue, if the key does not exist the condition returns false.', [C_ANY], ['C5-operators', 'C2-absent-unknown'])
cond_vec('OP-30', 'ForAllValues with a non-listed member', {'ForAllValues:StringEquals': {VIA: 'cloudformation.amazonaws.com'}},
         {VIA: present(['cloudformation.amazonaws.com', 'athena.amazonaws.com'])}, DENY_I,
         'ForAllValues is true only if every context value matches at least one policy value.', [C_ALL])
cond_vec('OP-31', 'ForAllValues with only listed members', {'ForAllValues:StringEquals': {VIA: ['cloudformation.amazonaws.com', 'athena.amazonaws.com']}},
         {VIA: present(['athena.amazonaws.com'])}, ALLOW,
         'ForAllValues is true when every context value matches.', [C_ALL])
cond_vec('OP-32', 'ForAllValues with the key absent', {'ForAllValues:StringEquals': {VIA: 'cloudformation.amazonaws.com'}}, {VIA: ABSENT}, ALLOW,
         'ForAllValues also returns true if there are no context keys in the request.', [C_ALL], ['C5-operators', 'C2-absent-unknown'])
SRC_ARN = 'aws:SourceArn'
cond_vec('OP-33', 'ArnLike with a wildcard', {'ArnLike': {SRC_ARN: f'arn:aws:sns:us-east-1:{A}:topic-*'}},
         {SRC_ARN: present(f'arn:aws:sns:us-east-1:{A}:topic-a')}, ALLOW,
         'ArnLike checks each colon-delimited component; components can include wildcards.', [C_ARN])
cond_vec('OP-34', 'ArnLike is case sensitive', {'ArnLike': {SRC_ARN: f'arn:aws:sns:us-east-1:{A}:topic-*'}},
         {SRC_ARN: present(f'arn:aws:sns:us-east-1:{A}:Topic-a')}, DENY_I,
         'ArnLike is case-sensitive matching of the ARN.', [C_ARN])
cond_vec('OP-35', 'ArnNotLike with the key absent', {'ArnNotLike': {SRC_ARN: f'arn:aws:sns:us-east-1:{A}:topic-*'}}, {SRC_ARN: ABSENT}, ALLOW,
         'For negated operators such as ArnNotLike with the key not present, the condition is true.', [C_COND_ABSENT, C_ARN],
         ['C5-operators', 'C2-absent-unknown'])

# ---------------------------------------------------------------- absent vs unknown (adapter boundary)
cond_vec('UNK-01', 'Allow conditioned on a key whose presence is unknown', {'StringEquals': {TEAM: 'blue'}}, {TEAM: UNKNOWN}, UNK,
         'If present with "blue" the request is allowed; if absent or different it is implicitly denied (OP-01, OP-06). '
         'With presence unknown, no decision follows from the documentation.', [C_STRING, C_COND_ABSENT], ['C2-absent-unknown'], oracle='derived')
cond_vec('UNK-02', 'Deny conditioned on a key whose presence is unknown, unconditional Allow',
         {'StringEquals': {TEAM: 'red'}}, {TEAM: UNKNOWN}, UNK,
         'If present with "red" the Deny applies; otherwise the Allow stands. The outcome depends on the unknown key.',
         [C_EXPLICIT_DENY, C_COND_ABSENT], ['C2-absent-unknown'], effect='Deny', oracle='derived')
v('UNK-03', 'Unconditional explicit Deny, Allow conditioned on an unknown key', ['C2-absent-unknown'], True, 'derived',
  req(USER, SEND, Q, A, {TEAM: UNKNOWN}),
  {'identity': [ident('Cond', stmt('Conditional', 'Allow', SEND, Q, condition={'StringEquals': {TEAM: 'blue'}}),
                      stmt('DenySend', 'Deny', SEND, Q))]}, DENY_E,
  'The unconditional explicit Deny overrides any Allow whatever the value of the unknown key.', [C_EXPLICIT_DENY])
v('UNK-04', 'No Allow for the action whatever the unknown key', ['C2-absent-unknown'], True, 'derived',
  req(USER, SEND, Q, A, {TEAM: UNKNOWN}),
  {'identity': [ident('Cond', stmt('Conditional', 'Allow', 'sqs:ReceiveMessage', Q, condition={'StringEquals': {TEAM: 'blue'}}))]}, DENY_I,
  'No statement matches the action, so the request is implicitly denied whatever the unknown key.', [C_DEFAULT_DENY])
cond_vec('UNK-05', 'IfExists on a key whose presence is unknown', {'StringEqualsIfExists': {TEAM: 'blue'}}, {TEAM: UNKNOWN}, UNK,
         'Absent: allowed (OP-09); present with another value: denied (OP-10). Presence unknown: no decision.',
         [C_IFEXISTS], ['C2-absent-unknown'], oracle='derived')
cond_vec('UNK-06', 'Null false on a key known present with unknown value', {'Null': {TEAM: 'false'}}, {TEAM: VALUE_UNKNOWN}, ALLOW,
         'Null "false" is true whenever the key exists; the value is irrelevant.', [C_NULL], ['C2-absent-unknown'], oracle='derived')
cond_vec('UNK-07', 'StringEquals on a key known present with unknown value', {'StringEquals': {TEAM: 'blue'}}, {TEAM: VALUE_UNKNOWN}, UNK,
         'The outcome depends on the unknown value.', [C_STRING], ['C2-absent-unknown'], oracle='derived')
cond_vec('UNK-08', 'StringEquals on a key known absent (Discovery with known presence)', {'StringEquals': {TEAM: 'blue'}},
         {TEAM: ABSENT}, DENY_I,
         'Known absence must give the same result as the concrete absent case (OP-06).', [C_COND_ABSENT], ['C2-absent-unknown'], oracle='derived')
v('UNK-09', 'Discovery residual names the unknown condition', ['C8-discovery-residual'], False, 'derived',
  req(USER, SEND, Q, A, {TEAM: UNKNOWN}),
  {'identity': [ident('Cond', stmt('Conditional', 'Allow', SEND, Q, condition={'StringEquals': {TEAM: 'blue'}}))]},
  {**UNK, 'residual': {'operator': 'StringEquals', 'key': TEAM, 'values': ['blue']}},
  'Optional capability (D19): the residual should state the condition that would allow the request.', [C_STRING])

# ---------------------------------------------------------------- unsupported keys and errors
v('ERR-01', 'Effect value outside Allow/Deny', ['C6-errors'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('Bad', {'Sid': 'Bad', 'Effect': 'Permit', 'Action': SEND, 'Resource': Q})]}, ERR,
  'Valid values for Effect are Allow and Deny; an invalid policy must not yield a decision.', [C_EFFECT, C_REQ])
v('ERR-02', 'Effect value with wrong case', ['C6-errors'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('Bad', {'Sid': 'Bad', 'Effect': 'allow', 'Action': SEND, 'Resource': Q})]}, ERR,
  'The Effect value is case sensitive.', [C_EFFECT, C_REQ])
v('ERR-03', 'Unknown condition operator', ['C6-errors'], True, 'requirement',
  req(USER, SEND, Q, A, {TEAM: present('blue')}),
  {'identity': [ident('Bad', stmt('Bad', 'Allow', SEND, Q, condition={'StringEqualsSometimes': {TEAM: 'blue'}}))]}, ERR,
  'The documentation lists the valid condition operators; an unrecognised operator cannot be evaluated and must be reported, '
  'never treated as matching or non-matching.', [C_VALIDATOR, C_REQ])
v('ERR-04', 'Unknown top-level policy element', ['C6-errors'], True, 'requirement',
  req(USER, SEND, Q, A), {'identity': [{'name': 'Bad', 'document': {'Version': '2012-10-17', 'Statment': [stmt('AllowSend', 'Allow', SEND, Q)]}}]}, ERR,
  'The grammar defines Version, Id and Statement only; a misspelt Statement element must not be read as an empty policy.',
  [C_GRAMMAR, C_REQ])
v('ERR-05', 'Statement of the wrong type', ['C6-errors'], True, 'requirement',
  req(USER, SEND, Q, A), {'identity': [{'name': 'Bad', 'document': {'Version': '2012-10-17', 'Statement': 42}}]}, ERR,
  'The grammar requires a statement object or list; malformed input must be reported.', [C_GRAMMAR, C_REQ])
v('ERR-06', 'Request for an action that does not exist', ['C6-errors'], True, 'requirement',
  req(USER, 'sqs:NotARealAction', Q, A), {'identity': [ident('All', stmt('AllowAll', 'Allow', 'sqs:*', Q))]}, ERR,
  'No such action exists in the service; the request cannot be evaluated and must be reported.', [C_VALIDATOR, C_REQ])
v('ERR-07', 'Malformed principal', ['C6-errors'], True, 'requirement',
  req('not-an-arn', SEND, Q, A), {'identity': [ident('Send', stmt('AllowSend', 'Allow', SEND, Q))]}, ERR,
  'The principal is not a valid ARN; the request cannot be evaluated and must be reported.', [C_REQ])
v('ERR-08', 'Identity policy with a Principal element', ['C6-errors'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [ident('Bad', stmt('Bad', 'Allow', SEND, Q, principal='*'))]}, ERR,
  'The principal block must not be included in identity-based policies.', [C_GRAMMAR, C_REQ])
v('ERR-09', 'Resource policy statement without a Principal element', ['C6-errors'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [], 'resource': pol(stmt('NoPrincipal', 'Allow', SEND, Q))}, ERR,
  'The principal block is required in resource-based policies.', [C_GRAMMAR, C_REQ])
v('ERR-10', 'Duplicate key inside a statement', ['C6-errors'], True, 'explicit',
  req(USER, SEND, Q, A), {'identity': [{'name': 'Bad', 'documentRaw':
      '{"Version":"2012-10-17","Statement":[{"Sid":"Dup","Effect":"Deny","Effect":"Allow","Action":"sqs:SendMessage","Resource":"' + Q + '"}]}'}]}, ERR,
  'Individual elements must not contain multiple instances of the same key.', [C_GRAMMAR, C_REQ])
v('KEY-01', 'Context key that does not apply to the action', ['C6-errors', 'C2-absent-unknown'], True, 'derived',
  req(USER, SEND, Q, A, {'s3:prefix': present('home/')}),
  {'identity': [ident('Cond', stmt('Conditional', 'Allow', SEND, Q, condition={'StringEquals': {'s3:prefix': 'home/'}}))]},
  {**DENY_I, 'mustReportIgnoredKeys': ['s3:prefix']},
  's3:prefix is not part of the request context of sqs:SendMessage, so the condition is false (implicit deny). '
  'The adapter boundary also requires that a supplied key dropped by the evaluator is reported, never silently discarded.',
  [C_COND_ABSENT, C_REQ])

json_out = {
    'schema': 'stratovigil.iam-conformance-vectors/v0.1',
    'status': 'FROZEN before execution: no evaluator was installed in the repository when this file was committed',
    'oracle': 'Official AWS documentation (sources below), never the evaluator implementation or its results. '
              '"requirement" vectors derive from STRATOVIGIL requirements (G4-B: errors and unsupported input distinguishable).',
    'retrieved': '2026-12-07',
    'accounts': {'requesting': A, 'other': B, 'note': 'synthetic account IDs; no real AWS resources'},
    'outcomes': {
        'Allow': 'the request is allowed',
        'Deny': 'the request is denied; denyKind explicit (a Deny statement applies) or implicit (no applicable Allow)',
        'Unknown': 'the documented semantics do not determine the outcome from the declared evidence',
        'Error': 'the input is invalid or unsupported and must be reported without a decision',
    },
    'contextStates': {
        'present': 'key present with the given concrete value',
        'absent': 'key known to be absent from the request context',
        'unknown': 'presence and value unknown',
        'present-value-unknown': 'key known present, value unknown',
    },
    'requestFlags': {'knowledgeAware': 'evaluate with explicit knowledge constraints even if every key is known (tests that known absence behaves as absence)'},
    'documentRaw': 'a policy given as raw JSON text, for syntax that a parsed object cannot carry (duplicate keys). '
                   'The pipeline under test (harness plus evaluator) must report it as an error; JSON.parse alone keeps the last duplicate',
    'policyClasses': ['identity', 'resource', 'permissionsBoundary', 'session', 'scp', 'rcp', 'vpcEndpoint'],
    'capabilities': {
        'C1-strict-concrete': 'MUST: concrete Strict decisions with explicit context',
        'C2-absent-unknown': 'MUST: absent and unknown context distinguished; unknown never becomes Allow or Deny unless the decision is independent of it',
        'C3-identity': 'MUST: identity-based policies', 'C3-resource': 'MUST: resource-based policies including KMS and trust-policy exceptions',
        'C3-boundary': 'MUST: permissions boundaries', 'C3-session': 'MUST: session policies', 'C3-scp': 'MUST: SCPs',
        'C3-rcp': 'MUST: RCPs', 'C3-vpce': 'MUST: VPC endpoint policies',
        'C4-account': 'MUST: same-account vs cross-account semantics',
        'C5-operators': 'MUST: condition operators and set operators',
        'C6-errors': 'MUST: invalid or unsupported input distinguishable from decisions',
        'C7-attribution': 'STRONGLY PREFERRED: decisive statement attribution',
        'C8-discovery-residual': 'OPTIONAL: Discovery residual conditions (D19)',
    },
    'oracleStrength': {
        'explicit': 'the cited page states the rule directly',
        'derived': 'follows from stated rules by composition (rationale shows the steps)',
        'ambiguous': 'the documentation is inconsistent; diagnostic only, not scored',
        'requirement': 'STRATOVIGIL requirement plus documentation of valid syntax',
    },
    'sources': SOURCES,
    'vectors': VECTORS,
}
for x in VECTORS:
    if x['id'] == 'UNK-08':
        x['request']['knowledgeAware'] = True
ids = [x['id'] for x in VECTORS]
assert len(ids) == len(set(ids)), 'duplicate ids'
with open(sys.argv[1], 'wb') as handle:  # binary mode: LF line endings on every platform
    handle.write((json.dumps(json_out, indent=2, ensure_ascii=False) + '\n').encode('utf-8'))
