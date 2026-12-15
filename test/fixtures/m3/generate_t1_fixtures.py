# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generator of the synthetic T1a-T1d fixtures (M3.1).

Deterministic: running it twice produces byte-identical files. The output is
committed and frozen (see docs/phase-08/m3/T1_FIXTURE_FREEZE.md); the script
is kept for review and reproduction only. Synthetic data: no real account,
organisation, credential or secret. Account ids, the organisation id and the
unique ids are fictitious values in the documented formats.

Usage: python test/fixtures/m3/generate_t1_fixtures.py <output-dir>
"""
import json
import os
import sys

A = '111111111111'        # member account of organisation O (target role, T1a/T1d caller)
X = '222222222222'        # external account (T1b standalone, T1c membership not collected)
M = '333333333333'        # management account of O, distinct from A
ORG = 'o-lab0001000'
ROOT = 'r-lab0'
OU = 'ou-lab0-aaaaaaaa'
AS_OF = '2026-12-01T00:00:00Z'
OBSERVED = '2026-11-30T12:00:00Z'
SESSION_OBSERVED = '2026-11-30T23:45:00Z'
ISSUED = '2026-11-30T23:30:00Z'
EXPIRES = '2026-12-01T00:30:00Z'

TARGET = f'arn:aws:iam::{A}:role/t1-target'
TARGET_ID = 'AROAT1TARGET00000001'
CALLER_A = f'arn:aws:iam::{A}:role/t1-caller'
CALLER_A_ID = 'AROAT1CALLER00000001'
CALLER_X = f'arn:aws:iam::{X}:role/t1-external-caller'
CALLER_X_ID = 'AROAT1EXTERNAL000001'
INITIAL_NAME = 't1-initial'
TARGET_SESSION_NAME = 't1-target-session'
DURATION = '900'

P_SCP = 'p-FullAWSAccess'
P_RCP = 'p-RCPFullAWSAccess'

DOCS = {
    'scp-full.json': {'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': '*', 'Resource': '*'}]},
    'rcp-full.json': {'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': '*', 'Resource': '*'}]},
    'target-trust.json': {
        'Version': '2012-10-17',
        'Statement': [{
            'Sid': 'OrgMembersMayAssume',
            'Effect': 'Allow',
            'Principal': {'AWS': '*'},
            'Action': 'sts:AssumeRole',
            'Condition': {'StringEquals': {'aws:PrincipalOrgID': ORG}},
        }],
    },
    'caller-allow-assume.json': {
        'Version': '2012-10-17',
        'Statement': [{'Sid': 'AllowAssumeTarget', 'Effect': 'Allow', 'Action': 'sts:AssumeRole', 'Resource': TARGET}],
    },
    'caller-deny-assume.json': {
        'Version': '2012-10-17',
        'Statement': [{'Sid': 'DenyAssumeRole', 'Effect': 'Deny', 'Action': 'sts:AssumeRole', 'Resource': '*'}],
    },
    'caller-trust.json': {
        'Version': '2012-10-17',
        'Statement': [{'Sid': 'AccountMayAssume', 'Effect': 'Allow', 'Principal': {'AWS': f'arn:aws:iam::{A}:root'}, 'Action': 'sts:AssumeRole'}],
    },
    'external-caller-trust.json': {
        'Version': '2012-10-17',
        'Statement': [{'Sid': 'AccountMayAssume', 'Effect': 'Allow', 'Principal': {'AWS': f'arn:aws:iam::{X}:root'}, 'Action': 'sts:AssumeRole'}],
    },
}


class Bundle:
    def __init__(self, bundle_id, description):
        self.bundle_id = bundle_id
        self.description = description
        self.observations = []
        self.files = set()

    def obs(self, oid, service, operation, account, subject, content, outcome='success', code=None, at=OBSERVED):
        self.observations.append({
            'observationId': oid,
            'sourceId': 'api',
            'request': {'service': service, 'operation': operation, 'partition': 'aws', 'accountId': account, 'region': None},
            'subject': subject,
            'transport': {'outcome': outcome, 'code': code},
            'observedAt': at,
            'collectedAt': 'unknown',
            'content': content,
        })

    def doc(self, name):
        self.files.add(name)
        return f'policies/{name}'

    def listing(self, items):
        return {'pagination': {'pagesFetched': 1, 'truncated': False}, 'filters': [], 'partialResults': False, 'items': items}

    def account(self, account_id, oid):
        self.obs(oid, 'organizations', 'DescribeAccount', account_id, {'kind': 'account', 'accountId': account_id}, {'displayName': None})

    def organization(self):
        self.account(M, 'acct-management')
        self.account(A, 'acct-a')
        self.obs('org', 'organizations', 'DescribeOrganization', M, {'kind': 'organization', 'organizationId': ORG}, {
            'managementAccountId': M,
            'rootId': ROOT,
            'policyTypes': {'listing': 'complete', 'entries': [
                {'policyType': 'SERVICE_CONTROL_POLICY', 'status': 'ENABLED'},
                {'policyType': 'RESOURCE_CONTROL_POLICY', 'status': 'ENABLED'},
            ]},
        })
        self.obs('ou', 'organizations', 'DescribeOrganizationalUnit', M, {'kind': 'organizational-unit', 'ouId': OU}, {'parentId': ROOT, 'organizationId': ORG})
        self.obs('mem-a', 'organizations', 'ListParents', A, {'kind': 'account-membership', 'accountId': A}, {'state': 'member', 'organizationId': ORG, 'parentId': OU})
        self.obs('pol-scp-full', 'organizations', 'DescribePolicy', M, {'kind': 'org-policy', 'policyId': P_SCP},
                 {'policyType': 'SERVICE_CONTROL_POLICY', 'name': 'FullAWSAccess', 'awsManaged': True, 'documentFile': self.doc('scp-full.json')})
        self.obs('pol-rcp-full', 'organizations', 'DescribePolicy', M, {'kind': 'org-policy', 'policyId': P_RCP},
                 {'policyType': 'RESOURCE_CONTROL_POLICY', 'name': 'RCPFullAWSAccess', 'awsManaged': True, 'documentFile': self.doc('rcp-full.json')})
        for tag, owner, account in (('root', {'kind': 'org-root', 'rootId': ROOT}, M), ('ou', {'kind': 'organizational-unit', 'ouId': OU}, M), ('a', {'kind': 'account', 'accountId': A}, A)):
            self.obs(f'scp-list-{tag}', 'organizations', 'ListPoliciesForTarget', account, {'kind': 'slot-listing', 'owner': owner, 'slotClass': 'scp-attachment'},
                     self.listing([{'by': 'org-policy-id', 'policyId': P_SCP}]))
            self.obs(f'rcp-list-{tag}', 'organizations', 'ListPoliciesForTarget', account, {'kind': 'slot-listing', 'owner': owner, 'slotClass': 'rcp-attachment'},
                     self.listing([{'by': 'org-policy-id', 'policyId': P_RCP}]))

    def role(self, tag, arn, unique_id, inline, trust):
        account = arn.split(':')[4]
        name = arn.rsplit('/', 1)[1]
        owner = {'kind': 'principal', 'principalType': 'role', 'arn': arn, 'uniqueId': unique_id}
        self.obs(f'role-{tag}', 'iam', 'GetRole', account, {'kind': 'principal', 'principalType': 'role', 'arn': arn}, {'uniqueId': unique_id, 'name': name, 'path': '/'})
        self.obs(f'inline-list-{tag}', 'iam', 'ListRolePolicies', account, {'kind': 'slot-listing', 'owner': owner, 'slotClass': 'identity-inline'},
                 self.listing([{'by': 'name', 'name': n} for n, _ in inline]))
        self.obs(f'managed-list-{tag}', 'iam', 'ListAttachedRolePolicies', account, {'kind': 'slot-listing', 'owner': owner, 'slotClass': 'identity-managed-attachment'}, self.listing([]))
        for policy_name, file_name in inline:
            self.obs(f'inline-{tag}-{policy_name}', 'iam', 'GetRolePolicy', account,
                     {'kind': 'policy-slot', 'owner': owner, 'slotClass': 'identity-inline', 'slotKey': {'by': 'name', 'name': policy_name}},
                     {'documentFile': self.doc(file_name), 'attachedPolicy': None})
        # GetRole reports no PermissionsBoundary: recorded as an evidenced absence.
        self.obs(f'boundary-{tag}', 'iam', 'GetRole', account,
                 {'kind': 'policy-slot', 'owner': owner, 'slotClass': 'permissions-boundary', 'slotKey': {'by': 'singleton'}}, None, outcome='not-found', code='NoSuchEntity')
        self.obs(f'trust-{tag}', 'iam', 'GetRole', account,
                 {'kind': 'policy-slot', 'owner': owner, 'slotClass': 'trust-policy', 'slotKey': {'by': 'singleton'}},
                 {'documentFile': self.doc(trust), 'attachedPolicy': None})

    def session(self, role_arn):
        account = role_arn.split(':')[4]
        role_name = role_arn.rsplit('/', 1)[1]
        session_arn = f'arn:aws:sts::{account}:assumed-role/{role_name}/{INITIAL_NAME}'
        self.obs('session-initial', 'sts', 'GetCallerIdentity', account, {'kind': 'session', 'sessionArn': session_arn},
                 {'roleArn': role_arn, 'sessionName': INITIAL_NAME}, at=SESSION_OBSERVED)
        return session_arn

    def json(self):
        return {
            'schema': 'stratovigil.fixture-bundle/v0.1',
            'bundleId': self.bundle_id,
            'origin': 'synthetic',
            'description': self.description,
            'sources': [{'sourceId': 'api', 'sourceKind': 'synthetic-api', 'tool': 'handwritten-fixture', 'toolVersion': '0.1', 'knownGaps': []}],
            'observations': self.observations,
        }


def ingest_config(accounts):
    return {
        'schema': 'stratovigil.ingest-config/v0.1',
        'analysisAsOf': AS_OF,
        'scope': {'partition': 'aws', 'accountIds': sorted(accounts), 'regions': [], 'evidenceClasses': []},
        'freshness': {'policyVersion': 'm3-t1-1', 'defaultMaxAgeSeconds': 604800, 'perClass': []},
        'consistencyWindowSeconds': 300,
        'sourcePrecedence': ['api'],
        'assumptions': [{'assumptionId': 'A-SYN', 'statement': 'All evidence is synthetic; no AWS account was contacted.', 'scope': 'run'}],
        'inputBoundsProfile': 'm1-default',
    }


ASSUMPTIONS = [
    {'assumptionId': 'A-POSSESSION', 'statement': 'The analysed actor holds the initial role session S0 (abstract capability; threat-model assumption, not derived from exposure or from the graph). No credential or secret is represented.'},
    {'assumptionId': 'A-S0-ATTRIBUTES', 'statement': 'S0 was issued for the current incarnation of its role, within the declared validity window, without session policy, session tags or source identity.'},
    {'assumptionId': 'A-NETWORK', 'statement': 'The AssumeRole request does not traverse a VPC endpoint, so no endpoint policy applies.'},
]


def candidate(cid, caller, accounts):
    return {
        'schema': 'stratovigil.candidate-set/v0.1',
        'origin': 'synthetic',
        'producer': 'm3-t1-fixture-generator',
        'candidates': [{
            'candidateId': cid,
            'initialState': {
                'foothold': {'kind': 'principal', 'arn': caller},
                'capabilities': ['role-session'],
                'abstractState': [{'name': 'initial-session-name', 'value': INITIAL_NAME}],
            },
            'goal': {'kind': 'action-on-resource', 'action': 'sts:AssumeRole', 'resource': {'kind': 'principal', 'arn': TARGET}},
            'transitions': [{
                'step': 1,
                'family': 'assume-role',
                'actor': {'kind': 'principal', 'arn': caller},
                'target': {'kind': 'principal', 'arn': TARGET},
                'parameters': [{'name': 'RoleSessionName', 'value': TARGET_SESSION_NAME}, {'name': 'DurationSeconds', 'value': DURATION}],
            }],
            'controlledParameters': [],
            'assumptions': [{'assumptionId': a['assumptionId'], 'statement': a['statement']} for a in ASSUMPTIONS],
            'domain': {'accountIds': sorted(accounts), 'regions': [], 'services': ['sts']},
            'bounds': {'maxSteps': 1, 'maxBranches': 1, 'maxEvaluations': 1},
        }],
    }


def validation_spec(spec_id, cid, caller, caller_id, session_arn):
    return {
        'schema': 'stratovigil.validation-spec/v0.1',
        'specId': spec_id,
        'candidateId': cid,
        'initialState': {
            'session': {
                'sessionArn': session_arn,
                'roleArn': caller,
                'roleUniqueId': caller_id,
                'sessionName': INITIAL_NAME,
                'issuedAt': ISSUED,
                'expiresAt': EXPIRES,
                'sessionPolicy': 'none',
                'sessionTags': 'none',
                'sourceIdentity': 'none',
                'attributesAssumption': 'A-S0-ATTRIBUTES',
            },
            'possession': {'assumptionId': 'A-POSSESSION'},
        },
        'transition': {
            'step': 1,
            'family': 'assume-role',
            'request': {
                'action': 'sts:AssumeRole',
                'roleArn': TARGET,
                'parameters': [{'name': 'RoleSessionName', 'value': TARGET_SESSION_NAME}, {'name': 'DurationSeconds', 'value': DURATION}],
            },
            'network': {'state': 'not-via-vpc-endpoint', 'assumptionId': 'A-NETWORK'},
        },
        'goal': {'kind': 'role-session', 'roleArn': TARGET},
        'assumptions': ASSUMPTIONS,
        'bounds': {'maxSteps': 1, 'maxEvaluations': 1, 'evaluationDeadlineMs': 10000},
    }


def scenario(name):
    if name in ('t1a', 't1d'):
        b = Bundle(f'm3-{name}', {
            't1a': 'M3 T1a: session of a role in member account A assumes a role of A whose trust allows principals of organisation O; membership of A evidenced. Synthetic.',
            't1d': 'M3 T1d: T1a plus an unconditional explicit Deny of sts:AssumeRole in a current inline policy of the caller role. Synthetic.',
        }[name])
        b.organization()
        inline = [('allow-assume-target', 'caller-allow-assume.json')]
        if name == 't1d':
            inline.append(('deny-assume', 'caller-deny-assume.json'))
        b.role('caller', CALLER_A, CALLER_A_ID, inline, 'caller-trust.json')
        b.role('target', TARGET, TARGET_ID, [], 'target-trust.json')
        session = b.session(CALLER_A)
        accounts = [A, M]
        caller, caller_id = CALLER_A, CALLER_A_ID
    else:
        b = Bundle(f'm3-{name}', {
            't1b': 'M3 T1b: session of a role in standalone account X (evidenced not a member of any organisation) assumes the role of A whose trust allows principals of organisation O only. Synthetic.',
            't1c': 'M3 T1c: as T1b, but the organisation membership of X was not collected. Synthetic.',
        }[name])
        b.organization()
        b.account(X, 'acct-x')
        if name == 't1b':
            b.obs('mem-x', 'organizations', 'DescribeOrganization', X, {'kind': 'account-membership', 'accountId': X}, {'state': 'not-member'},
                  outcome='success', code=None)
        b.role('caller', CALLER_X, CALLER_X_ID, [('allow-assume-target', 'caller-allow-assume.json')], 'external-caller-trust.json')
        b.role('target', TARGET, TARGET_ID, [], 'target-trust.json')
        session = b.session(CALLER_X)
        accounts = [A, M, X]
        caller, caller_id = CALLER_X, CALLER_X_ID
    cid = f'{name}-assume-target'
    return b, ingest_config(accounts), candidate(cid, caller, accounts), validation_spec(name, cid, caller, caller_id, session)


def write(path, value):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(value, indent=2, ensure_ascii=False) + '\n')


def main(out):
    for name in ('t1a', 't1b', 't1c', 't1d'):
        bundle, config, candidates, spec = scenario(name)
        base = os.path.join(out, name)
        write(os.path.join(base, 'bundle.json'), bundle.json())
        write(os.path.join(base, 'ingest-config.json'), config)
        write(os.path.join(base, 'candidates.json'), candidates)
        write(os.path.join(base, 'validation-spec.json'), spec)
        for f in sorted(bundle.files):
            write(os.path.join(base, 'policies', f), DOCS[f])


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__)))
