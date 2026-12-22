// SPDX-License-Identifier: AGPL-3.0-or-later
/** Synthetic AssumeRole requests for the classification tests: a calling role, a target role, and the policies of each case. */
import { REQUEST_SPEC_SCHEMA, type DeclaredKeyDomain, type RequestSpec } from '../../src/domain/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import type { SuppliedRequestInput } from '../../src/application/request-classification.js';
import { MemoryStore } from '../validation/memory-store.js';
import { MEMBER, MGMT, buildWorld, standardAttachments, standardOrg, standardOrgPolicies, type WorldSpec } from '../validation/world.js';

export const CALLER = `arn:aws:iam::${MEMBER}:role/app`;
export const TARGET = `arn:aws:iam::${MEMBER}:role/target`;
export const SESSION = `arn:aws:sts::${MEMBER}:assumed-role/app/worker`;
export const doc = (...statements: object[]): object => ({ Version: '2012-10-17', Statement: statements });
export const allow = (Condition?: object, extra: object = {}): object => ({ Effect: 'Allow', Action: 'sts:AssumeRole', Resource: TARGET, ...(Condition === undefined ? {} : { Condition }), ...extra });
export const deny = (Condition?: object, extra: object = {}): object => ({ Effect: 'Deny', Action: 'sts:AssumeRole', Resource: '*', ...(Condition === undefined ? {} : { Condition }), ...extra });
/** The trust policy names the account: in one account, naming the role itself would grant without its identity policies. */
export const trusts = (Condition?: object): object => ({ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${MEMBER}:root` }, Action: 'sts:AssumeRole', ...(Condition === undefined ? {} : { Condition }) });

export interface Case {
  /** Inline policies of the calling role, and the trust policy of the target. */
  readonly inline?: Readonly<Record<string, object>>;
  readonly trust?: object;
  readonly spec?: Partial<RequestSpec>;
  readonly domains?: readonly DeclaredKeyDomain[];
  readonly world?: Partial<WorldSpec>;
  readonly maxCells?: number;
}

export function supplied(c: Case, evaluator: Evaluator): SuppliedRequestInput {
  const principals = [
    { arn: CALLER, type: 'role', trust: doc({ Effect: 'Allow', Principal: { Service: 'ec2.amazonaws.com' }, Action: 'sts:AssumeRole' }), inline: c.inline ?? { ask: doc(allow()) }, boundary: null },
    { arn: TARGET, type: 'role', trust: c.trust ?? doc(trusts()), boundary: null },
  ] as const;
  const w = buildWorld({ accounts: [{ id: MEMBER, membership: 'not-member' }], principals, ...c.world });
  const spec = {
    schema: REQUEST_SPEC_SCHEMA,
    requestId: 'req-1',
    principalArn: CALLER,
    action: 'sts:AssumeRole',
    resourceArn: TARGET,
    resourceAccountId: MEMBER,
    sessionPolicy: { state: 'unknown' },
    network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' },
    declaredContext: [],
    ...c.spec,
  };
  return { snapshot: w.snapshot, spec, domains: c.domains ?? [], store: MemoryStore.of(w.files), evaluator, ...(c.maxCells === undefined ? {} : { limits: { maxCells: c.maxCells } }) };
}

/** The account in an organisation, with extra SCPs and RCPs on it. */
export const inOrganization = (scps: Readonly<Record<string, object>> = {}, rcps: Readonly<Record<string, object>> = {}): Partial<WorldSpec> => ({
  accounts: [
    { id: MGMT, membership: 'member' },
    { id: MEMBER, membership: 'member' },
  ],
  org: standardOrg(),
  orgPolicies: standardOrgPolicies([
    ...Object.entries(scps).map(([id, d]) => ({ id, type: 'SERVICE_CONTROL_POLICY', name: id, awsManaged: false, doc: d }) as const),
    ...Object.entries(rcps).map(([id, d]) => ({ id, type: 'RESOURCE_CONTROL_POLICY', name: id, awsManaged: false, doc: d }) as const),
  ]),
  attachments: standardAttachments([MEMBER, MGMT], { scp: { [MEMBER]: Object.keys(scps) }, rcp: { [MEMBER]: Object.keys(rcps) } }),
});
export const asSession = (extra: Partial<RequestSpec> = {}): Pick<Case, 'spec' | 'world'> => ({
  spec: { principalArn: SESSION, sessionPolicy: { state: 'none', assumptionId: 'no-session-policy' }, ...extra },
  world: { sessions: [{ arn: SESSION, roleArn: CALLER, sessionName: 'worker' }] },
});
export const environment = (key: string, variable = 'env'): RequestSpec['declaredContext'][number] => ({ key, value: { state: 'known-absent' }, justification: { kind: 'environment', variable, scope: 'per-request' } });
export const assumed = (key: string, value: string | string[] | null, assumptionId = 'given'): RequestSpec['declaredContext'][number] => ({ key, value: value === null ? { state: 'known-absent' } : { state: 'present', value }, justification: { kind: 'declared-assumption', assumptionId } });
