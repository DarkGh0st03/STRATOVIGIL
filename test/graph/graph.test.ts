// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Structural graph (M1c): typed directed multigraph, parallel edges,
 * direction, evidence, snapshot binding, no effective-access edges.
 */
import { describe, expect, it } from 'vitest';
import { buildGraph } from '../../src/graph/index.js';
import { EdgeType, GraphModel } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import { A1, ORG, ROOT, obs, role, roleOwner, roleSubject, snapshotOf } from '../evidence/helpers.js';

const REF = { kind: 'canonical' as const, sha256: 'd'.repeat(64), size: 10 };
const POLICY_ARN = `arn:aws:iam::${A1}:policy/guard`;
const POLICY = '{"Version":"2012-10-17","Statement":[]}';

function fixture(): ReturnType<typeof snapshotOf> {
  return snapshotOf(
    [
      obs({ id: 'role', subject: roleSubject('app'), content: { uniqueId: 'AROAEXAMPLEEXAMPLE01', name: 'app', path: '/' } }),
      obs({ id: 'pol', subject: { kind: 'managed-policy', arn: POLICY_ARN }, content: { policyId: 'ANPAEXAMPLEEXAMPLE01', awsManaged: false, defaultVersionId: 'v1', documentFile: 'guard.json' } }),
      obs({
        id: 'att',
        subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'identity-managed-attachment', slotKey: { by: 'policy-arn', policyArn: POLICY_ARN } },
        content: { documentFile: null, attachedPolicy: { by: 'policy-arn', policyArn: POLICY_ARN } },
      }),
      obs({
        id: 'pb',
        subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'permissions-boundary', slotKey: { by: 'singleton' } },
        content: { documentFile: null, attachedPolicy: { by: 'policy-arn', policyArn: POLICY_ARN } },
      }),
      obs({
        id: 'inl',
        subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'identity-inline', slotKey: { by: 'name', name: 'p' } },
        content: { documentFile: 'inline.json', attachedPolicy: null },
      }),
      obs({
        id: 'gone',
        subject: { kind: 'policy-slot', owner: roleOwner('app'), slotClass: 'identity-inline', slotKey: { by: 'name', name: 'q' } },
        outcome: 'not-found',
      }),
      obs({
        id: 'ghost',
        subject: { kind: 'policy-slot', owner: roleOwner('ghost'), slotClass: 'identity-inline', slotKey: { by: 'name', name: 'x' } },
        content: { documentFile: 'inline.json', attachedPolicy: null },
      }),
      obs({ id: 'sess', service: 'sts', subject: { kind: 'session', sessionArn: `arn:aws:sts::${A1}:assumed-role/app/s1` }, content: { roleArn: role('app'), sessionName: 's1' } }),
      obs({ id: 'mem', service: 'organizations', subject: { kind: 'account-membership', accountId: A1 }, content: { state: 'member', organizationId: ORG, parentId: ROOT } }),
      obs({
        id: 'org',
        service: 'organizations',
        account: null,
        subject: { kind: 'organization', organizationId: ORG },
        content: { managementAccountId: A1, rootId: ROOT, policyTypes: { listing: 'complete', entries: [] } },
      }),
      obs({
        id: 'bucket',
        service: 's3',
        subject: { kind: 'resource', resourceType: 'vpc-endpoint', arn: `arn:aws:ec2:us-east-1:${A1}:vpc-endpoint/vpce-1` },
        content: { region: 'us-east-1', attributes: [], networkAssociations: [{ targetArn: `arn:aws:ec2:us-east-1:${A1}:vpc/vpc-1` }] },
      }),
    ],
    { 'guard.json': POLICY, 'inline.json': POLICY },
  );
}

describe('structural graph', () => {
  const snapshot = fixture();
  const graph = buildGraph(snapshot, REF);
  const roleId = snapshot.identities.find((i) => i.entityType === 'role')?.identityId ?? '';
  const policyId = snapshot.identities.find((i) => i.entityType === 'managed-policy')?.identityId ?? '';

  it('validates against the GraphModel schema and binds the snapshot', () => {
    expect(GraphModel.safeParse(graph).success).toBe(true);
    expect(graph.snapshot).toEqual(REF);
  });

  it('keeps parallel edges between the same nodes, directed from owner to policy', () => {
    const edges = graph.edges.filter((e) => e.edgeType === 'ATTACHED_POLICY' && e.from === roleId && e.to === policyId);
    expect(edges.map((e) => e.discriminator).sort()).toEqual(['identity-managed-attachment', 'permissions-boundary']);
    expect(new Set(edges.map((e) => e.edgeId)).size).toBe(2);
    expect(graph.edges.some((e) => e.from === policyId && e.to === roleId)).toBe(false);
  });

  it('carries the supporting observations on every edge', () => {
    expect(graph.edges.every((e) => e.evidence.length > 0)).toBe(true);
    expect(graph.edges.find((e) => e.discriminator === 'permissions-boundary')?.evidence).toEqual(['pb']);
  });

  it('creates no edge for an evidenced-absent slot and none implying access', () => {
    expect(graph.edges.some((e) => e.evidence.includes('gone'))).toBe(false);
    const allowed: readonly string[] = EdgeType.options;
    expect(graph.edges.every((e) => allowed.includes(e.edgeType))).toBe(true);
    expect(EdgeType.options.some((t) => /ACCESS|ALLOW|CAN_|ASSUME|PERMIT/i.test(t))).toBe(false);
  });

  it('represents an unresolved owner as an explicit unresolved node, not a guessed identity', () => {
    const node = graph.nodes.find((n) => n.nodeId === `unresolved:aws:principal:${role('ghost')}`);
    expect(node).toMatchObject({ nodeType: 'unresolved-reference', status: 'unresolved' });
    expect(graph.edges.some((e) => e.from === node?.nodeId && e.edgeType === 'HAS_POLICY_DOCUMENT')).toBe(true);
  });

  it('shares one document node between owners of identical bytes (multiplicity on edges)', () => {
    const documentEdges = graph.edges.filter((e) => e.edgeType === 'HAS_POLICY_DOCUMENT' && e.discriminator.startsWith('identity-inline'));
    expect(new Set(documentEdges.map((e) => e.to)).size).toBe(1);
    expect(documentEdges).toHaveLength(2);
  });

  it('derives organization, session and network relations from evidence', () => {
    const types = new Set(graph.edges.map((e) => `${e.edgeType}:${e.discriminator}`));
    for (const t of ['CHILD_OF:org-parent', 'BELONGS_TO:organization', 'BELONGS_TO:org-root', 'SESSION_OF:assumed-role', 'ASSOCIATED_NETWORK:network-association', 'BELONGS_TO:account-scope']) {
      expect(types.has(t), t).toBe(true);
    }
    // The VPC was referenced but never observed: it is an unresolved node.
    expect(graph.nodes.some((n) => n.nodeType === 'unresolved-reference' && n.ref.includes('vpc/vpc-1'))).toBe(true);
  });

  it('is deterministic', () => {
    expect(canonicalDigest(buildGraph(fixture(), REF))).toEqual(canonicalDigest(graph));
  });
});
