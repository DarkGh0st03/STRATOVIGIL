// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Structural multigraph derived from a snapshot (M1c; FR06, architecture 5.2).
 *
 * Nodes are snapshot identities, policy documents (by raw digest) and
 * unresolved references. Edges are typed and directed, identified by
 * (type, from, to, discriminator), and carry the observations that support
 * them; parallel edges with different discriminators are kept. Only
 * relations present in the evidence become edges: no edge states or implies
 * effective access, and attachments are not turned into permissions.
 *
 * M1-R1/R3: references are resolved through scoped alias keys
 * (partition, kind, id) to the identified incarnation; every identity node
 * carries its existence at the analysis time (current, superseded,
 * evidenced-absent or unknown), so historical structure is kept without being
 * presented as current. Nothing is resolved by taking a first match.
 */
import { GRAPH_SCHEMA } from '../domain/index.js';
import type {
  CanonicalRef,
  DocumentDisposition,
  EdgeType,
  EffectiveValue,
  EvidenceAssertion,
  GraphEdge,
  GraphModel,
  GraphNode,
  NodeType,
  Snapshot,
} from '../domain/index.js';
import { canonicalDigest, canonicalize } from '../foundation/index.js';
import { aliasKey, type AliasKind } from '../evidence/index.js';

export const GRAPH_DERIVATION_VERSION = '0.3.0';

const compare = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function digestOf(value: unknown): string {
  const digest = canonicalDigest(value);
  if (!digest.ok) throw new Error(`internal: ${digest.error}`);
  return digest.value;
}

function text(value: unknown): string {
  const t = canonicalize(value);
  if (!t.ok) throw new Error(`internal: ${t.error}`);
  return t.value;
}

class GraphBuilder {
  readonly nodes = new Map<string, GraphNode>();
  readonly edges = new Map<string, GraphEdge>();

  node(nodeId: string, nodeType: NodeType, ref: string, status: GraphNode['status'], existence: GraphNode['existence'] = null): string {
    if (!this.nodes.has(nodeId)) this.nodes.set(nodeId, { nodeId, nodeType, ref, status, existence });
    return nodeId;
  }

  edge(edgeType: EdgeType, from: string, to: string, discriminator: string, evidence: readonly string[]): void {
    if (evidence.length === 0) return;
    const edgeId = `e:${digestOf([edgeType, from, to, discriminator])}`;
    const existing = this.edges.get(edgeId);
    const merged = [...new Set([...(existing?.evidence ?? []), ...evidence])].sort(compare);
    this.edges.set(edgeId, { edgeId, edgeType, from, to, discriminator, evidence: merged });
  }
}

function documentNode(builder: GraphBuilder, document: DocumentDisposition): string {
  switch (document.state) {
    case 'accepted':
      return builder.node(`doc:raw:${document.raw.sha256}`, 'policy-document', document.raw.sha256, 'document-accepted');
    case 'rejected':
      return builder.node(`doc:raw:${document.raw.sha256}`, 'policy-document', document.raw.sha256, 'document-rejected');
    case 'not-retained':
      return builder.node(`doc:not-retained:${document.file}`, 'policy-document', document.file, 'document-not-retained');
  }
}

export function buildGraph(snapshot: Snapshot, snapshotRef: CanonicalRef): GraphModel {
  const builder = new GraphBuilder();
  const aliases = new Map(snapshot.aliases.map((a) => [a.alias, a]));
  const assertions = new Map<string, EvidenceAssertion>(snapshot.assertions.map((a) => [a.assertionId, a]));
  const evidenceOf = (value: EffectiveValue): string[] =>
    [...new Set(value.assertions.flatMap((id) => assertions.get(id)?.evidence ?? []))].sort(compare);

  for (const identity of snapshot.identities) {
    builder.node(identity.identityId, identity.entityType, identity.identityId, 'identified', identity.existence);
  }
  const { partition } = snapshot.scope;
  /**
   * Node for a scoped reference: the identified incarnation (its node carries
   * its existence), otherwise an explicit unresolved reference.
   */
  const target = (kind: AliasKind, id: string): string => {
    const key = aliasKey(partition, kind, id);
    const resolution = aliases.get(key);
    if (resolution !== undefined && resolution.identified !== null) return resolution.identified;
    return builder.node(`unresolved:${key}`, 'unresolved-reference', key, 'unresolved');
  };
  const parentKind = (id: string): AliasKind | null => (id.startsWith('r-') ? 'org-root' : id.startsWith('ou-') ? 'organizational-unit' : null);

  // Account scope of IAM entities, sessions and resources.
  for (const identity of snapshot.identities) {
    if (identity.accountId === null || identity.entityType === 'account') continue;
    if (identity.entityType === 'managed-policy' && identity.arn?.split(':')[4] === 'aws') continue;
    builder.edge('BELONGS_TO', identity.identityId, target('account', identity.accountId), 'account-scope', identity.evidence);
  }

  // Organization structure from effective values only.
  for (const value of snapshot.effective) {
    if (value.value.state !== 'present' || typeof value.value.value !== 'string') continue;
    const v = value.value.value;
    switch (value.predicate) {
      case 'org.parentId': {
        const kind = parentKind(v);
        const to = kind === null ? builder.node(`unresolved:${partition}:org-parent:${v}`, 'unresolved-reference', v, 'unresolved') : target(kind, v);
        builder.edge('CHILD_OF', value.subject, to, 'org-parent', evidenceOf(value));
        break;
      }
      case 'org.organizationId':
        builder.edge('BELONGS_TO', value.subject, target('organization', v), 'organization', evidenceOf(value));
        break;
      case 'org.rootId':
        builder.edge('BELONGS_TO', target('org-root', v), value.subject, 'org-root', evidenceOf(value));
        break;
      case 'sts.roleArn':
        builder.edge('SESSION_OF', value.subject, target('principal', v), 'assumed-role', evidenceOf(value));
        break;
      default:
        if (value.predicate.startsWith('resource.networkAssociation:')) {
          builder.edge('ASSOCIATED_NETWORK', value.subject, target('resource', v), 'network-association', evidenceOf(value));
        }
    }
  }

  // Documents of managed and Organizations policies.
  const carriers = new Map<string, Snapshot['identities']>();
  for (const identity of snapshot.identities) {
    for (const id of identity.evidence) {
      const key = `${identity.entityType}\u0000${id}`;
      const others = carriers.get(key);
      if (others === undefined) carriers.set(key, [identity]);
      else others.push(identity);
    }
  }
  for (const observation of snapshot.observations) {
    if (observation.status !== 'ok' || observation.scope.state !== 'in-scope') continue;
    if (observation.evidenceClass !== 'managed-policy' && observation.evidenceClass !== 'org-policy') continue;
    // Exactly one identity of the observed class must carry this observation.
    const owners = carriers.get(`${observation.evidenceClass}\u0000${observation.observationId}`) ?? [];
    const owner = owners.length === 1 ? owners[0] : undefined;
    if (owner === undefined) continue;
    for (const document of observation.documents) {
      builder.edge('HAS_POLICY_DOCUMENT', owner.identityId, documentNode(builder, document), `${observation.evidenceClass}-document`, [observation.observationId]);
    }
  }

  // Policy slots that exist (present, possibly with unknown content).
  for (const slot of snapshot.policySlots) {
    if (slot.status !== 'present' && slot.status !== 'present-content-unknown') continue;
    const owner = slot.ownerResolution === 'resolved' ? slot.owner : builder.node(slot.owner, 'unresolved-reference', slot.owner.replace(/^unresolved:/, ''), 'unresolved');
    const discriminator = `${slot.slotClass}:${text(slot.slotKey)}`;
    if (slot.content.state === 'document') {
      builder.edge('HAS_POLICY_DOCUMENT', owner, documentNode(builder, slot.content.document), discriminator, slot.evidence);
      continue;
    }
    const attached = slot.content.state === 'attached-policy' ? slot.content.target : slot.slotKey;
    if (attached.by === 'policy-arn') {
      builder.edge('ATTACHED_POLICY', owner, target('managed-policy', attached.policyArn), slot.slotClass, slot.evidence);
    } else if (attached.by === 'org-policy-id') {
      builder.edge('ORG_POLICY_ATTACHED', owner, target('org-policy', attached.policyId), slot.slotClass, slot.evidence);
    }
  }

  return {
    schema: GRAPH_SCHEMA,
    snapshot: snapshotRef,
    derivation: { rule: 'structural-graph', version: GRAPH_DERIVATION_VERSION },
    nodes: [...builder.nodes.values()].sort((a, b) => compare(a.nodeId, b.nodeId)),
    edges: [...builder.edges.values()].sort((a, b) => compare(a.edgeId, b.edgeId)),
  };
}
