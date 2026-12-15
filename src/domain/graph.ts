// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * GraphModel (architecture 5.2): a typed, directed multigraph derived from one
 * snapshot. Edges record structural relations observed as evidence. No edge
 * means "can access", "is allowed" or any effective permission.
 */
import { z } from 'zod';
import { CanonicalRef } from './refs.js';
import { LocalId } from './primitives.js';
import { IdentityExistence } from './snapshot.js';

export const GRAPH_SCHEMA = 'stratovigil.graph/v0.2';

export const NodeType = z.enum([
  'account',
  'organization',
  'org-root',
  'organizational-unit',
  'user',
  'role',
  'managed-policy',
  'org-policy',
  'session',
  'resource',
  'policy-document',
  'unresolved-reference',
]);

export const EdgeType = z.enum([
  'BELONGS_TO',
  'CHILD_OF',
  'ATTACHED_POLICY',
  'HAS_POLICY_DOCUMENT',
  'ORG_POLICY_ATTACHED',
  'SESSION_OF',
  'ASSOCIATED_NETWORK',
]);

export const GraphNode = z.strictObject({
  nodeId: z.string(),
  nodeType: NodeType,
  /** Snapshot identity, document digest or the unresolved alias. */
  ref: z.string(),
  status: z.enum(['identified', 'unresolved', 'document-accepted', 'document-rejected', 'document-not-retained']),
  /** Existence at the analysis time for identity nodes; null for documents and unresolved references. */
  existence: z.union([IdentityExistence, z.null()]),
});

export const GraphEdge = z.strictObject({
  edgeId: z.string(),
  edgeType: EdgeType,
  from: z.string(),
  to: z.string(),
  /** Distinguishes parallel edges of the same type between the same nodes (e.g. slot class). */
  discriminator: z.string(),
  evidence: z.array(LocalId).min(1),
});

export const GraphModel = z.strictObject({
  schema: z.literal(GRAPH_SCHEMA),
  snapshot: CanonicalRef,
  derivation: z.strictObject({ rule: z.literal('structural-graph'), version: z.string() }),
  nodes: z.array(GraphNode),
  edges: z.array(GraphEdge),
});

export type NodeType = z.infer<typeof NodeType>;
export type EdgeType = z.infer<typeof EdgeType>;
export type GraphNode = z.infer<typeof GraphNode>;
export type GraphEdge = z.infer<typeof GraphEdge>;
export type GraphModel = z.infer<typeof GraphModel>;
