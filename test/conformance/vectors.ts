// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Typed reader for the frozen M2a conformance vectors
 * (docs/phase-08/m2a/CONFORMANCE_VECTORS.md). Structural validation only: the
 * expected outcomes are data and are never computed here.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const VECTOR_FILE = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  'vectors',
  'iam-conformance-vectors.v0.1.json',
);

/** Digest recorded in the freeze commit (CONFORMANCE_VECTORS.md). */
export const FROZEN_SHA256 = '2eebc9b3534ef0dc650c1f26064b664820dde8266a189e3ddae9b2b8c03cd810';

export type ContextState =
  | { readonly state: 'present'; readonly value: string | readonly string[] }
  | { readonly state: 'absent' }
  | { readonly state: 'unknown' }
  | { readonly state: 'present-value-unknown' };

export interface NamedPolicy {
  readonly name: string;
  /** Parsed policy document, or undefined when the vector gives documentRaw. */
  readonly document?: unknown;
  readonly documentRaw?: string;
}

export interface OrgLevel {
  readonly level: string;
  readonly policies: readonly NamedPolicy[];
}

export interface VectorPolicies {
  readonly identity: readonly NamedPolicy[];
  readonly resource?: unknown;
  readonly permissionsBoundary?: readonly NamedPolicy[];
  readonly session?: unknown;
  readonly scp?: readonly OrgLevel[];
  readonly rcp?: readonly OrgLevel[];
  readonly vpcEndpoint?: readonly NamedPolicy[];
}

export type Decision = 'Allow' | 'Deny' | 'Unknown' | 'Error';
export type DenyKind = 'explicit' | 'implicit';
export type PolicyClass = 'identity' | 'resource' | 'permissionsBoundary' | 'session' | 'scp' | 'rcp' | 'vpcEndpoint';

export interface Expected {
  readonly decision: Decision;
  readonly denyKind?: DenyKind;
  readonly decisive?: readonly { readonly policyClass: PolicyClass; readonly sid: string }[];
  readonly residual?: { readonly operator: string; readonly key: string; readonly values: readonly string[] };
  readonly mustReportIgnoredKeys?: readonly string[];
}

export interface Vector {
  readonly id: string;
  readonly title: string;
  readonly capabilities: readonly string[];
  readonly mandatory: boolean;
  readonly oracleStrength: 'explicit' | 'derived' | 'ambiguous' | 'requirement';
  readonly request: {
    readonly principal: string;
    readonly action: string;
    readonly resource: string;
    readonly resourceAccount: string;
    readonly context: Readonly<Record<string, ContextState>>;
    readonly knowledgeAware?: boolean;
  };
  readonly policies: VectorPolicies;
  readonly expected: Expected;
  readonly rationale: string;
  readonly citations: readonly { readonly source: string; readonly section: string; readonly anchor?: string }[];
}

export interface VectorFile {
  readonly schema: string;
  readonly sources: Readonly<Record<string, string>>;
  readonly vectors: readonly Vector[];
}

export function vectorFileBytes(): Buffer {
  return readFileSync(VECTOR_FILE);
}

export function sha256(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function fail(message: string): never {
  throw new Error(`malformed conformance vector file: ${message}`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Parses the vector file and checks the structure the harness relies on. It
 * rejects anything unexpected instead of guessing.
 */
export function parseVectorFile(bytes: Buffer): VectorFile {
  const data: unknown = JSON.parse(bytes.toString('utf8'));
  if (!isRecord(data)) fail('root is not an object');
  if (data['schema'] !== 'stratovigil.iam-conformance-vectors/v0.1') fail('unexpected schema');
  const vectors = data['vectors'];
  if (!Array.isArray(vectors)) fail('vectors is not an array');
  const ids = new Set<string>();
  for (const raw of vectors as unknown[]) {
    if (!isRecord(raw)) fail('vector is not an object');
    const id = raw['id'];
    if (typeof id !== 'string' || ids.has(id)) fail(`missing or duplicate id ${String(id)}`);
    ids.add(id);
    const request = raw['request'];
    if (!isRecord(request) || !isRecord(request['context'])) fail(`${id}: request.context missing`);
    for (const field of ['principal', 'action', 'resource', 'resourceAccount']) {
      if (typeof request[field] !== 'string') fail(`${id}: request.${field} is not a string`);
    }
    for (const [key, state] of Object.entries(request['context'])) {
      if (!isRecord(state)) fail(`${id}: context ${key} is not an object`);
      const s = state['state'];
      if (s !== 'present' && s !== 'absent' && s !== 'unknown' && s !== 'present-value-unknown') {
        fail(`${id}: context ${key} has unknown state ${String(s)}`);
      }
    }
    const policies = raw['policies'];
    if (!isRecord(policies) || !Array.isArray(policies['identity'])) fail(`${id}: policies.identity missing`);
    const expected = raw['expected'];
    if (!isRecord(expected)) fail(`${id}: expected missing`);
    const decision = expected['decision'];
    if (decision !== 'Allow' && decision !== 'Deny' && decision !== 'Unknown' && decision !== 'Error') {
      fail(`${id}: unknown expected decision ${String(decision)}`);
    }
    if (!Array.isArray(raw['citations']) || raw['citations'].length === 0) fail(`${id}: no citation`);
  }
  return data as unknown as VectorFile;
}
