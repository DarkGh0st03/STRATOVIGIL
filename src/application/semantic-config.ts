// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Semantic configuration (M1d; ST11 initial, TM21).
 *
 * The semantic configuration is the ingest configuration together with every
 * version and bound that can change a semantic artefact. Its RFC 8785 digest
 * is recorded in the snapshot, the snapshot manifest and the run manifest. A
 * change to the analysis time, scope, freshness policy, consistency window,
 * source precedence, assumptions, input bounds or component versions changes
 * the digest; formatting of the configuration file does not.
 */
import {
  BUNDLE_LIMITS,
  CANDIDATE_LIMITS,
  CONFIG_LIMITS,
  FIXTURE_BUNDLE_SCHEMA,
  GRAPH_SCHEMA,
  INPUT_BOUNDS_PROFILE,
  MAX_DOCUMENT_FILES,
  MAX_RETAINED_DOCUMENT_BYTES,
  MAX_TOTAL_DOCUMENT_BYTES,
  POLICY_DOCUMENT_LIMITS,
  RUN_MANIFEST_SCHEMA,
  SNAPSHOT_MANIFEST_SCHEMA,
  SNAPSHOT_SCHEMA,
  CANDIDATE_RECORDS_SCHEMA,
  CANDIDATE_SET_SCHEMA,
  INGEST_CONFIG_SCHEMA,
  type AcquisitionStatus,
  type IngestConfig,
  type NameValue,
  type SnapshotManifest,
} from '../domain/index.js';
import { NORMALIZER_VERSION } from '../evidence/index.js';
import { CANDIDATE_STRUCTURE_RULES, GRAPH_DERIVATION_VERSION } from '../graph/index.js';
import { canonicalDigest, PRODUCT_NAME, PRODUCT_VERSION } from '../foundation/index.js';

export const SEMANTIC_CONFIG_SCHEMA = 'stratovigil.semantic-config/v0.1';
export const INGEST_PROTOCOL_VERSION = '0.1.0';

/** Component and schema versions that are part of the semantic configuration. */
export function semanticVersions(): NameValue[] {
  return [
    { name: 'product', value: `${PRODUCT_NAME}@${PRODUCT_VERSION}` },
    { name: 'ingest-protocol', value: INGEST_PROTOCOL_VERSION },
    { name: 'normalizer', value: NORMALIZER_VERSION },
    { name: 'graph-derivation', value: GRAPH_DERIVATION_VERSION },
    { name: 'candidate-structure', value: CANDIDATE_STRUCTURE_RULES },
    { name: 'canonicalization', value: 'RFC8785' },
    { name: 'digest', value: 'SHA-256' },
    { name: 'toolchain-required', value: 'node >=26.14.0 <27' },
    { name: 'schema.fixture-bundle', value: FIXTURE_BUNDLE_SCHEMA },
    { name: 'schema.ingest-config', value: INGEST_CONFIG_SCHEMA },
    { name: 'schema.snapshot', value: SNAPSHOT_SCHEMA },
    { name: 'schema.snapshot-manifest', value: SNAPSHOT_MANIFEST_SCHEMA },
    { name: 'schema.graph', value: GRAPH_SCHEMA },
    { name: 'schema.candidate-set', value: CANDIDATE_SET_SCHEMA },
    { name: 'schema.candidate-records', value: CANDIDATE_RECORDS_SCHEMA },
    { name: 'schema.run-manifest', value: RUN_MANIFEST_SCHEMA },
    { name: 'transition-catalog', value: 'none (M1)' },
    { name: 'evaluator', value: 'none (M1)' },
  ];
}

export interface SemanticConfig {
  readonly schema: typeof SEMANTIC_CONFIG_SCHEMA;
  readonly config: IngestConfig;
  readonly versions: readonly NameValue[];
  readonly inputBounds: {
    readonly profile: string;
    readonly policyDocument: typeof POLICY_DOCUMENT_LIMITS;
    readonly bundle: typeof BUNDLE_LIMITS;
    readonly config: typeof CONFIG_LIMITS;
    readonly candidates: typeof CANDIDATE_LIMITS;
    readonly maxRetainedDocumentBytes: number;
    readonly maxTotalDocumentBytes: number;
    readonly maxDocumentFiles: number;
  };
}

export function semanticConfigOf(config: IngestConfig): SemanticConfig {
  return {
    schema: SEMANTIC_CONFIG_SCHEMA,
    config,
    versions: semanticVersions(),
    inputBounds: {
      profile: INPUT_BOUNDS_PROFILE,
      policyDocument: POLICY_DOCUMENT_LIMITS,
      bundle: BUNDLE_LIMITS,
      config: CONFIG_LIMITS,
      candidates: CANDIDATE_LIMITS,
      maxRetainedDocumentBytes: MAX_RETAINED_DOCUMENT_BYTES,
      maxTotalDocumentBytes: MAX_TOTAL_DOCUMENT_BYTES,
      maxDocumentFiles: MAX_DOCUMENT_FILES,
    },
  };
}

/** Protocol identity recorded in every snapshot manifest of an `ingest` run. */
export const INGEST_PROTOCOL = Object.freeze({ name: 'stratovigil-m1-ingest', version: INGEST_PROTOCOL_VERSION } as const);

/** Coverage summary of a snapshot, as recorded in its snapshot manifest. */
export function coverageSummaryOf(coverage: readonly { readonly status: AcquisitionStatus }[]): SnapshotManifest['coverageSummary'] {
  const byStatus = new Map<AcquisitionStatus, number>();
  for (const entry of coverage) byStatus.set(entry.status, (byStatus.get(entry.status) ?? 0) + 1);
  return {
    entries: coverage.length,
    byStatus: [...byStatus.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([status, count]) => ({ status, count })),
  };
}

export function semanticConfigDigest(config: IngestConfig): string {
  const digest = canonicalDigest(semanticConfigOf(config));
  if (!digest.ok) throw new Error(`internal: ${digest.error}`);
  return digest.value;
}
