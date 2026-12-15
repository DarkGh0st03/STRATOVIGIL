// SPDX-License-Identifier: AGPL-3.0-or-later
/** Builders for synthetic bundles used by the evidence and graph tests (no filesystem). */
import { classifyDocument, normalize, validateBundle } from '../../src/evidence/index.js';
import { canonicalBytes, decodeJson, sha256Hex, type JsonValue } from '../../src/foundation/index.js';
import {
  BUNDLE_LIMITS,
  MAX_RETAINED_DOCUMENT_BYTES,
  Snapshot as SnapshotSchema,
  type DocumentDisposition,
  type IngestConfig,
  type RawRef,
  type Snapshot,
} from '../../src/domain/index.js';

export const A1 = '111111111111';
export const A2 = '222222222222';
export const ORG = 'o-exampleorg1';
export const ROOT = 'r-ab12';
export const AS_OF = '2026-12-01T00:00:00Z';
export const T0 = '2026-11-30T00:00:00Z';

export function config(overrides: Partial<IngestConfig> = {}): IngestConfig {
  return {
    schema: 'stratovigil.ingest-config/v0.1',
    analysisAsOf: AS_OF,
    scope: { partition: 'aws', accountIds: [A1, A2], regions: [], evidenceClasses: [] },
    freshness: { policyVersion: 'test-1', defaultMaxAgeSeconds: 7 * 86_400, perClass: [] },
    consistencyWindowSeconds: 300,
    sourcePrecedence: [],
    assumptions: [],
    inputBoundsProfile: 'm1-default',
    ...overrides,
  };
}

export const SOURCES = [
  { sourceId: 'api', sourceKind: 'synthetic-api', tool: 'fixture', toolVersion: '1', knownGaps: [] },
  { sourceId: 'api2', sourceKind: 'synthetic-api', tool: 'fixture', toolVersion: '1', knownGaps: [] },
  {
    sourceId: 'emu',
    sourceKind: 'emulator',
    tool: 'emulator',
    toolVersion: '1',
    knownGaps: [{ service: 'iam', operation: 'ListRolePolicies' }],
  },
];

let counter = 0;

export interface ObsSpec {
  id?: string;
  source?: string;
  service?: string;
  operation?: string;
  account?: string | null;
  region?: string | null;
  subject: Record<string, unknown>;
  outcome?: string;
  code?: string | null;
  at?: string;
  content?: unknown;
}

export function obs(spec: ObsSpec): Record<string, unknown> {
  counter++;
  return {
    observationId: spec.id ?? `obs-${String(counter)}`,
    sourceId: spec.source ?? 'api',
    request: {
      service: spec.service ?? 'iam',
      operation: spec.operation ?? 'Get',
      partition: 'aws',
      accountId: spec.account === undefined ? A1 : spec.account,
      region: spec.region ?? null,
    },
    subject: spec.subject,
    transport: { outcome: spec.outcome ?? 'success', code: spec.code ?? null },
    observedAt: spec.at ?? T0,
    collectedAt: 'unknown',
    content: spec.content === undefined ? null : spec.content,
  };
}

export function bundle(observations: Record<string, unknown>[]): Record<string, unknown> {
  return {
    schema: 'stratovigil.fixture-bundle/v0.1',
    bundleId: 'test-bundle',
    origin: 'synthetic',
    description: 'test',
    sources: SOURCES,
    observations,
  };
}

export function toJson(value: unknown): JsonValue {
  const decoded = decodeJson(new TextEncoder().encode(JSON.stringify(value)), BUNDLE_LIMITS);
  if (!decoded.ok) throw new Error(decoded.error.message);
  return decoded.value;
}

export function dispositions(files: Record<string, string | Uint8Array>): Map<string, DocumentDisposition> {
  const out = new Map<string, DocumentDisposition>();
  for (const [file, content] of Object.entries(files)) {
    const bytes = typeof content === 'string' ? new TextEncoder().encode(content) : content;
    if (bytes.byteLength > MAX_RETAINED_DOCUMENT_BYTES) {
      out.set(file, { state: 'not-retained', file, reason: 'over-retention-bound', observedSize: bytes.byteLength, message: 'over bound' });
      continue;
    }
    const raw: RawRef = { kind: 'raw', sha256: sha256Hex(bytes), size: bytes.byteLength };
    const classified = classifyDocument(bytes);
    if (classified.state === 'accepted') {
      out.set(file, {
        state: 'accepted',
        file,
        raw,
        canonical: { kind: 'canonical', sha256: sha256Hex(classified.canonical), size: classified.canonical.byteLength },
        grammar: 'not-validated',
      });
    } else {
      out.set(file, {
        state: 'rejected',
        file,
        raw,
        category: classified.error.category,
        code: classified.error.code,
        message: classified.error.message,
        pointer: classified.error.pointer,
      });
    }
  }
  return out;
}

const BUNDLE_RAW: RawRef = { kind: 'raw', sha256: 'b'.repeat(64), size: 1 };

export function snapshotOf(
  observations: Record<string, unknown>[],
  files: Record<string, string | Uint8Array> = {},
  cfg: IngestConfig = config(),
): Snapshot {
  const validated = validateBundle(toJson(bundle(observations)));
  if (!validated.ok) throw new Error(`invalid bundle: ${JSON.stringify(validated.issues)}`);
  const snapshot = normalize({
    validated: validated.value,
    bundleRaw: BUNDLE_RAW,
    config: cfg,
    semanticConfigDigest: 'c'.repeat(64),
    documents: dispositions(files),
  });
  const parsed = SnapshotSchema.safeParse(snapshot);
  if (!parsed.success) throw new Error(`snapshot violates its schema: ${JSON.stringify(parsed.error.issues.slice(0, 3))}`);
  const bytes = canonicalBytes(snapshot);
  if (!bytes.ok) throw new Error(bytes.error);
  return snapshot;
}

export function effective(snapshot: Snapshot, subjectPrefix: string, predicate: string): Snapshot['effective'][number] | undefined {
  if (subjectPrefix === '') throw new Error('empty subject prefix would match every subject');
  return snapshot.effective.find((e) => e.subject.startsWith(subjectPrefix) && e.predicate === predicate);
}

export const role = (name: string, account = A1): string => `arn:aws:iam::${account}:role/${name}`;
export const roleSubject = (name: string, account = A1): Record<string, unknown> => ({ kind: 'principal', principalType: 'role', arn: role(name, account) });
export const roleOwner = (name: string, account = A1, uniqueId = 'unknown'): Record<string, unknown> => ({
  kind: 'principal',
  principalType: 'role',
  arn: role(name, account),
  uniqueId,
});
export const accountId = (snapshot: Snapshot, account: string): string =>
  snapshot.identities.find((i) => i.entityType === 'account' && i.nativeId === account)?.identityId ?? '';
/** Scoped alias key as recorded in snapshot aliases (M1-R3). */
export const aliasOf = (kind: string, id: string, partition = 'aws'): string => `${partition}:${kind}:${id}`;
