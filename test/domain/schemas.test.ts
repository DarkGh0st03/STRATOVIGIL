// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Domain schema strictness (M1a): unknown members, prototype keys, missing
 * fields and malformed scalars are rejected, never stripped or defaulted.
 */
import { describe, expect, it } from 'vitest';
import { decodeJson, type JsonValue } from '../../src/foundation/index.js';
import {
  Arn,
  BUNDLE_LIMITS,
  CandidatePath,
  FixtureBundle,
  IngestConfig,
  ObservationInput,
  RawRef,
  Timestamp,
} from '../../src/domain/index.js';

function decoded(text: string): JsonValue {
  const result = decodeJson(new TextEncoder().encode(text), BUNDLE_LIMITS);
  if (!result.ok) throw new Error(result.error.message);
  return result.value;
}

const observation = {
  observationId: 'obs-1',
  sourceId: 'src',
  request: { service: 'iam', operation: 'GetRole', partition: 'aws', accountId: '111111111111', region: null },
  subject: { kind: 'principal', principalType: 'role', arn: 'arn:aws:iam::111111111111:role/app' },
  transport: { outcome: 'success', code: null },
  observedAt: '2026-12-01T00:00:00Z',
  collectedAt: 'unknown',
  content: { uniqueId: 'AROAEXAMPLEEXAMPLE01', name: 'app', path: '/' },
};

describe('strict objects', () => {
  it('accepts a complete observation', () => {
    expect(ObservationInput.safeParse(observation).success).toBe(true);
  });

  it.each(['__proto__', 'constructor', 'prototype', 'extra'])('rejects an unknown member %s from decoded input', (key) => {
    const text = JSON.stringify(observation).replace('{', `{"${key}":{"x":1},`);
    const result = ObservationInput.safeParse(decoded(text));
    expect(result.success).toBe(false);
    expect(Object.prototype).not.toHaveProperty('x');
  });

  it.each(['observedAt', 'collectedAt', 'content', 'request'])('rejects a missing %s (no implicit default)', (key) => {
    const copy = Object.fromEntries(Object.entries(observation).filter(([name]) => name !== key));
    expect(ObservationInput.safeParse(copy).success).toBe(false);
  });

  it('keeps null content distinct from missing content', () => {
    expect(ObservationInput.safeParse({ ...observation, content: null }).success).toBe(true);
  });

  it('rejects wrong types instead of coercing', () => {
    expect(RawRef.safeParse({ kind: 'raw', sha256: 'A'.repeat(64), size: 1 }).success).toBe(false);
    expect(RawRef.safeParse({ kind: 'raw', sha256: 'a'.repeat(64), size: '1' }).success).toBe(false);
    expect(RawRef.safeParse({ kind: 'canonical', sha256: 'a'.repeat(64), size: 1 }).success).toBe(false);
  });
});

describe('scalars', () => {
  it.each(['2026-12-01T00:00:00Z', '2026-12-01T00:00:00.123Z', '2024-02-29T23:59:59Z'])('accepts timestamp %s', (t) => {
    expect(Timestamp.safeParse(t).success).toBe(true);
  });

  it.each(['2026-02-30T00:00:00Z', '2026-12-01T00:00:00+01:00', '2026-12-01', 'unknown', '2026-12-01T24:00:00Z'])(
    'rejects timestamp %s',
    (t) => {
      expect(Timestamp.safeParse(t).success).toBe(false);
    },
  );

  it.each(['arn:aws:iam::111111111111:role/app', 'arn:aws:s3:::bucket', 'arn:aws:iam::aws:policy/ReadOnlyAccess'])(
    'accepts ARN %s',
    (arn) => {
      expect(Arn.safeParse(arn).success).toBe(true);
    },
  );

  it.each(['not-an-arn', 'arn:aws:iam::11111111111:role/x', 'arn:aws:iam::111111111111:', 'arn:other:iam::111111111111:role/x'])(
    'rejects ARN %s',
    (arn) => {
      expect(Arn.safeParse(arn).success).toBe(false);
    },
  );
});

describe('artefact envelopes', () => {
  it('requires the exact schema identifier and synthetic origin for bundles', () => {
    const bundle = {
      schema: 'stratovigil.fixture-bundle/v0.1',
      bundleId: 'b',
      origin: 'synthetic',
      description: '',
      sources: [{ sourceId: 'src', sourceKind: 'synthetic-api', tool: 't', toolVersion: '1', knownGaps: [] }],
      observations: [],
    };
    expect(FixtureBundle.safeParse(bundle).success).toBe(true);
    expect(FixtureBundle.safeParse({ ...bundle, schema: 'stratovigil.fixture-bundle/v0.2' }).success).toBe(false);
    expect(FixtureBundle.safeParse({ ...bundle, origin: 'production' }).success).toBe(false);
    expect(FixtureBundle.safeParse({ ...bundle, sources: [] }).success).toBe(false);
  });

  it('requires an explicit analysis time in the configuration', () => {
    const config = {
      schema: 'stratovigil.ingest-config/v0.1',
      analysisAsOf: '2026-12-01T00:00:00Z',
      scope: { partition: 'aws', accountIds: ['111111111111'], regions: [], evidenceClasses: [] },
      freshness: { policyVersion: 'f1', defaultMaxAgeSeconds: 86400, perClass: [] },
      consistencyWindowSeconds: 0,
      sourcePrecedence: [],
      assumptions: [],
      inputBoundsProfile: 'm1-default',
    };
    expect(IngestConfig.safeParse(config).success).toBe(true);
    const withoutTime = Object.fromEntries(Object.entries(config).filter(([name]) => name !== 'analysisAsOf'));
    expect(IngestConfig.safeParse(withoutTime).success).toBe(false);
  });

  it('rejects a candidate without transitions or bounds', () => {
    expect(CandidatePath.safeParse({ candidateId: 'c' }).success).toBe(false);
  });
});
