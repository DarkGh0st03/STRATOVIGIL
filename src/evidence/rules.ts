// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Versioned normalisation rules (M1c; FR08, MC7).
 */
import type {
  AcquisitionStatus,
  EvidenceClass,
  Freshness,
  IngestConfig,
  ObservationInput,
  Quality,
  SourceDeclaration,
  TimeOrUnknown,
  Timestamp,
} from '../domain/index.js';

export const NORMALIZER_VERSION = '0.3.0';
export const RULE_ACQUISITION = { rule: 'acquisition-status', version: '0.1' } as const;
export const RULE_FRESHNESS = { rule: 'freshness', version: '0.1' } as const;
export const RULE_OBSERVED = { rule: 'observed-content', version: '0.1' } as const;
export const RULE_ACCOUNT_ROLE = { rule: 'org-account-role', version: '0.1' } as const;

/** Subjects for which a not-found response identifies one absent entity or slot. */
const ABSENCE_MEANINGFUL = new Set([
  'account',
  'organizational-unit',
  'principal',
  'managed-policy',
  'org-policy',
  'policy-slot',
  'session',
  'resource',
]);

/**
 * FR08 acquisition status. An emulator gap is an error even when the
 * transport reports AccessDenied or success; a genuine AccessDenied during
 * collection is a coverage gap, never an IAM decision.
 */
export function acquisitionStatus(
  observation: ObservationInput,
  source: SourceDeclaration,
): { status: AcquisitionStatus; reason: string | null } {
  const { service, operation } = observation.request;
  const gap = source.sourceKind === 'emulator' && source.knownGaps.some((g) => g.service === service && g.operation === operation);
  if (gap) {
    const code = observation.transport.code === null ? '' : ` (transport reported ${observation.transport.code})`;
    return { status: 'error', reason: `emulator-gap: ${service}:${operation} is not faithfully emulated${code}` };
  }
  switch (observation.transport.outcome) {
    case 'success':
      return { status: 'ok', reason: null };
    case 'access-denied':
      return { status: 'access-denied', reason: 'collection access denied; not an IAM authorisation result' };
    case 'not-found':
      return ABSENCE_MEANINGFUL.has(observation.subject.kind)
        ? { status: 'evidenced-absent', reason: 'not-found response for an identified subject' }
        : { status: 'error', reason: `not-found is not interpretable for ${observation.subject.kind}` };
    case 'throttled':
      return { status: 'error', reason: 'throttled' };
    case 'error':
      return { status: 'error', reason: 'collection error' };
    case 'not-attempted':
      return { status: 'not-attempted', reason: 'not attempted' };
  }
}

export function quality(source: SourceDeclaration): Quality {
  switch (source.sourceKind) {
    case 'synthetic-api':
      return 'synthetic-api';
    case 'emulator':
      return 'emulated';
    case 'handwritten':
      return 'handwritten';
  }
}

function maxAge(config: IngestConfig, evidenceClass: EvidenceClass): number {
  return config.freshness.perClass.find((c) => c.evidenceClass === evidenceClass)?.maxAgeSeconds ?? config.freshness.defaultMaxAgeSeconds;
}

/** The parameters one observation time is judged against. */
export interface FreshnessParameters {
  readonly asOf: Timestamp;
  readonly maxAgeSeconds: number;
  /** How much later than `asOf` an observation may be and still count as current. */
  readonly toleranceSeconds: number;
}

/**
 * Freshness of an observation time against an explicit analysis time. Both
 * limits are inclusive; an observation inside the tolerance has age 0; an
 * unknown time is never fresh. The one calculation of the M1 rule below and
 * of the state-freshness assessment.
 */
export function freshnessAt(p: FreshnessParameters, observedAt: TimeOrUnknown): Freshness {
  if (observedAt === 'unknown') return 'time-unknown';
  const asOf = Date.parse(p.asOf);
  const at = Date.parse(observedAt);
  if (at > asOf + p.toleranceSeconds * 1000) return 'after-analysis-time';
  const ageSeconds = Math.max(0, (asOf - at) / 1000);
  return ageSeconds > p.maxAgeSeconds ? 'stale' : 'fresh';
}

/** M1 freshness of an observation of one evidence class, under the ingest configuration. */
export function freshness(config: IngestConfig, evidenceClass: EvidenceClass, observedAt: TimeOrUnknown): Freshness {
  return freshnessAt({ asOf: config.analysisAsOf, maxAgeSeconds: maxAge(config, evidenceClass), toleranceSeconds: config.consistencyWindowSeconds }, observedAt);
}
