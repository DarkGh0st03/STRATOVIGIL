// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What imported claims of internet exposure say about each resource, and which
 * resources of the snapshot nobody made a claim about. A claim is repeated and
 * dated, never checked. Pure.
 */
import { EXPOSURE_LIMITS, EXPOSURE_RECORD_SCHEMA, NOT_VALIDATED, type CanonicalRef, type ExposureEvidence, type ExposureRecord, type ExposureState, type IngestConfig, type Snapshot } from '../domain/index.js';
import { freshness } from './rules.js';

export const EXPOSURE_RULE_VERSION = '0.1.0';

type Claims = ExposureRecord['resources'][number]['claims'];

/**
 * Two fresh claims that exclude each other are a conflict, whatever else is
 * said. Otherwise the fresh ones have to agree and determine something, and no
 * older, undated or later claim may say the opposite: then it is unknown.
 */
function stateOf(claims: Claims): ExposureState {
  const said = new Set(claims.filter((c) => c.freshness === 'fresh').map((c) => c.claim));
  if (said.has('exposed') && said.has('not-exposed')) return 'conflicting';
  if (said.size !== 1 || said.has('undetermined')) return 'unknown';
  const exposed = said.has('exposed');
  if (claims.some((c) => c.claim === (exposed ? 'not-exposed' : 'exposed'))) return 'unknown';
  return exposed ? 'reported-exposed' : 'reported-not-exposed';
}

const order = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export function exposureRecord(evidence: ExposureEvidence, snapshot: Snapshot, snapshotRef: CanonicalRef, config: IngestConfig): ExposureRecord {
  const present = snapshot.identities.flatMap(({ arn, entityType, existence }) => (arn !== null && (existence === 'current' || existence === 'unknown') ? [{ arn, entityType }] : []));
  const known = new Set(present.map((i) => i.arn));
  const resources = new Set(present.flatMap((i) => (i.entityType === 'resource' ? [i.arn] : [])));
  const about = new Map<string, Claims>();
  for (const { claimId, resourceArn, claim, observedAt } of evidence.claims) {
    const claims = about.get(resourceArn) ?? [];
    claims.push({ claimId, claim, observedAt, freshness: freshness(config, 'resource', observedAt) });
    about.set(resourceArn, claims);
  }
  const without = [...resources].filter((arn) => !about.has(arn)).sort(order);
  return {
    schema: EXPOSURE_RECORD_SCHEMA,
    validation: NOT_VALIDATED,
    evidenceId: evidence.evidenceId,
    source: evidence.source,
    snapshot: snapshotRef,
    analysisAsOf: snapshot.analysisAsOf,
    resources: [...about].sort(([a], [b]) => order(a, b)).map(([resourceArn, claims]) => ({ resourceArn, inSnapshot: known.has(resourceArn), state: stateOf(claims), claims: claims.sort((a, b) => order(a.claimId, b.claimId)) })),
    coverage: { snapshotResources: resources.size, withClaim: resources.size - without.length, withoutClaim: without.length, listed: without.slice(0, EXPOSURE_LIMITS.maxListed) },
  };
}
