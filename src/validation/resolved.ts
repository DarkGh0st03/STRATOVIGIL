// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Assembly of the resolved request (M2b.2): the resolver output and the
 * built context, bound to the request specification digest, the snapshot
 * configuration and the registry version. Validated against the contract
 * before it is returned.
 */
import { RESOLVED_REQUEST_SCHEMA, ResolvedRequest, type RequestSpec, type Snapshot } from '../domain/index.js';
import { REGISTRY_VERSION } from '../transitions/index.js';
import type { BuiltContext } from './context.js';
import { digestOf, type PolicyResolution } from './resolver.js';

export function assembleResolvedRequest(snapshot: Snapshot, spec: RequestSpec, resolution: PolicyResolution, built: BuiltContext): ResolvedRequest {
  const candidate: ResolvedRequest = {
    schema: RESOLVED_REQUEST_SCHEMA,
    requestId: spec.requestId,
    specDigest: digestOf(spec),
    snapshot: { semanticConfigDigest: snapshot.semanticConfigDigest, analysisAsOf: snapshot.analysisAsOf, schema: snapshot.schema },
    registry: { version: REGISTRY_VERSION, entryId: resolution.registryEntry?.entryId ?? null },
    facts: resolution.facts,
    policies: [...resolution.policies],
    orgLevels: { scp: [...resolution.orgLevels.scp], rcp: [...resolution.orgLevels.rcp] },
    coverage: [...resolution.coverage],
    context: built.context,
    blockers: [...resolution.blockers, ...built.blockers],
    inputErrors: [...resolution.inputErrors],
  };
  const parsed = ResolvedRequest.safeParse(candidate);
  if (!parsed.success) throw new Error(`internal: resolved request violates its contract: ${JSON.stringify(parsed.error.issues.slice(0, 3))}`);
  return parsed.data;
}
