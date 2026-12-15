// SPDX-License-Identifier: AGPL-3.0-or-later
/** Helpers shared by the M2b validation tests. */
import { classifyDocument } from '../../src/evidence/index.js';
import { sha256Hex } from '../../src/foundation/index.js';
import { REQUEST_SPEC_SCHEMA, RequestSpec, type PolicyEntry } from '../../src/domain/index.js';
import type { World } from './world.js';

export function spec(overrides: Partial<RequestSpec> = {}): RequestSpec {
  const value = {
    schema: REQUEST_SPEC_SCHEMA,
    requestId: 'req-1',
    principalArn: 'arn:aws:iam::111111111111:user/alice',
    action: 'sqs:SendMessage',
    resourceArn: 'arn:aws:sqs:us-east-1:111111111111:orders',
    resourceAccountId: '111111111111',
    sessionPolicy: { state: 'unknown' },
    network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' },
    declaredContext: [],
    ...overrides,
  };
  return RequestSpec.parse(value);
}

/** Parsed documents of the world, by canonical digest. */
export function documentsByDigest(world: World): Map<string, unknown> {
  const out = new Map<string, unknown>();
  for (const text of Object.values(world.files)) {
    const c = classifyDocument(new TextEncoder().encode(text));
    if (c.state === 'accepted') out.set(sha256Hex(c.canonical), c.value);
  }
  return out;
}

/** Documents of the resolved policies by entry id (what the orchestrator loads from the store). */
export function documentsFor(world: World, policies: readonly PolicyEntry[], extra: ReadonlyMap<string, unknown> = new Map()): Map<string, unknown> {
  const byDigest = documentsByDigest(world);
  const out = new Map<string, unknown>();
  for (const p of policies) {
    const doc = byDigest.get(p.document.canonical.sha256) ?? extra.get(p.document.canonical.sha256);
    if (doc !== undefined) out.set(p.entryId, doc);
  }
  return out;
}
