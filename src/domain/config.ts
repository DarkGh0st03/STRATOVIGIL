// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Ingest configuration (M1d; ST11, TM21).
 *
 * Every field here is semantic configuration: it is canonicalised together
 * with the component versions into the semantic configuration digest, so a
 * change to the analysis time, scope, freshness policy, consistency window,
 * source precedence, assumptions or input bounds changes the digest. Nothing
 * is read from the clock or the environment.
 */
import { z } from 'zod';
import { AnalysisScope, EvidenceClass } from './snapshot.js';
import { LocalId, Timestamp } from './primitives.js';

export const INGEST_CONFIG_SCHEMA = 'stratovigil.ingest-config/v0.1';

export const IngestConfig = z.strictObject({
  schema: z.literal(INGEST_CONFIG_SCHEMA),
  /** The instant evidence is judged against. Never defaulted to the current time. */
  analysisAsOf: Timestamp,
  scope: AnalysisScope,
  freshness: z.strictObject({
    policyVersion: z.string().regex(/^[A-Za-z0-9._-]{1,64}$/),
    defaultMaxAgeSeconds: z.number().int().min(0).max(31_536_000),
    perClass: z.array(z.strictObject({ evidenceClass: EvidenceClass, maxAgeSeconds: z.number().int().min(0).max(31_536_000) })).max(32),
  }),
  /** Observations later than analysisAsOf by more than this are not used as current evidence. */
  consistencyWindowSeconds: z.number().int().min(0).max(86_400),
  /** Earlier sources win a conflict over later ones; sources not listed never win. */
  sourcePrecedence: z.array(LocalId).max(64),
  assumptions: z.array(z.strictObject({ assumptionId: LocalId, statement: z.string().min(1).max(2048), scope: z.string().min(1).max(256) })).max(256),
  /** Input bound profile in force (see domain/input-bounds.ts); recorded so a change is visible. */
  inputBoundsProfile: z.literal('m1-default'),
});

export type IngestConfig = z.infer<typeof IngestConfig>;
