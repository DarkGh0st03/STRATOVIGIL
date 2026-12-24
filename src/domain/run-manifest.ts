// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * RunManifest (architecture 5.2; NFR03).
 *
 * `semantic` holds everything that must be identical across replays of the
 * same inputs, configuration and versions; its RFC 8785 digest is
 * `semanticDigest`. `execution` holds volatile metadata (times, durations,
 * resource use) and is excluded from that digest. The manifest is published
 * last, after every referenced object has been verified in the store.
 */
import { z } from 'zod';
import { AnalysisRunManifest } from './analysis-run.js';
import { ConditionRunManifest } from './condition-run.js';
import { ExposureRunManifest } from './exposure-evidence.js';
import { CanonicalRef, RawRef } from './refs.js';
import { NameValue, Sha256Hex } from './primitives.js';
import { RunExecution } from './run-execution.js';

export const RUN_MANIFEST_SCHEMA = 'stratovigil.run-manifest/v0.1';

export const RunSemantic = z.strictObject({
  command: z.literal('ingest'),
  inputs: z.array(z.strictObject({ role: z.string(), file: z.string(), ref: RawRef })),
  configuration: CanonicalRef,
  semanticConfigDigest: Sha256Hex,
  versions: z.array(NameValue),
  outputs: z.array(z.strictObject({ role: z.string(), ref: CanonicalRef })),
  /** Run-level outcome of ingestion; never an authorisation verdict. */
  outcome: z.enum(['snapshot-published', 'snapshot-published-with-gaps']),
  validityGates: z.array(z.strictObject({ gate: z.string(), status: z.literal('not-run'), note: z.string() })),
});

export const RunManifest = z.strictObject({
  schema: z.literal(RUN_MANIFEST_SCHEMA),
  semantic: RunSemantic,
  semanticDigest: Sha256Hex,
  execution: RunExecution,
});

/**
 * Run manifest of the M3 path commands (`validate`, `verify`). Same
 * publication rules as an ingest run: semantic part and digest, volatile
 * execution metadata outside the digest, manifest published last. Inputs may
 * be raw files or canonical artefacts of earlier runs.
 */
export const PATH_RUN_MANIFEST_SCHEMA = 'stratovigil.path-run-manifest/v0.1';

export const PathRunSemantic = z.strictObject({
  command: z.enum(['validate', 'verify']),
  inputs: z.array(z.strictObject({ role: z.string(), ref: z.union([RawRef, CanonicalRef]) })),
  /**
   * Semantic digests of the published runs this run depends on (ingest run, validate run). A run id hashes the
   * whole manifest, volatile execution metadata included, so it is kept in `provenance`, outside the semantic part.
   */
  dependsOn: z.array(z.strictObject({ role: z.string(), semanticDigest: Sha256Hex })),
  configuration: CanonicalRef,
  semanticConfigDigest: Sha256Hex,
  versions: z.array(NameValue),
  outputs: z.array(z.strictObject({ role: z.string(), ref: CanonicalRef })),
  /** Engine label (validate) or verification status (verify); never an exposed label by itself. */
  outcome: z.enum(['VALIDATED', 'CONDITIONAL', 'UNKNOWN', 'REJECTED', 'INPUT_ERROR', 'VERIFIED', 'FAILED', 'INCONCLUSIVE']),
});

export const PathRunManifest = z.strictObject({
  schema: z.literal(PATH_RUN_MANIFEST_SCHEMA),
  semantic: PathRunSemantic,
  semanticDigest: Sha256Hex,
  execution: RunExecution,
  /** Volatile: run ids of the runs in `semantic.dependsOn`, same roles and order; located by id, checked by semantic digest. */
  provenance: z.strictObject({ dependsOnRuns: z.array(z.strictObject({ role: z.string(), runId: Sha256Hex })) }),
});

/** Any published run manifest. */
export const AnyRunManifest = z.union([RunManifest, PathRunManifest, ConditionRunManifest, AnalysisRunManifest, ExposureRunManifest]);

export type RunSemantic = z.infer<typeof RunSemantic>;
export type PathRunSemantic = z.infer<typeof PathRunSemantic>;
export type PathRunManifest = z.infer<typeof PathRunManifest>;
export type AnyRunManifest = z.infer<typeof AnyRunManifest>;
export type RunManifest = z.infer<typeof RunManifest>;
