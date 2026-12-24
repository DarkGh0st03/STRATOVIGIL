// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a custodian records about a benchmark before and after it runs (M7b;
 * FR28, FR39): two small files in a git repository of their own, and the raw
 * git objects that show both commits, their order and the tip of the remote.
 * See docs/phase-08/m7b/BENCHMARK_ANCHOR.md.
 */
import { z } from 'zod';
import { LocalId, Sha256Hex } from './primitives.js';

export const PRE_RUN_ENTRY_SCHEMA = 'stratovigil.pre-run-entry/v0.1';
export const POST_RUN_ENTRY_SCHEMA = 'stratovigil.post-run-entry/v0.1';
export const ANCHOR_PROOF_SCHEMA = 'stratovigil.anchor-proof/v0.1';
export const ANCHOR_LIMITS = Object.freeze({ maxObjects: 1024, maxObjectBytes: 256 * 1024 });

/** The id of a git object in a repository that uses SHA-1, as most do. */
export const GitObjectId = z.string().regex(/^[0-9a-f]{40}$/, 'expected a git object id');

/** Recorded before the run. All digests are of the RFC 8785 form of the document. */
export const PreRunEntry = z.strictObject({
  schema: z.literal(PRE_RUN_ENTRY_SCHEMA),
  protocolDigest: Sha256Hex,
  scenarioSetDigest: Sha256Hex,
  labelSetDigest: Sha256Hex,
});
/** Recorded after the run and before the labels are opened. */
export const PostRunEntry = z.strictObject({
  schema: z.literal(POST_RUN_ENTRY_SCHEMA),
  preRunCommit: GitObjectId,
  sealedRunDigest: Sha256Hex,
  gateRecordDigest: Sha256Hex,
});
/** The names of the two files in their directory. */
export const LEDGER_FILES = Object.freeze({ preRun: 'pre-run.json', postRun: 'post-run.json' });

/** Raw objects without their ids: whoever reads them computes the ids. */
export const AnchorProof = z.strictObject({
  schema: z.literal(ANCHOR_PROOF_SCHEMA),
  /** Directory of the two files in the repository. */
  ledger: LocalId,
  preRunCommit: GitObjectId,
  postRunCommit: GitObjectId,
  /** The commit at the end of the branch, as the custodian read it from the remote. */
  remoteTip: GitObjectId,
  objects: z
    .array(z.strictObject({ type: z.enum(['commit', 'tree', 'blob']), base64: z.base64().max(Math.ceil(ANCHOR_LIMITS.maxObjectBytes / 3) * 4) }))
    .min(1)
    .max(ANCHOR_LIMITS.maxObjects),
});

export type PreRunEntry = z.infer<typeof PreRunEntry>;
export type PostRunEntry = z.infer<typeof PostRunEntry>;
export type AnchorProof = z.infer<typeof AnchorProof>;
