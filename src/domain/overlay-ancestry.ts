// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Versioned contract of an overlay ancestry manifest (M4a).
 *
 * An ancestry manifest records how one overlay was built: the adapter output
 * that holds its seed overlay, the evidence state it is laid over, and the
 * ordered write sets that lead from the seed to the final overlay, each with
 * the overlay it applies to and the overlay it gives. It is stored apart from
 * the overlays: the state-overlay and write-set contracts
 * (`state-overlay.ts`) do not change, and every write set is an artefact of
 * its own, named here by its canonical reference.
 *
 * The manifest is a canonical object. Its identity is the SHA-256 of its RFC
 * 8785 bytes and covers the whole history: another seed, another lineage
 * anchor, another write set, another order or another intermediate overlay
 * gives another identity. No identity is written inside the manifest: an
 * artefact cannot name its own expected identity. The expected identity is
 * what the caller of the verifier supplies.
 *
 * The digests in the manifest are claims. Only the verifier establishes
 * them, by verifying the seed and applying every write set again.
 *
 * A write set is a hypothetical, modelled change. An ancestry is a
 * reproducible history of such changes: not an operation that was executed,
 * nor one that anybody was authorized to execute.
 */
import { z } from 'zod';
import { FixtureFile } from './fixture.js';
import { GROUP_OVERLAY_ADAPTER_SCHEMA } from './group-overlay-adapter.js';
import { MAX_DOCUMENT_FILES } from './input-bounds.js';
import { M1_OVERLAY_ADAPTER_SCHEMA } from './m1-overlay-adapter.js';
import { Sha256Hex } from './primitives.js';
import { CanonicalRef } from './refs.js';
import { OverlayBase, STATE_OVERLAY_LIMITS } from './state-overlay.js';

export const OVERLAY_ANCESTRY_SCHEMA = 'stratovigil.overlay-ancestry/v0.1';

/** Bounds of an ancestry manifest. The number of steps is the generation limit of the overlay contract. */
export const OVERLAY_ANCESTRY_LIMITS = Object.freeze({
  maxSteps: STATE_OVERLAY_LIMITS.maxGeneration,
  maxManifestBytes: 4 * 1024 * 1024,
  maxManifestDepth: 8,
  maxSelectedDocuments: MAX_DOCUMENT_FILES,
});

const L = OVERLAY_ANCESTRY_LIMITS;

const seedFields = {
  /** The canonical adapter output that holds the evidence state and the seed overlay. */
  output: CanonicalRef,
  /** The identity the adapter output records for itself (`artifactDigest`). */
  artifactDigest: Sha256Hex,
  /** The seed overlay of that output (generation 0). */
  overlayDigest: Sha256Hex,
};

/** Seed held by a v0.1 adapter output, whose lineage is anchored to a published ingest run. */
export const M1AncestrySeed = z.strictObject({
  contract: z.literal(M1_OVERLAY_ADAPTER_SCHEMA),
  ...seedFields,
  lineage: z.strictObject({
    anchor: z.literal('ingest-run'),
    runId: Sha256Hex,
    /**
     * The document files supplied to the adapter (sorted, unique), or null
     * when the number the output records determines them. A v0.1 output binds
     * the number only.
     */
    documentSelection: z.union([z.array(FixtureFile).max(L.maxSelectedDocuments), z.null()]),
  }),
});

/** Seed held by a v0.2 adapter output, whose lineage is anchored to a group-evidence manifest. */
export const GroupAncestrySeed = z.strictObject({
  contract: z.literal(GROUP_OVERLAY_ADAPTER_SCHEMA),
  ...seedFields,
  lineage: z.strictObject({ anchor: z.literal('group-evidence-manifest'), manifest: CanonicalRef }),
});

/** The seed, by its adapter contract. The contract is always stated, never inferred from the output. */
export const AncestrySeed = z.discriminatedUnion('contract', [M1AncestrySeed, GroupAncestrySeed]);

/** One write set applied to one overlay. */
export const AncestryStep = z.strictObject({
  /** The canonical write-set document (`stratovigil.state-write-set/v0.1`). */
  writeSet: CanonicalRef,
  /** Digest of the overlay the write set applies to. */
  parent: Sha256Hex,
  /** Digest of the overlay it gives. */
  child: Sha256Hex,
});

export const OverlayAncestryManifest = z.strictObject({
  schema: z.literal(OVERLAY_ANCESTRY_SCHEMA),
  seed: AncestrySeed,
  /** The evidence state every overlay of the history is laid over. */
  base: OverlayBase,
  /** In application order; empty when the final overlay is the seed. */
  steps: z.array(AncestryStep).max(L.maxSteps),
  final: z.strictObject({ overlayDigest: Sha256Hex, generation: z.number().int().min(0).max(L.maxSteps) }),
});

export type M1AncestrySeed = z.infer<typeof M1AncestrySeed>;
export type GroupAncestrySeed = z.infer<typeof GroupAncestrySeed>;
export type AncestrySeed = z.infer<typeof AncestrySeed>;
export type AncestryStep = z.infer<typeof AncestryStep>;
export type OverlayAncestryManifest = z.infer<typeof OverlayAncestryManifest>;
