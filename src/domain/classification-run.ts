// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The stored form of a classification (M4c): a manifest that names, by the
 * digest of their bytes, every input the classification consumed, the
 * semantic profile, the build, the claim of the engine, the record of its
 * verification and the uncertainty report. A manifest is itself a claim: a
 * reader verifies again. It never says that a request is authorized.
 * See docs/phase-08/m4c/STORED_CLASSIFICATION_MODEL.md.
 */
import { z } from 'zod';
import { BuildIdentity } from './path.js';
import { CanonicalRef } from './refs.js';
import { ExposedOutcome } from './request-classification.js';
import { SemanticProfileName } from './supplied-history.js';

export const CLASSIFICATION_RUN_SCHEMA = 'stratovigil.classification-run/v0.2';
export const CLASSIFICATION_RUN_LIMITS = Object.freeze({
  /** Canonical bytes of a manifest. */
  maxManifestBytes: 64 * 1024,
  /** Canonical bytes of any object a manifest names. */
  maxObjectBytes: 64 * 1024 * 1024,
});

/** Group evidence and the group adapter output made from it and from the snapshot; null when none was supplied. */
const GroupInputs = z.union([z.strictObject({ evidence: CanonicalRef, output: CanonicalRef }), z.null()]);

/** The snapshot, and what was asked about it. Policy documents are bound through the snapshot. */
export const ClassificationInputs = z.discriminatedUnion('scope', [
  z.strictObject({ scope: z.literal('request'), snapshot: CanonicalRef, spec: CanonicalRef, domains: CanonicalRef, groups: GroupInputs }),
  z.strictObject({
    scope: z.literal('history'),
    snapshot: CanonicalRef,
    suppliedHistory: CanonicalRef,
    historyVerification: CanonicalRef,
    /** The build that made the record of the history. */
    historyBuild: BuildIdentity,
    requests: CanonicalRef,
    documents: CanonicalRef,
    groups: GroupInputs,
  }),
]);

export const ClassificationRunManifest = z.strictObject({
  schema: z.literal(CLASSIFICATION_RUN_SCHEMA),
  inputs: ClassificationInputs,
  profile: SemanticProfileName,
  build: BuildIdentity,
  classification: CanonicalRef,
  verification: CanonicalRef,
  uncertainty: CanonicalRef,
  outcome: ExposedOutcome,
  authorization: z.literal('not-established'),
});
export type ClassificationInputs = z.infer<typeof ClassificationInputs>;
export type ClassificationRunManifest = z.infer<typeof ClassificationRunManifest>;
