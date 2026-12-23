// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `access-review` command (IAM group evidence extension v0.1).
 *
 * Reads a synthetic group evidence bundle (`group-bundle.json` in the fixture
 * directory, with its policy document files) and a group evidence
 * configuration, normalises them into a `GroupEvidence` artefact
 * (`group-input.ts`) and prints either that artefact or the derived access review summary. Read-only:
 * nothing is written to a workspace, no run is published, no AWS access, no
 * evaluator, no verdict. Raw and canonical references are computed exactly
 * as the artefact store would (SHA-256 of the raw bytes, of the RFC 8785
 * canonical bytes), so the output names the exact inputs.
 *
 * The M1 `ingest` command, its schemas and its versions are unchanged.
 */
import { AccessReviewSummary, type CanonicalRef } from '../domain/index.js';
import { accessReviewSummary } from '../evidence/index.js';
import { canonicalBytes, sha256Hex } from '../foundation/index.js';
import { GROUP_BUNDLE_FILE, readGroupInput } from './group-input.js';
import { CommandFailure } from './path-common.js';
import type { CommandOutcome } from './validate.js';

export { GROUP_BUNDLE_FILE };

export interface AccessReviewOptions {
  readonly fixture: string;
  readonly config: string;
  /** `summary` (default) or `evidence` (the full normalised artefact). */
  readonly output: 'summary' | 'evidence';
}

function canonicalRef(value: unknown): CanonicalRef {
  const bytes = canonicalBytes(value);
  if (!bytes.ok) throw new Error(`internal: not canonicalisable: ${bytes.error}`);
  return { kind: 'canonical', sha256: sha256Hex(bytes.value), size: bytes.value.byteLength };
}

async function run(options: AccessReviewOptions): Promise<CommandOutcome> {
  const { evidence } = await readGroupInput(options);
  if (options.output === 'evidence') return { kind: 'published', summary: evidence as unknown as Record<string, unknown> };
  const summary = accessReviewSummary(evidence, canonicalRef(evidence));
  if (!AccessReviewSummary.safeParse(summary).success) throw new Error('internal: access review summary violates its schema');
  return { kind: 'published', summary: summary as unknown as Record<string, unknown> };
}

export async function accessReview(options: AccessReviewOptions): Promise<CommandOutcome> {
  try {
    return await run(options);
  } catch (error) {
    if (error instanceof CommandFailure) return { kind: error.kind, stage: error.stage, issues: error.issues };
    throw error;
  }
}
