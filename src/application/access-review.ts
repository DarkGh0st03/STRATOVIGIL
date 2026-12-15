// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `access-review` command (IAM group evidence extension v0.1).
 *
 * Reads a synthetic group evidence bundle (`group-bundle.json` in the fixture
 * directory, with its policy document files) and a group evidence
 * configuration, normalises them into a `GroupEvidence` artefact and prints
 * either that artefact or the derived access review summary. Read-only:
 * nothing is written to a workspace, no run is published, no AWS access, no
 * evaluator, no verdict. Raw and canonical references are computed exactly
 * as the artefact store would (SHA-256 of the raw bytes, of the RFC 8785
 * canonical bytes), so the output names the exact inputs.
 *
 * The M1 `ingest` command, its schemas and its versions are unchanged.
 */
import { FsInputReader, readOperatorFile } from '../adapters/index.js';
import {
  AccessReviewSummary,
  BUNDLE_LIMITS,
  CONFIG_LIMITS,
  GroupEvidence,
  GroupEvidenceConfig,
  MAX_DOCUMENT_FILES,
  MAX_RETAINED_DOCUMENT_BYTES,
  MAX_TOTAL_DOCUMENT_BYTES,
  type CanonicalRef,
  type DocumentDisposition,
  type RawRef,
} from '../domain/index.js';
import { accessReviewSummary, classifyDocument, normalizeGroupEvidence, validateGroupBundle } from '../evidence/index.js';
import { canonicalBytes, decodeJson, sha256Hex, type JsonValue } from '../foundation/index.js';
import type { InputReadResult } from '../ports/index.js';
import type { CommandOutcome } from './validate.js';

export const GROUP_BUNDLE_FILE = 'group-bundle.json';

export interface AccessReviewOptions {
  readonly fixture: string;
  readonly config: string;
  /** `summary` (default) or `evidence` (the full normalised artefact). */
  readonly output: 'summary' | 'evidence';
}

class Stop extends Error {
  readonly outcome: CommandOutcome;
  constructor(outcome: CommandOutcome) {
    super('stop');
    this.outcome = outcome;
  }
}

function inputError(stage: string, issues: readonly unknown[]): never {
  throw new Stop({ kind: 'input-error', stage, issues });
}

async function readOrFail(stage: string, read: Promise<InputReadResult>): Promise<Uint8Array> {
  const result = await read;
  if (result.state === 'read') return result.bytes;
  inputError(stage, [{ code: `file-${result.state}`, ...result }]);
}

function decodeOrFail(stage: string, bytes: Uint8Array, limits: typeof BUNDLE_LIMITS): JsonValue {
  const decoded = decodeJson(bytes, limits);
  if (!decoded.ok) inputError(stage, [decoded.error]);
  return decoded.value;
}

const rawRef = (bytes: Uint8Array): RawRef => ({ kind: 'raw', sha256: sha256Hex(bytes), size: bytes.byteLength });

function canonicalRef(value: unknown): CanonicalRef {
  const bytes = canonicalBytes(value);
  if (!bytes.ok) throw new Error(`internal: not canonicalisable: ${bytes.error}`);
  return { kind: 'canonical', sha256: sha256Hex(bytes.value), size: bytes.value.byteLength };
}

async function run(options: AccessReviewOptions): Promise<CommandOutcome> {
  const configBytes = await readOrFail('config', readOperatorFile(options.config, CONFIG_LIMITS.maxBytes));
  const parsedConfig = GroupEvidenceConfig.safeParse(decodeOrFail('config', configBytes, CONFIG_LIMITS));
  if (!parsedConfig.success) inputError('config', parsedConfig.error.issues.slice(0, 20));
  let reader: FsInputReader;
  try {
    reader = await FsInputReader.open(options.fixture);
  } catch (error) {
    inputError('fixture', [{ code: 'fixture-directory', message: error instanceof Error ? error.message : String(error) }]);
  }
  const bundleBytes = await readOrFail('bundle', reader.read(GROUP_BUNDLE_FILE, BUNDLE_LIMITS.maxBytes));
  const validated = validateGroupBundle(decodeOrFail('bundle', bundleBytes, BUNDLE_LIMITS));
  if (!validated.ok) inputError('bundle', validated.issues);
  if (validated.value.documentFiles.length > MAX_DOCUMENT_FILES) {
    inputError('documents', [{ code: 'limit-document-files', message: `more than ${String(MAX_DOCUMENT_FILES)} document files` }]);
  }
  // Documents: as in `ingest` (same bounds, same classification); rejected bytes keep their raw reference.
  const documents = new Map<string, DocumentDisposition>();
  let retained = 0;
  for (const file of validated.value.documentFiles) {
    const read = await reader.read(file, MAX_RETAINED_DOCUMENT_BYTES);
    if (read.state !== 'read') {
      const reason = read.state === 'over-bound' ? 'over-retention-bound' : read.state === 'refused' ? 'path-refused' : read.state === 'missing' ? 'missing-file' : 'unreadable';
      const message = read.state === 'refused' ? read.reason : read.state === 'unreadable' ? read.message : read.state;
      documents.set(file, { state: 'not-retained', file, reason, observedSize: read.state === 'over-bound' ? read.size : null, message });
      continue;
    }
    if (retained + read.bytes.byteLength > MAX_TOTAL_DOCUMENT_BYTES) {
      documents.set(file, { state: 'not-retained', file, reason: 'over-retention-bound', observedSize: read.bytes.byteLength, message: 'aggregate retention bound reached' });
      continue;
    }
    retained += read.bytes.byteLength;
    const raw = rawRef(read.bytes);
    const classified = classifyDocument(read.bytes);
    if (classified.state === 'accepted') {
      documents.set(file, { state: 'accepted', file, raw, canonical: { kind: 'canonical', sha256: sha256Hex(classified.canonical), size: classified.canonical.byteLength }, grammar: 'not-validated' });
    } else {
      const e = classified.error;
      documents.set(file, { state: 'rejected', file, raw, category: e.category, code: e.code, message: e.message, pointer: e.pointer });
    }
  }
  const evidence = normalizeGroupEvidence({ config: parsedConfig.data, validated: validated.value, bundleRaw: rawRef(bundleBytes), documents });
  if (!GroupEvidence.safeParse(evidence).success) throw new Error('internal: group evidence violates its schema');
  if (options.output === 'evidence') return { kind: 'published', summary: evidence as unknown as Record<string, unknown> };
  const summary = accessReviewSummary(evidence, canonicalRef(evidence));
  if (!AccessReviewSummary.safeParse(summary).success) throw new Error('internal: access review summary violates its schema');
  return { kind: 'published', summary: summary as unknown as Record<string, unknown> };
}

export async function accessReview(options: AccessReviewOptions): Promise<CommandOutcome> {
  try {
    return await run(options);
  } catch (error) {
    if (error instanceof Stop) return error.outcome;
    throw error;
  }
}
