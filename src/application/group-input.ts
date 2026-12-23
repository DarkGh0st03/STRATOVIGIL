// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Group evidence read from files (IAM group evidence extension v0.1): a
 * synthetic bundle (`group-bundle.json` in the fixture directory, with its
 * policy document files) and its configuration, normalised into a
 * `GroupEvidence` artefact. Raw and canonical references are computed exactly
 * as the artefact store would, so they name the exact inputs. Used by the
 * commands that only read. Writes nothing.
 */
import { FsInputReader, readOperatorFile } from '../adapters/index.js';
import { BUNDLE_LIMITS, CONFIG_LIMITS, GroupEvidence, GroupEvidenceConfig, MAX_DOCUMENT_FILES, MAX_RETAINED_DOCUMENT_BYTES, MAX_TOTAL_DOCUMENT_BYTES, type DocumentDisposition, type RawRef } from '../domain/index.js';
import { classifyDocument, normalizeGroupEvidence, validateGroupBundle } from '../evidence/index.js';
import { decodeJson, sha256Hex, type JsonLimits, type JsonValue } from '../foundation/index.js';
import type { InputReadResult } from '../ports/index.js';
import { fail } from './path-common.js';

export const GROUP_BUNDLE_FILE = 'group-bundle.json';

export interface GroupInput {
  readonly evidence: GroupEvidence;
  readonly config: GroupEvidenceConfig;
  readonly configBytes: Uint8Array;
  readonly bundleBytes: Uint8Array;
  /** The bytes of every document that was retained, by file name. */
  readonly documents: ReadonlyMap<string, Uint8Array>;
}

/** The bytes of an input file, or an input error that says why there are none. */
export async function readOrFail(stage: string, read: Promise<InputReadResult>): Promise<Uint8Array> {
  const result = await read;
  return result.state === 'read' ? result.bytes : fail('input-error', stage, { code: `file-${result.state}`, ...result });
}

/** The value of an input file, decoded within bounds. */
export function decodeOrFail(stage: string, bytes: Uint8Array, limits: JsonLimits): JsonValue {
  const decoded = decodeJson(bytes, limits);
  return decoded.ok ? decoded.value : fail('input-error', stage, decoded.error);
}

const rawRef = (bytes: Uint8Array): RawRef => ({ kind: 'raw', sha256: sha256Hex(bytes), size: bytes.byteLength });

/** Reads and normalises a synthetic group evidence bundle. Writes nothing. */
export async function readGroupInput(options: { readonly fixture: string; readonly config: string }): Promise<GroupInput> {
  const configBytes = await readOrFail('config', readOperatorFile(options.config, CONFIG_LIMITS.maxBytes));
  const parsedConfig = GroupEvidenceConfig.safeParse(decodeOrFail('config', configBytes, CONFIG_LIMITS));
  if (!parsedConfig.success) return fail('input-error', 'config', ...parsedConfig.error.issues.slice(0, 20));
  let reader: FsInputReader;
  try {
    reader = await FsInputReader.open(options.fixture);
  } catch (error) {
    return fail('input-error', 'fixture', { code: 'fixture-directory', message: error instanceof Error ? error.message : String(error) });
  }
  const bundleBytes = await readOrFail('bundle', reader.read(GROUP_BUNDLE_FILE, BUNDLE_LIMITS.maxBytes));
  const validated = validateGroupBundle(decodeOrFail('bundle', bundleBytes, BUNDLE_LIMITS));
  if (!validated.ok) return fail('input-error', 'bundle', ...validated.issues);
  if (validated.value.documentFiles.length > MAX_DOCUMENT_FILES) {
    return fail('input-error', 'documents', { code: 'limit-document-files', message: `more than ${String(MAX_DOCUMENT_FILES)} document files` });
  }
  // Documents: as in `ingest` (same bounds, same classification); rejected bytes keep their raw reference.
  const documents = new Map<string, DocumentDisposition>();
  const bytesOf = new Map<string, Uint8Array>();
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
    bytesOf.set(file, read.bytes);
    const raw = rawRef(read.bytes);
    const classified = classifyDocument(read.bytes);
    if (classified.state === 'accepted') {
      documents.set(file, { state: 'accepted', file, raw, canonical: { kind: 'canonical', sha256: sha256Hex(classified.canonical), size: classified.canonical.byteLength }, grammar: 'not-validated' });
    } else {
      const e = classified.error;
      documents.set(file, { state: 'rejected', file, raw, category: e.category, code: e.code, message: e.message, pointer: e.pointer });
    }
  }
  const evidence = GroupEvidence.safeParse(normalizeGroupEvidence({ config: parsedConfig.data, validated: validated.value, bundleRaw: rawRef(bundleBytes), documents }));
  if (!evidence.success) throw new Error('internal: group evidence violates its schema');
  return { evidence: evidence.data, config: parsedConfig.data, configBytes, bundleBytes, documents: bytesOf };
}
