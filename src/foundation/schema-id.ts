// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Schema identifiers for every versioned STRATOVIGIL artefact and configuration
 * document (NFR08: versioning of schemas, rules and fixtures).
 *
 * Textual form: `stratovigil.<kind>/v<major>.<minor>`, e.g.
 * `stratovigil.traceability/v0.1`.
 *
 * Compatibility rule (conservative, see docs/phase-08/m0/MODULES.md):
 *  - kinds must match exactly;
 *  - major 0 is unstable: only the identical minor is readable;
 *  - major >= 1: same major, and the artefact's minor must not exceed the
 *    reader's minor (a reader never accepts fields it does not know about).
 */
import { err, ok, type Result } from './result.js';

export interface SchemaId {
  readonly kind: string;
  readonly major: number;
  readonly minor: number;
}

const NAMESPACE = 'stratovigil';
/** Upper bound on version components, to keep identifiers bounded and comparable. */
export const MAX_VERSION_COMPONENT = 999_999;
const KIND_PATTERN = /^[a-z][a-z0-9-]{0,62}$/;
const VERSION_COMPONENT = '(0|[1-9][0-9]{0,5})';
const SCHEMA_ID_PATTERN = new RegExp(
  `^${NAMESPACE}\\.([a-z][a-z0-9-]{0,62})/v${VERSION_COMPONENT}\\.${VERSION_COMPONENT}$`,
);
/** Longest possible well-formed identifier; longer inputs are rejected before matching. */
const MAX_SCHEMA_ID_LENGTH = NAMESPACE.length + 1 + 63 + 2 + 6 + 1 + 6;

export function isValidKind(kind: string): boolean {
  return KIND_PATTERN.test(kind);
}

function isValidComponent(n: number): boolean {
  return Number.isSafeInteger(n) && n >= 0 && n <= MAX_VERSION_COMPONENT;
}

/** Builds a SchemaId after validating its parts. */
export function schemaId(kind: string, major: number, minor: number): Result<SchemaId> {
  if (!isValidKind(kind)) {
    return err(`invalid schema kind: ${JSON.stringify(kind)}`);
  }
  if (!isValidComponent(major) || !isValidComponent(minor)) {
    return err(`invalid schema version: ${String(major)}.${String(minor)}`);
  }
  return ok({ kind, major, minor });
}

export function formatSchemaId(id: SchemaId): string {
  return `${NAMESPACE}.${id.kind}/v${String(id.major)}.${String(id.minor)}`;
}

export function parseSchemaId(text: string): Result<SchemaId> {
  if (text.length > MAX_SCHEMA_ID_LENGTH) {
    return err('schema identifier too long');
  }
  const match = SCHEMA_ID_PATTERN.exec(text);
  if (match === null) {
    return err(`malformed schema identifier: ${JSON.stringify(text)}`);
  }
  const [, kind, majorText, minorText] = match;
  if (kind === undefined || majorText === undefined || minorText === undefined) {
    return err('malformed schema identifier');
  }
  return schemaId(kind, Number(majorText), Number(minorText));
}

/** True when a reader supporting `reader` may interpret an artefact declaring `artifact`. */
export function isReadableBy(artifact: SchemaId, reader: SchemaId): boolean {
  if (artifact.kind !== reader.kind || artifact.major !== reader.major) {
    return false;
  }
  if (artifact.major === 0) {
    return artifact.minor === reader.minor;
  }
  return artifact.minor <= reader.minor;
}
