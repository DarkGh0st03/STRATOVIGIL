// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Versioned envelope header check. Every STRATOVIGIL JSON document carries a
 * top-level own property `schema` holding a schema identifier. This module only
 * checks that header against the schema a reader supports; validating the rest
 * of the document is the responsibility of the document's own schema (M1+).
 *
 * The check reads only an own, enumerable data property, so values inherited
 * through the prototype chain (or smuggled through `__proto__`) are never used.
 */
import { err, ok, type Result } from './result.js';
import { formatSchemaId, isReadableBy, parseSchemaId, type SchemaId } from './schema-id.js';

export const SCHEMA_FIELD = 'schema';

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Returns the declared schema of `document` when it is readable by `reader`.
 * Rejects non-objects, missing or non-string headers, malformed identifiers,
 * other kinds and incompatible versions.
 */
export function checkEnvelope(document: unknown, reader: SchemaId): Result<SchemaId> {
  if (!isPlainRecord(document)) {
    return err('document is not a JSON object');
  }
  const descriptor = Object.getOwnPropertyDescriptor(document, SCHEMA_FIELD);
  if (descriptor === undefined || !('value' in descriptor)) {
    return err(`missing "${SCHEMA_FIELD}" header`);
  }
  const declared: unknown = descriptor.value;
  if (typeof declared !== 'string') {
    return err(`"${SCHEMA_FIELD}" header is not a string`);
  }
  const parsed = parseSchemaId(declared);
  if (!parsed.ok) {
    return parsed;
  }
  if (!isReadableBy(parsed.value, reader)) {
    return err(
      `schema ${formatSchemaId(parsed.value)} is not readable by ${formatSchemaId(reader)}`,
    );
  }
  return ok(parsed.value);
}
