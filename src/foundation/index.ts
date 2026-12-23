// SPDX-License-Identifier: AGPL-3.0-or-later
export { err, ok, type Result } from './result.js';
export {
  MAX_VERSION_COMPONENT,
  formatSchemaId,
  isReadableBy,
  isValidKind,
  parseSchemaId,
  schemaId,
  type SchemaId,
} from './schema-id.js';
export { SCHEMA_FIELD, checkEnvelope } from './envelope.js';
export { PRODUCT_LICENSE, PRODUCT_NAME, PRODUCT_VERSION } from './product.js';
export {
  categoryOf,
  decodeJson,
  getMember,
  isJsonObject,
  type JsonArray,
  type JsonDecodeError,
  type JsonDecodeResult,
  type JsonErrorCategory,
  type JsonErrorCode,
  type JsonLimits,
  type JsonObject,
  type JsonPrimitive,
  type JsonValue,
} from './bounded-json.js';
export { MAX_CANONICAL_DEPTH, canonicalBytes, canonicalize } from './jcs.js';
export { visibleJson } from './visible-json.js';
export { canonicalDigest, isSha256Hex, sha256Hex } from './digest.js';
export { MAX_PATH_SEGMENTS, MAX_RELATIVE_PATH_LENGTH, checkRelativePath } from './relative-path.js';
