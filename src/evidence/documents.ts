// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Classification of raw policy document bytes (M1c, P6).
 *
 * The bytes are decoded with the bounded decoder under the policy document
 * bounds. Accepted documents get canonical bytes; rejected documents keep only
 * their raw reference and the typed reason. AWS policy grammar is not checked
 * here (P5 belongs to M2b), so "accepted" means well-formed JSON within
 * bounds, nothing more.
 */
import { POLICY_DOCUMENT_LIMITS } from '../domain/index.js';
import { canonicalBytes, decodeJson, type JsonDecodeError, type JsonValue } from '../foundation/index.js';

export type DocumentClassification =
  | { readonly state: 'accepted'; readonly value: JsonValue; readonly canonical: Uint8Array }
  | { readonly state: 'rejected'; readonly error: JsonDecodeError };

export function classifyDocument(bytes: Uint8Array): DocumentClassification {
  const decoded = decodeJson(bytes, POLICY_DOCUMENT_LIMITS);
  if (!decoded.ok) {
    return { state: 'rejected', error: decoded.error };
  }
  const canonical = canonicalBytes(decoded.value);
  if (!canonical.ok) {
    // Unreachable for decoder output (it already excludes what JCS refuses); kept explicit.
    return {
      state: 'rejected',
      error: { category: 'unsupported', code: 'invalid-unicode', message: canonical.error, offset: null, pointer: null },
    };
  }
  return { state: 'accepted', value: decoded.value, canonical: canonical.value };
}
