// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Structural trust boundary of the verifier (TB8): an artefact is accepted
 * only if its bytes are exactly the bytes its reference names, decode within
 * the artefact bounds (no duplicate keys, bounded depth and size), satisfy
 * the strict versioned contract (no unknown member, no missing member) and
 * are the canonical encoding of the parsed value. Anything else is a failure
 * of that artefact; it is never repaired or read leniently.
 */
import { ARTEFACT_JSON_LIMITS, type CanonicalRef } from '../domain/index.js';
import { canonicalBytes, decodeJson, sha256Hex, type JsonLimits } from '../foundation/index.js';

/** The part of a versioned contract (domain schema) the verifier uses. */
export interface Contract<T> {
  safeParse(value: unknown): { success: true; data: T } | { success: false; error: { issues: readonly { path: readonly PropertyKey[]; message: string }[] } };
}

export type Parsed<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly detail: string };

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

/** Decodes and parses canonical artefact bytes against a strict schema. */
export function parseCanonical<T>(bytes: Uint8Array, schema: Contract<T>, limits: JsonLimits = ARTEFACT_JSON_LIMITS, requireCanonical = true): Parsed<T> {
  const decoded = decodeJson(bytes, limits);
  if (!decoded.ok) return { ok: false, detail: `not decodable within bounds: ${decoded.error.code}` };
  const parsed = schema.safeParse(decoded.value);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return { ok: false, detail: `contract violation at /${issue?.path.map(String).join('/') ?? ''}: ${issue?.message ?? 'invalid'}` };
  }
  if (!requireCanonical) return { ok: true, value: parsed.data };
  const canonical = canonicalBytes(decoded.value);
  if (!canonical.ok || !sameBytes(canonical.value, bytes)) return { ok: false, detail: 'not the canonical (RFC 8785) encoding of its value' };
  return { ok: true, value: parsed.data };
}

/** Whether bytes are exactly the content a canonical reference names. */
export function matchesRef(bytes: Uint8Array, ref: CanonicalRef | { readonly sha256: string; readonly size: number }): boolean {
  return bytes.byteLength === ref.size && sha256Hex(bytes) === ref.sha256;
}

/** Canonical digest of a value the verifier built itself (never fails for JSON data). */
export function digestOf(value: unknown): string {
  const b = canonicalBytes(value);
  if (!b.ok) throw new Error(`internal: not canonicalisable: ${b.error}`);
  return sha256Hex(b.value);
}

export function refOf(value: unknown): CanonicalRef {
  const b = canonicalBytes(value);
  if (!b.ok) throw new Error(`internal: not canonicalisable: ${b.error}`);
  return { kind: 'canonical', sha256: sha256Hex(b.value), size: b.value.byteLength };
}

export const sameJson = (a: unknown, b: unknown): boolean => digestOf(a) === digestOf(b);
