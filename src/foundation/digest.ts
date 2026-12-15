// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * SHA-256 content digests (M1a/M1b).
 *
 * A digest identifies bytes; it does not authenticate them. Matching a digest
 * shows that bytes are the ones a reference names, not who produced them or
 * whether the source is genuine ("hash integrity is not authentication").
 */
import { createHash } from 'node:crypto';
import { canonicalBytes } from './jcs.js';
import { ok, type Result } from './result.js';

const SHA256_HEX = /^[0-9a-f]{64}$/;

/** Lowercase hexadecimal SHA-256 of `bytes`. */
export function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

export function isSha256Hex(text: string): boolean {
  return SHA256_HEX.test(text);
}

/** SHA-256 over the RFC 8785 canonical bytes of `value`. */
export function canonicalDigest(value: unknown): Result<string> {
  const bytes = canonicalBytes(value);
  return bytes.ok ? ok(sha256Hex(bytes.value)) : bytes;
}
