// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Boundary tests for the application input bounds against the AWS
 * per-document provider maxima recorded in docs/phase-08/m1/INPUT_BOUNDS.md
 * (M1a; M-S1, ST01). A document AWS would accept must never be refused for
 * size; anything over the application bound is `out-of-bound`, never
 * `invalid` and never an empty document.
 */
import { describe, expect, it } from 'vitest';
import { decodeJson } from '../../src/foundation/index.js';
import { MAX_RETAINED_DOCUMENT_BYTES, POLICY_DOCUMENT_LIMITS } from '../../src/domain/index.js';
import { classifyDocument } from '../../src/evidence/index.js';

const encoder = new TextEncoder();

/** A policy-shaped document of exactly `characters` characters, padded with `pad`. */
function policyOfLength(characters: number, pad: string): string {
  const head = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Sid":"';
  const tail = '"}]}';
  const text = head + pad.repeat(characters - head.length - tail.length) + tail;
  expect(Array.from(text).length).toBe(characters); // characters counted as code points
  return text;
}

describe('policy document bound versus provider per-document maxima', () => {
  it.each([
    // [provider limit, characters, padding character (worst case UTF-8 within the documented character range)]
    ['IAM CreatePolicy / CreateRole API maximum (131,072 characters, U+0009-U+00FF)', 131_072, '\u00ff'],
    ['VPC endpoint policy (20,480 characters, any character)', 20_480, '\u{1F512}'],
    ['SCP (10,240 characters)', 10_240, '\u{1F512}'],
    ['RCP (5,120 characters)', 5_120, '\u{1F512}'],
    ['IAM managed policy quota (6,144 characters, whitespace not counted)', 6_144, '\u00ff'],
  ])('accepts a document at the %s', (_name, characters, pad) => {
    const bytes = encoder.encode(policyOfLength(characters, pad));
    expect(bytes.byteLength).toBeLessThanOrEqual(POLICY_DOCUMENT_LIMITS.maxBytes);
    expect(decodeJson(bytes, POLICY_DOCUMENT_LIMITS).ok).toBe(true);
    expect(classifyDocument(bytes).state).toBe('accepted');
  });

  it('accepts byte-denominated maxima: KMS key policy (32,768 bytes), S3 bucket policy (20 KB), SQS (8,192 bytes)', () => {
    for (const size of [32_768, 20 * 1024, 8_192]) {
      const bytes = encoder.encode(policyOfLength(size, 'a'));
      expect(bytes.byteLength).toBe(size);
      expect(classifyDocument(bytes).state).toBe('accepted');
    }
  });

  it('keeps the retention bound equal to the decoding bound', () => {
    expect(MAX_RETAINED_DOCUMENT_BYTES).toBe(POLICY_DOCUMENT_LIMITS.maxBytes);
    expect(POLICY_DOCUMENT_LIMITS.maxBytes).toBe(2 * 131_072);
  });

  it('reports one byte over the application bound as out-of-bound, not invalid', () => {
    const text = policyOfLength(POLICY_DOCUMENT_LIMITS.maxBytes + 1, 'a');
    const result = classifyDocument(encoder.encode(text));
    expect(result.state).toBe('rejected');
    if (result.state !== 'rejected') return;
    expect(result.error).toMatchObject({ category: 'out-of-bound', code: 'limit-bytes' });
  });

  it('reports a string over the string bound as out-of-bound, not invalid', () => {
    const text = `{"Sid":"${'a'.repeat(POLICY_DOCUMENT_LIMITS.maxStringLength + 1)}"}`;
    const result = decodeJson(encoder.encode(text), POLICY_DOCUMENT_LIMITS);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.error).toMatchObject({ category: 'out-of-bound', code: 'limit-string' });
  });
});
