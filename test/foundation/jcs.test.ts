// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * RFC 8785 conformance with known vectors (M1a).
 *
 * Expected bytes are copied from RFC 8785 (section 3.2.4 hexadecimal dump and
 * Appendix B). Their SHA-256 was computed independently of this code (Python
 * hashlib over the RFC hex dump, 2026-12-07) and is recorded here as a
 * constant, so the test does not trust the implementation under test to
 * produce its own oracle.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { canonicalBytes, canonicalDigest, canonicalize, decodeJson } from '../../src/foundation/index.js';
import { POLICY_DOCUMENT_LIMITS } from '../../src/domain/index.js';

/** RFC 8785 section 3.2.4: canonical UTF-8 bytes of the section 3.2.2 sample. */
const RFC_3_2_4_HEX = [
  '7b 22 6c 69 74 65 72 61 6c 73 22 3a 5b 6e 75 6c 6c 2c 74 72',
  '75 65 2c 66 61 6c 73 65 5d 2c 22 6e 75 6d 62 65 72 73 22 3a',
  '5b 33 33 33 33 33 33 33 33 33 2e 33 33 33 33 33 33 33 2c 31',
  '65 2b 33 30 2c 34 2e 35 2c 30 2e 30 30 32 2c 31 65 2d 32 37',
  '5d 2c 22 73 74 72 69 6e 67 22 3a 22 e2 82 ac 24 5c 75 30 30',
  '30 66 5c 6e 41 27 42 5c 22 5c 5c 5c 5c 5c 22 2f 22 7d',
].join(' ');
/** Independently computed: SHA-256 of the 118 bytes above. */
const RFC_3_2_4_SHA256 = '2d5e01a318d0f0879ab568c4be289c8b1f64ef8921a53c6277d5e069978baacb';

/** RFC 8785 section 3.2.2 input, written as JSON text. */
const RFC_3_2_2_INPUT = String.raw`{
  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
  "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
  "literals": [null, true, false]
}`;

function hexToBytes(hex: string): Uint8Array {
  return Uint8Array.from(hex.split(' ').map((h) => Number.parseInt(h, 16)));
}

function doubleFromHex(hex: string): number {
  const view = new DataView(new ArrayBuffer(8));
  view.setBigUint64(0, BigInt(`0x${hex}`));
  return view.getFloat64(0);
}

describe('RFC 8785 known vectors', () => {
  it('the recorded oracle matches the RFC bytes (sanity of the test data itself)', () => {
    const expected = hexToBytes(RFC_3_2_4_HEX);
    expect(expected.length).toBe(118);
    expect(createHash('sha256').update(expected).digest('hex')).toBe(RFC_3_2_4_SHA256);
  });

  it('section 3.2.2/3.2.4: canonical bytes and digest of the sample', () => {
    // The sample includes 333333333.33333329, which the STRATOVIGIL decoder
    // refuses (precision loss); JCS itself is tested on the parsed ECMAScript value.
    const parsed: unknown = JSON.parse(RFC_3_2_2_INPUT);
    const bytes = canonicalBytes(parsed);
    expect(bytes.ok).toBe(true);
    if (!bytes.ok) return;
    expect(Buffer.from(bytes.value).equals(Buffer.from(hexToBytes(RFC_3_2_4_HEX)))).toBe(true);
    expect(canonicalDigest(parsed)).toEqual({ ok: true, value: RFC_3_2_4_SHA256 });
  });

  it('the STRATOVIGIL decoder refuses the lossy number of the sample instead of rounding it', () => {
    const decoded = decodeJson(new TextEncoder().encode(RFC_3_2_2_INPUT), POLICY_DOCUMENT_LIMITS);
    expect(decoded.ok).toBe(false);
    if (decoded.ok) return;
    expect(decoded.error.code).toBe('number-precision-loss');
  });

  it('section 3.2.3: property sorting by UTF-16 code units', () => {
    const input: unknown = JSON.parse(String.raw`{
      "\u20ac": "Euro Sign",
      "\r": "Carriage Return",
      "\ufb33": "Hebrew Letter Dalet With Dagesh",
      "1": "One",
      "\ud83d\ude00": "Emoji: Grinning Face",
      "\u0080": "Control",
      "\u00f6": "Latin Small Letter O With Diaeresis"
    }`);
    const text = canonicalize(input);
    expect(text.ok).toBe(true);
    if (!text.ok) return;
    const order = Object.values(JSON.parse(text.value) as Record<string, string>);
    // Object.values would reorder integer-like keys, so read the order from the text instead.
    const fromText = [...text.value.matchAll(/:"([^"]+)"/g)].map((m) => m[1]);
    expect(fromText).toEqual([
      'Carriage Return',
      'One',
      'Control',
      'Latin Small Letter O With Diaeresis',
      'Euro Sign',
      'Emoji: Grinning Face',
      'Hebrew Letter Dalet With Dagesh',
    ]);
    expect(order).toHaveLength(7);
  });

  it.each([
    ['0000000000000000', '0'],
    ['8000000000000000', '0'],
    ['0000000000000001', '5e-324'],
    ['8000000000000001', '-5e-324'],
    ['7fefffffffffffff', '1.7976931348623157e+308'],
    ['ffefffffffffffff', '-1.7976931348623157e+308'],
    ['4340000000000000', '9007199254740992'],
    ['c340000000000000', '-9007199254740992'],
    ['4430000000000000', '295147905179352830000'],
    ['44b52d02c7e14af5', '9.999999999999997e+22'],
    ['44b52d02c7e14af6', '1e+23'],
    ['44b52d02c7e14af7', '1.0000000000000001e+23'],
    ['444b1ae4d6e2ef4e', '999999999999999700000'],
    ['444b1ae4d6e2ef4f', '999999999999999900000'],
    ['444b1ae4d6e2ef50', '1e+21'],
    ['3eb0c6f7a0b5ed8c', '9.999999999999997e-7'],
    ['3eb0c6f7a0b5ed8d', '0.000001'],
    ['41b3de4355555553', '333333333.3333332'],
    ['41b3de4355555554', '333333333.33333325'],
    ['41b3de4355555555', '333333333.3333333'],
    ['41b3de4355555556', '333333333.3333334'],
    ['41b3de4355555557', '333333333.33333343'],
    ['becbf647612f3696', '-0.0000033333333333333333'],
    ['43143ff3c1cb0959', '1424953923781206.2'],
  ])('Appendix B: IEEE 754 %s serialises as %s', (hex, expected) => {
    expect(canonicalize(doubleFromHex(hex))).toEqual({ ok: true, value: expected });
  });

  it.each(['7fffffffffffffff', '7ff0000000000000'])('Appendix B: %s (NaN/Infinity) is an error', (hex) => {
    expect(canonicalize(doubleFromHex(hex)).ok).toBe(false);
  });
});

describe('string escaping (section 3.2.2.2)', () => {
  it('escapes controls in lowercase hex except the five short forms', () => {
    const all = Array.from({ length: 0x20 }, (_, i) => String.fromCharCode(i)).join('');
    expect(canonicalize(all)).toEqual({
      ok: true,
      value:
        '"\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007\\b\\t\\n\\u000b\\f\\r\\u000e\\u000f' +
        '\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015\\u0016\\u0017\\u0018\\u0019\\u001a\\u001b\\u001c\\u001d\\u001e\\u001f"',
    });
  });

  it('writes DEL, non-ASCII and "/" literally', () => {
    expect(canonicalize('\u007f/\u00e9\u20ac\u{1F600}')).toEqual({ ok: true, value: '"\u007f/\u00e9\u20ac\u{1F600}"' });
  });

  it('fails on lone surrogates instead of emitting them', () => {
    expect(canonicalize('\ud800').ok).toBe(false);
    expect(canonicalize({ '\udead': 1 }).ok).toBe(false);
  });
});

describe('non-JSON values are errors, never dropped', () => {
  it.each([
    ['undefined', undefined],
    ['function', () => 1],
    ['bigint', 1n],
    ['symbol', Symbol('s')],
    ['Date', new Date(0)],
    ['Map', new Map()],
    ['undefined member', { a: undefined }],
    // eslint-disable-next-line no-sparse-arrays -- a sparse array is the input under test
    ['sparse array', [1, , 3]],
    ['NaN member', { n: Number.NaN }],
  ])('%s', (_name, value) => {
    expect(canonicalize(value).ok).toBe(false);
  });

  it('rejects accessors and symbol keys', () => {
    const accessor = {};
    Object.defineProperty(accessor, 'a', { get: () => 1, enumerable: true });
    expect(canonicalize(accessor).ok).toBe(false);
    expect(canonicalize({ [Symbol('s')]: 1 }).ok).toBe(false);
  });

  it('fails on cycles within the depth bound', () => {
    const cycle: Record<string, unknown> = {};
    cycle['self'] = cycle;
    expect(canonicalize(cycle).ok).toBe(false);
  });
});
