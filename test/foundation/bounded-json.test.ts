// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Bounded JSON decoder (M1a, P6, ST01): unit, adversarial and property tests.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  canonicalize,
  decodeJson,
  getMember,
  type JsonDecodeResult,
  type JsonLimits,
  type JsonObject,
  type JsonValue,
} from '../../src/foundation/index.js';
import { POLICY_DOCUMENT_LIMITS } from '../../src/domain/index.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const LIMITS: JsonLimits = POLICY_DOCUMENT_LIMITS;
const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const decode = (text: string, limits: JsonLimits = LIMITS): JsonDecodeResult => decodeJson(utf8(text), limits);

function errorOf(result: JsonDecodeResult): { category: string; code: string; pointer: string | null } {
  if (result.ok) throw new Error('expected a decode error');
  return { category: result.error.category, code: result.error.code, pointer: result.error.pointer };
}

function valueOf(result: JsonDecodeResult): JsonValue {
  if (!result.ok) throw new Error(`unexpected error ${result.error.code}: ${result.error.message}`);
  return result.value;
}

describe('well-formed input', () => {
  it('decodes every JSON type and keeps member order irrelevant to content', () => {
    const value = valueOf(decode(' {"a":[1,2.5,-3e2,true,false,null,"x"],"b":{}} '));
    expect(canonicalize(value)).toEqual({ ok: true, value: '{"a":[1,2.5,-300,true,false,null,"x"],"b":{}}' });
  });

  it('decodes escapes, including surrogate pairs and the solidus', () => {
    const value = valueOf(decode('"\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\ud83d\\ude00"'));
    expect(value).toBe('"\\/\b\f\n\r\tA\u{1F600}');
  });

  it('keeps empty string, empty array, empty object and null distinct', () => {
    const value = valueOf(decode('{"s":"","a":[],"o":{},"n":null}')) as JsonObject;
    expect(getMember(value, 's')).toBe('');
    expect(getMember(value, 'a')).toEqual([]);
    expect(getMember(value, 'n')).toBeNull();
    expect(getMember(value, 'missing')).toBeUndefined();
  });
});

describe('duplicate member names (P6)', () => {
  it('rejects the frozen ERR-10 policy bytes (regression: last-wins parsing turned Deny into Allow)', () => {
    const vectors = JSON.parse(
      readFileSync(path.join(root, 'test/conformance/vectors/iam-conformance-vectors.v0.1.json'), 'utf8'),
    ) as { vectors: { id: string; policies: { identity: { documentRaw: string }[] } }[] };
    const err10 = vectors.vectors.find((v) => v.id === 'ERR-10');
    const raw = err10?.policies.identity[0]?.documentRaw;
    expect(raw).toBeDefined();
    const result = errorOf(decode(raw ?? ''));
    expect(result).toEqual({ category: 'duplicate-key', code: 'duplicate-key', pointer: '/Statement/0' });
  });

  it('detects duplicates written with different escapes', () => {
    expect(errorOf(decode('{"Effect":"Deny","Eff\\u0065ct":"Allow"}')).code).toBe('duplicate-key');
    expect(errorOf(decode('{"\\u0041":1,"A":2}')).code).toBe('duplicate-key');
    expect(errorOf(decode('{"\\ud83d\\ude00":1,"\u{1F600}":2}')).code).toBe('duplicate-key');
  });

  it('detects duplicates at any depth and reports where', () => {
    const doc = '{"Statement":[{"Sid":"a"},{"Condition":{"StringEquals":{"k":"1","k":"2"}}}]}';
    expect(errorOf(decode(doc))).toEqual({
      category: 'duplicate-key',
      code: 'duplicate-key',
      pointer: '/Statement/1/Condition/StringEquals',
    });
  });

  it('accepts the same name in sibling objects', () => {
    expect(decode('[{"a":1},{"a":2}]').ok).toBe(true);
  });

  it('accepts names that differ only by case or Unicode normalisation (they are different names)', () => {
    expect(decode('{"effect":1,"Effect":2}').ok).toBe(true);
    expect(decode('{"\u00e9":1,"e\u0301":2}').ok).toBe(true);
  });
});

describe('prototype safety (ST01)', () => {
  it('keeps __proto__, constructor and prototype as literal members without touching prototypes', () => {
    const doc = '{"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}},"prototype":1}';
    const value = valueOf(decode(doc)) as JsonObject;
    expect(Object.getPrototypeOf(value)).toBeNull();
    expect(Object.keys(value).sort()).toEqual(['__proto__', 'constructor', 'prototype']);
    expect(getMember(value, '__proto__')).toEqual({ polluted: true });
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
    expect(Object.prototype).not.toHaveProperty('polluted');
    expect(canonicalize(value)).toEqual({
      ok: true,
      value: '{"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}},"prototype":1}',
    });
  });

  it('treats a duplicated __proto__ as a duplicate, not as a prototype change', () => {
    expect(errorOf(decode('{"__proto__":1,"__proto__":2}')).code).toBe('duplicate-key');
  });

  it('returns deeply frozen values', () => {
    const value = valueOf(decode('{"a":[{"b":1}]}')) as JsonObject;
    expect(Object.isFrozen(value)).toBe(true);
    const list = getMember(value, 'a') as JsonValue[];
    expect(Object.isFrozen(list)).toBe(true);
    expect(Object.isFrozen(list[0])).toBe(true);
  });

  it('does not read inherited members', () => {
    const value = valueOf(decode('{}')) as JsonObject;
    expect(getMember(value, 'toString')).toBeUndefined();
    expect(getMember(value, 'hasOwnProperty')).toBeUndefined();
  });
});

describe('invalid encoding and Unicode', () => {
  const bytes = (...values: number[]): Uint8Array => Uint8Array.from(values);
  it.each([
    ['lone continuation byte', bytes(0x22, 0x80, 0x22)],
    ['overlong encoding of "/"', bytes(0x22, 0xc0, 0xaf, 0x22)],
    ['encoded surrogate U+D800', bytes(0x22, 0xed, 0xa0, 0x80, 0x22)],
    ['truncated sequence', bytes(0x22, 0xe2, 0x82, 0x22)],
    ['code point above U+10FFFF', bytes(0x22, 0xf4, 0x90, 0x80, 0x80, 0x22)],
  ])('rejects %s as invalid-utf8', (_name, input) => {
    expect(errorOf(decodeJson(input, LIMITS))).toMatchObject({ category: 'invalid', code: 'invalid-utf8' });
  });

  it('rejects a byte-order mark', () => {
    expect(errorOf(decodeJson(bytes(0xef, 0xbb, 0xbf, 0x7b, 0x7d), LIMITS)).code).toBe('byte-order-mark');
  });

  it.each(['"\\ud800"', '"\\udc00"', '"\\ud800\\u0041"', '"\\ud800x"', '{"\\udead":1}'])(
    'rejects lone surrogate escapes: %s',
    (text) => {
      expect(errorOf(decode(text))).toMatchObject({ category: 'invalid', code: 'invalid-unicode' });
    },
  );

  it.each(['"\\ufdd0"', '"\\uffff"', '"\\ud83f\\udffe"', '"\uFFFE"'])(
    'reports noncharacters as unsupported (outside I-JSON): %s',
    (text) => {
      expect(errorOf(decode(text))).toMatchObject({ category: 'unsupported', code: 'noncharacter' });
    },
  );
});

describe('syntax', () => {
  it.each([
    '', ' ', '{', '}', '[1,]', '{"a":1,}', '{a:1}', "{'a':1}", '[01]', '[1.]', '[.5]', '[+1]', '[1e]', '[-]',
    '[NaN]', '[Infinity]', 'tru', 'nul', '"\\x"', '"\\u12"', '"a\nb"', '"\u0001"', '{"a" 1}', '[1 2]', '{} {}', '"abc',
  ])('rejects %j as invalid-json', (text) => {
    expect(errorOf(decode(text))).toMatchObject({ category: 'invalid', code: 'invalid-json' });
  });
});

describe('numbers (I-JSON / exact canonical value)', () => {
  it.each([
    ['1.0', 1],
    ['4.50', 4.5],
    ['1E30', 1e30],
    ['2e-3', 0.002],
    ['0.000000000000000000000000001', 1e-27],
    ['9007199254740991', 9007199254740991],
    ['-0.0000033333333333333333', -0.0000033333333333333333],
    ['0', 0],
    ['0.000', 0],
  ])('accepts %s whose canonical form has the same decimal value', (literal, expected) => {
    expect(valueOf(decode(literal))).toBe(expected);
  });

  it.each([
    ['333333333.33333329', 'number-precision-loss'],
    ['12345678901234567890', 'number-precision-loss'],
    ['1267650600228229401496703205376', 'number-precision-loss'],
    ['1e400', 'number-not-representable'],
    ['-1e400', 'number-not-representable'],
    ['1e-400', 'number-not-representable'],
    ['-0', 'negative-zero'],
    ['-0.0', 'negative-zero'],
  ])('reports %s as unsupported (%s), never coerced', (literal, code) => {
    expect(errorOf(decode(literal))).toMatchObject({ category: 'unsupported', code });
  });
});

describe('bounds (out-of-bound, checked before or during decoding)', () => {
  const small: JsonLimits = {
    maxBytes: 64,
    maxDepth: 3,
    maxStringLength: 5,
    maxMembers: 2,
    maxElements: 3,
    maxNodes: 6,
    maxNumberLength: 4,
  };

  it.each([
    ['bytes', `"${'a'.repeat(70)}"`, 'limit-bytes'],
    ['depth', '[[[[1]]]]', 'limit-depth'],
    ['string', '"abcdef"', 'limit-string'],
    ['escaped string', '"\\u0041\\u0041\\u0041\\u0041\\u0041\\u0041"', 'limit-string'],
    ['member name', '{"abcdef":1}', 'limit-string'],
    ['members', '{"a":1,"b":2,"c":3}', 'limit-members'],
    ['elements', '[1,2,3,4]', 'limit-elements'],
    ['nodes', '[[1,2],[3,4]]', 'limit-nodes'],
    ['number literal', '12345', 'limit-number-literal'],
  ])('reports %s over the bound', (_name, text, code) => {
    expect(errorOf(decode(text, small))).toMatchObject({ category: 'out-of-bound', code });
  });

  it('accepts values exactly at the bounds', () => {
    expect(decode('[[1]]', small).ok).toBe(true);
    expect(decode('"abcde"', small).ok).toBe(true);
    expect(decode('{"a":1,"b":2}', small).ok).toBe(true);
    expect(decode('[1,2,3]', small).ok).toBe(true);
    expect(decode('1234', small).ok).toBe(true);
  });

  it('terminates on adversarial nesting with the production bound, without exhausting the stack', () => {
    const deep = `${'['.repeat(200_000)}${']'.repeat(200_000)}`;
    expect(errorOf(decodeJson(utf8(deep), { ...LIMITS, maxBytes: 1_000_000 })).code).toBe('limit-depth');
  });

  it('checks the byte bound before decoding an oversized policy', () => {
    const oversized = new Uint8Array(POLICY_DOCUMENT_LIMITS.maxBytes + 1).fill(0x20);
    expect(errorOf(decodeJson(oversized, LIMITS)).code).toBe('limit-bytes');
  });
});

describe('properties', () => {
  const finite = fc.jsonValue().filter((v) => !JSON.stringify(v).includes('-0'));

  it('decodes whatever JSON.stringify produces from duplicate-free values, to the same canonical form', () => {
    fc.assert(
      fc.property(finite, (value) => {
        const decoded = decodeJson(utf8(JSON.stringify(value)), { ...LIMITS, maxDepth: 64 });
        if (!decoded.ok) {
          // Only I-JSON exclusions may reject generated input.
          return ['noncharacter', 'invalid-unicode', 'number-precision-loss'].includes(decoded.error.code);
        }
        const expected = canonicalize(value);
        const actual = canonicalize(decoded.value);
        return expected.ok && actual.ok && expected.value === actual.value;
      }),
      { numRuns: 300 },
    );
  });

  it('never throws on arbitrary bytes', () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 256 }), (input) => {
        const result = decodeJson(input, LIMITS);
        return typeof result.ok === 'boolean';
      }),
      { numRuns: 1000 },
    );
  });

  it('never alters Object.prototype, whatever the member names', () => {
    fc.assert(
      fc.property(
        fc.array(fc.constantFrom('__proto__', 'constructor', 'prototype', 'toString', 'valueOf', 'a'), { maxLength: 6 }),
        (names) => {
          const text = `{${[...new Set(names)].map((n) => `"${n}":{"polluted":1}`).join(',')}}`;
          decodeJson(utf8(text), LIMITS);
          return !Object.hasOwn(Object.prototype, 'polluted');
        },
      ),
    );
  });
});
