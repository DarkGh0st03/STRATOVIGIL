// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Bounded, byte-level JSON decoder (M1a; acceptance obligation P6).
 *
 * The decoder works on raw bytes and never calls JSON.parse, so duplicate
 * member names are detected before any object is built (ERR-10 regression:
 * a parser that keeps the last duplicate would turn `"Effect":"Deny"` followed
 * by `"Effect":"Allow"` into an Allow). It rejects, with a typed error:
 *
 *  - invalid encoding: malformed UTF-8 (including encoded surrogates), a
 *    leading byte-order mark;
 *  - invalid JSON syntax;
 *  - invalid Unicode: lone surrogates written as escapes (RFC 8785 3.2.2.2);
 *  - duplicate member names, compared after unescaping (`"a"` and `"a"`
 *    are the same name), at any depth;
 *  - data outside I-JSON (RFC 7493) or outside exact IEEE 754 representation:
 *    noncharacters, numbers whose decimal value would change in the canonical
 *    form, non-finite numbers, negative zero. Such data may be valid JSON; it is
 *    reported as `unsupported`, never coerced;
 *  - inputs over the configured bounds (`out-of-bound`): total bytes, nesting
 *    depth, string length, members per object, elements per array, total
 *    values, number literal length. The byte bound is checked before decoding.
 *
 * Objects are created with a null prototype and members are defined as own
 * data properties, so keys such as `__proto__`, `constructor` or `prototype`
 * are kept literally as policy content and cannot alter any prototype. The
 * result is deeply frozen.
 *
 * Out of scope: AWS policy grammar (acceptance obligation P5, M2b). A document
 * that decodes successfully is well-formed JSON within bounds, nothing more.
 */
export type JsonPrimitive = null | boolean | number | string;
export type JsonArray = readonly JsonValue[];
export interface JsonObject {
  readonly [key: string]: JsonValue;
}
export type JsonValue = JsonPrimitive | JsonArray | JsonObject;

/** Bounds applied while decoding. All are inclusive maxima. */
export interface JsonLimits {
  /** Total input size in bytes, checked before decoding. */
  readonly maxBytes: number;
  /** Nesting depth of arrays and objects (the top-level value has depth 1). */
  readonly maxDepth: number;
  /** Length of one decoded string (member names included), in UTF-16 code units. */
  readonly maxStringLength: number;
  /** Members of one object. */
  readonly maxMembers: number;
  /** Elements of one array. */
  readonly maxElements: number;
  /** Values of every kind in the whole document. */
  readonly maxNodes: number;
  /** Characters of one number literal. */
  readonly maxNumberLength: number;
}

/**
 * The four error classes that callers must keep apart:
 *  - `invalid`: not a well-formed UTF-8 JSON text, or invalid Unicode;
 *  - `duplicate-key`: well-formed text with a repeated member name (I-JSON MUST NOT);
 *  - `unsupported`: possibly valid JSON that STRATOVIGIL does not process without loss;
 *  - `out-of-bound`: possibly valid data beyond an application bound.
 */
export type JsonErrorCategory = 'invalid' | 'duplicate-key' | 'unsupported' | 'out-of-bound';

export type JsonErrorCode =
  | 'invalid-utf8'
  | 'byte-order-mark'
  | 'invalid-json'
  | 'invalid-unicode'
  | 'duplicate-key'
  | 'noncharacter'
  | 'number-not-representable'
  | 'number-precision-loss'
  | 'negative-zero'
  | 'limit-bytes'
  | 'limit-depth'
  | 'limit-string'
  | 'limit-members'
  | 'limit-elements'
  | 'limit-nodes'
  | 'limit-number-literal';

const CATEGORY: Readonly<Record<JsonErrorCode, JsonErrorCategory>> = Object.freeze({
  'invalid-utf8': 'invalid',
  'byte-order-mark': 'invalid',
  'invalid-json': 'invalid',
  'invalid-unicode': 'invalid',
  'duplicate-key': 'duplicate-key',
  noncharacter: 'unsupported',
  'number-not-representable': 'unsupported',
  'number-precision-loss': 'unsupported',
  'negative-zero': 'unsupported',
  'limit-bytes': 'out-of-bound',
  'limit-depth': 'out-of-bound',
  'limit-string': 'out-of-bound',
  'limit-members': 'out-of-bound',
  'limit-elements': 'out-of-bound',
  'limit-nodes': 'out-of-bound',
  'limit-number-literal': 'out-of-bound',
});

export interface JsonDecodeError {
  readonly category: JsonErrorCategory;
  readonly code: JsonErrorCode;
  readonly message: string;
  /** Offset in UTF-16 code units of the decoded text, when known. */
  readonly offset: number | null;
  /** JSON Pointer (RFC 6901) of the enclosing value, truncated to 256 characters. */
  readonly pointer: string | null;
}

export type JsonDecodeResult =
  | { readonly ok: true; readonly value: JsonValue }
  | { readonly ok: false; readonly error: JsonDecodeError };

export function categoryOf(code: JsonErrorCode): JsonErrorCategory {
  return CATEGORY[code];
}

const MAX_POINTER_REPORT = 256;

class DecodeFailure extends Error {
  readonly code: JsonErrorCode;
  readonly detail: string;
  readonly at: number | null;
  readonly pointer: string | null;

  constructor(code: JsonErrorCode, detail: string, at: number | null, pointer: string | null) {
    super(detail);
    this.code = code;
    this.detail = detail;
    this.at = at;
    this.pointer = pointer;
  }
}

function failure(error: DecodeFailure): JsonDecodeResult {
  const pointer =
    error.pointer === null || error.pointer.length <= MAX_POINTER_REPORT
      ? error.pointer
      : `${error.pointer.slice(0, MAX_POINTER_REPORT)}…`;
  return {
    ok: false,
    error: {
      category: CATEGORY[error.code],
      code: error.code,
      message: error.detail,
      offset: error.at,
      pointer,
    },
  };
}

function escapePointerToken(token: string): string {
  return token.replaceAll('~', '~0').replaceAll('/', '~1');
}

function isNoncharacter(codePoint: number): boolean {
  return (codePoint >= 0xfdd0 && codePoint <= 0xfdef) || (codePoint & 0xfffe) === 0xfffe;
}

function isWhitespace(c: number): boolean {
  return c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;
}

function isDigit(c: number): boolean {
  return c >= 0x30 && c <= 0x39;
}

/** A finite decimal: value = (negative ? -1 : 1) * digits * 10^exponent, digits without leading or trailing zeros ('' for zero). */
interface Decimal {
  readonly negative: boolean;
  readonly digits: string;
  readonly exponent: number;
}

/** Parses a JSON number literal or an ECMAScript Number-to-String result into an exact decimal. */
function toDecimal(text: string): Decimal {
  let rest = text;
  let negative = false;
  if (rest.startsWith('-')) {
    negative = true;
    rest = rest.slice(1);
  }
  let exponent = 0;
  const e = rest.search(/[eE]/);
  if (e >= 0) {
    exponent = Number(rest.slice(e + 1));
    rest = rest.slice(0, e);
  }
  const dot = rest.indexOf('.');
  let digits = rest;
  if (dot >= 0) {
    const fraction = rest.slice(dot + 1);
    digits = rest.slice(0, dot) + fraction;
    exponent -= fraction.length;
  }
  digits = digits.replace(/^0+/, '');
  if (digits === '') {
    return { negative, digits: '', exponent: 0 };
  }
  const trimmed = digits.replace(/0+$/, '');
  exponent += digits.length - trimmed.length;
  return { negative, digits: trimmed, exponent };
}

function sameDecimal(a: Decimal, b: Decimal): boolean {
  return a.negative === b.negative && a.digits === b.digits && a.exponent === b.exponent;
}

function freezeObject(target: Record<string, JsonValue>): JsonObject {
  return Object.freeze(target);
}

class Decoder {
  private pos = 0;
  private nodes = 0;

  private readonly text: string;
  private readonly limits: JsonLimits;

  constructor(text: string, limits: JsonLimits) {
    this.text = text;
    this.limits = limits;
  }

  decode(): JsonValue {
    this.skipWhitespace();
    const value = this.parseValue(1, '');
    this.skipWhitespace();
    if (this.pos !== this.text.length) {
      throw this.fail('invalid-json', 'unexpected data after the top-level value', '');
    }
    return value;
  }

  private fail(code: JsonErrorCode, detail: string, pointer: string | null): DecodeFailure {
    return new DecodeFailure(code, detail, this.pos, pointer);
  }

  private skipWhitespace(): void {
    while (this.pos < this.text.length && isWhitespace(this.text.charCodeAt(this.pos))) {
      this.pos++;
    }
  }

  private countNode(pointer: string): void {
    this.nodes++;
    if (this.nodes > this.limits.maxNodes) {
      throw this.fail('limit-nodes', `more than ${String(this.limits.maxNodes)} values`, pointer);
    }
  }

  private parseValue(depth: number, pointer: string): JsonValue {
    this.countNode(pointer);
    const c = this.text.charCodeAt(this.pos);
    switch (c) {
      case 0x7b: // {
        return this.parseObject(depth, pointer);
      case 0x5b: // [
        return this.parseArray(depth, pointer);
      case 0x22: // "
        return this.parseString(pointer);
      case 0x74: // t
        return this.parseLiteral('true', true, pointer);
      case 0x66: // f
        return this.parseLiteral('false', false, pointer);
      case 0x6e: // n
        return this.parseLiteral('null', null, pointer);
      default:
        if (c === 0x2d || isDigit(c)) {
          return this.parseNumber(pointer);
        }
        throw this.fail(
          'invalid-json',
          Number.isNaN(c) ? 'unexpected end of input' : 'unexpected character',
          pointer,
        );
    }
  }

  private parseLiteral<T extends boolean | null>(word: string, value: T, pointer: string): T {
    if (this.text.startsWith(word, this.pos)) {
      this.pos += word.length;
      return value;
    }
    throw this.fail('invalid-json', 'invalid literal', pointer);
  }

  private enter(depth: number, pointer: string): void {
    if (depth > this.limits.maxDepth) {
      throw this.fail('limit-depth', `nesting deeper than ${String(this.limits.maxDepth)}`, pointer);
    }
  }

  private parseObject(depth: number, pointer: string): JsonObject {
    this.enter(depth, pointer);
    this.pos++; // {
    const target = Object.create(null) as Record<string, JsonValue>;
    const seen = new Set<string>();
    this.skipWhitespace();
    if (this.text.charCodeAt(this.pos) === 0x7d) {
      this.pos++;
      return freezeObject(target);
    }
    for (;;) {
      this.skipWhitespace();
      if (this.text.charCodeAt(this.pos) !== 0x22) {
        throw this.fail('invalid-json', 'expected a member name', pointer);
      }
      const keyStart = this.pos;
      const key = this.parseString(pointer);
      const memberPointer = `${pointer}/${escapePointerToken(key)}`;
      if (seen.has(key)) {
        this.pos = keyStart;
        throw this.fail('duplicate-key', `duplicate member name ${JSON.stringify(key)}`, pointer);
      }
      seen.add(key);
      if (seen.size > this.limits.maxMembers) {
        throw this.fail(
          'limit-members',
          `object with more than ${String(this.limits.maxMembers)} members`,
          pointer,
        );
      }
      this.skipWhitespace();
      if (this.text.charCodeAt(this.pos) !== 0x3a) {
        throw this.fail('invalid-json', 'expected ":" after a member name', pointer);
      }
      this.pos++;
      this.skipWhitespace();
      const value = this.parseValue(depth + 1, memberPointer);
      Object.defineProperty(target, key, {
        value,
        enumerable: true,
        writable: false,
        configurable: false,
      });
      this.skipWhitespace();
      const next = this.text.charCodeAt(this.pos);
      if (next === 0x2c) {
        this.pos++;
        continue;
      }
      if (next === 0x7d) {
        this.pos++;
        return freezeObject(target);
      }
      throw this.fail('invalid-json', 'expected "," or "}" in an object', pointer);
    }
  }

  private parseArray(depth: number, pointer: string): JsonArray {
    this.enter(depth, pointer);
    this.pos++; // [
    const items: JsonValue[] = [];
    this.skipWhitespace();
    if (this.text.charCodeAt(this.pos) === 0x5d) {
      this.pos++;
      return Object.freeze(items);
    }
    for (;;) {
      this.skipWhitespace();
      if (items.length >= this.limits.maxElements) {
        throw this.fail(
          'limit-elements',
          `array with more than ${String(this.limits.maxElements)} elements`,
          pointer,
        );
      }
      items.push(this.parseValue(depth + 1, `${pointer}/${String(items.length)}`));
      this.skipWhitespace();
      const next = this.text.charCodeAt(this.pos);
      if (next === 0x2c) {
        this.pos++;
        continue;
      }
      if (next === 0x5d) {
        this.pos++;
        return Object.freeze(items);
      }
      throw this.fail('invalid-json', 'expected "," or "]" in an array', pointer);
    }
  }

  private readHex4(pointer: string): number {
    const hex = this.text.slice(this.pos, this.pos + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
      throw this.fail('invalid-json', 'invalid \\u escape', pointer);
    }
    this.pos += 4;
    return Number.parseInt(hex, 16);
  }

  private checkCodePoint(codePoint: number, pointer: string): void {
    if (isNoncharacter(codePoint)) {
      throw this.fail(
        'noncharacter',
        `noncharacter U+${codePoint.toString(16).toUpperCase().padStart(4, '0')} (outside I-JSON)`,
        pointer,
      );
    }
  }

  private parseString(pointer: string): string {
    this.pos++; // opening quote
    const parts: string[] = [];
    let length = 0;
    let runStart = this.pos;
    const flush = (end: number): void => {
      if (end > runStart) {
        parts.push(this.text.slice(runStart, end));
      }
    };
    const grow = (units: number): void => {
      length += units;
      if (length > this.limits.maxStringLength) {
        throw this.fail(
          'limit-string',
          `string longer than ${String(this.limits.maxStringLength)} UTF-16 code units`,
          pointer,
        );
      }
    };
    for (;;) {
      if (this.pos >= this.text.length) {
        throw this.fail('invalid-json', 'unterminated string', pointer);
      }
      const c = this.text.charCodeAt(this.pos);
      if (c === 0x22) {
        flush(this.pos);
        this.pos++;
        return parts.join('');
      }
      if (c < 0x20) {
        throw this.fail('invalid-json', 'unescaped control character in a string', pointer);
      }
      if (c === 0x5c) {
        flush(this.pos);
        this.pos++;
        const e = this.text.charCodeAt(this.pos);
        this.pos++;
        let decoded: string;
        switch (e) {
          case 0x22:
            decoded = '"';
            break;
          case 0x5c:
            decoded = '\\';
            break;
          case 0x2f:
            decoded = '/';
            break;
          case 0x62:
            decoded = '\b';
            break;
          case 0x66:
            decoded = '\f';
            break;
          case 0x6e:
            decoded = '\n';
            break;
          case 0x72:
            decoded = '\r';
            break;
          case 0x74:
            decoded = '\t';
            break;
          case 0x75: {
            const unit = this.readHex4(pointer);
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (this.text.startsWith('\\u', this.pos)) {
                this.pos += 2;
                const low = this.readHex4(pointer);
                if (low < 0xdc00 || low > 0xdfff) {
                  throw this.fail('invalid-unicode', 'high surrogate not followed by a low surrogate', pointer);
                }
                const codePoint = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                this.checkCodePoint(codePoint, pointer);
                decoded = String.fromCharCode(unit, low);
              } else {
                throw this.fail('invalid-unicode', 'lone high surrogate', pointer);
              }
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              throw this.fail('invalid-unicode', 'lone low surrogate', pointer);
            } else {
              this.checkCodePoint(unit, pointer);
              decoded = String.fromCharCode(unit);
            }
            break;
          }
          default:
            throw this.fail('invalid-json', 'invalid escape sequence', pointer);
        }
        grow(decoded.length);
        parts.push(decoded);
        runStart = this.pos;
        continue;
      }
      // Literal character. The text came from a fatal UTF-8 decoder, so
      // surrogates appear here only as well-formed pairs.
      if (c >= 0xd800 && c <= 0xdbff) {
        const low = this.text.charCodeAt(this.pos + 1);
        this.checkCodePoint(0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00), pointer);
        grow(2);
        this.pos += 2;
      } else {
        this.checkCodePoint(c, pointer);
        grow(1);
        this.pos++;
      }
    }
  }

  private parseNumber(pointer: string): number {
    const start = this.pos;
    const match = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
    match.lastIndex = start;
    const found = match.exec(this.text);
    if (found === null) {
      throw this.fail('invalid-json', 'invalid number', pointer);
    }
    const literal = found[0];
    if (literal.length > this.limits.maxNumberLength) {
      throw this.fail(
        'limit-number-literal',
        `number literal longer than ${String(this.limits.maxNumberLength)} characters`,
        pointer,
      );
    }
    this.pos = start + literal.length;
    const next = this.text.charCodeAt(this.pos);
    if (isDigit(next) || next === 0x2e || next === 0x65 || next === 0x45) {
      throw this.fail('invalid-json', 'invalid number', pointer);
    }
    const value = Number(literal);
    if (!Number.isFinite(value)) {
      throw this.fail('number-not-representable', `number ${literal} exceeds IEEE 754 range`, pointer);
    }
    const exact = toDecimal(literal);
    if (value === 0 && exact.digits !== '') {
      throw this.fail('number-not-representable', `number ${literal} underflows to zero`, pointer);
    }
    if (Object.is(value, -0)) {
      throw this.fail('negative-zero', 'negative zero has no distinct canonical form', pointer);
    }
    if (!sameDecimal(exact, toDecimal(String(value)))) {
      throw this.fail(
        'number-precision-loss',
        `number ${literal} would change value in canonical form (${String(value)})`,
        pointer,
      );
    }
    return value;
  }
}

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * Decodes `bytes` as one JSON text. Never throws for any input; every
 * rejection is a typed error.
 */
export function decodeJson(bytes: Uint8Array, limits: JsonLimits): JsonDecodeResult {
  if (bytes.byteLength > limits.maxBytes) {
    return failure(
      new DecodeFailure(
        'limit-bytes',
        `input of ${String(bytes.byteLength)} bytes exceeds the ${String(limits.maxBytes)}-byte bound`,
        null,
        null,
      ),
    );
  }
  if (bytes.byteLength >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return failure(new DecodeFailure('byte-order-mark', 'leading UTF-8 byte-order mark', 0, null));
  }
  let text: string;
  try {
    text = UTF8.decode(bytes);
  } catch {
    return failure(new DecodeFailure('invalid-utf8', 'input is not well-formed UTF-8', null, null));
  }
  try {
    return { ok: true, value: new Decoder(text, limits).decode() };
  } catch (caught) {
    if (caught instanceof DecodeFailure) {
      return failure(caught);
    }
    if (caught instanceof RangeError) {
      // Defensive: the depth bound keeps recursion far below the engine's stack.
      return failure(new DecodeFailure('limit-depth', 'nesting exhausted the call stack', null, null));
    }
    throw caught;
  }
}

/** Returns true when `value` is a decoded JSON object (null prototype, not an array). */
export function isJsonObject(value: JsonValue | undefined): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Own member lookup that never reads inherited properties. */
export function getMember(object: JsonObject, key: string): JsonValue | undefined {
  return Object.hasOwn(object, key) ? object[key] : undefined;
}
