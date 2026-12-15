// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * JSON Canonicalization Scheme, RFC 8785 (M1a).
 *
 *  - object members sorted by their names as arrays of UTF-16 code units
 *    (3.2.3), recursively; array order preserved;
 *  - strings escaped exactly as in 3.2.2.2: \b \t \n \f \r, other controls
 *    U+0000–U+001F as lowercase \u00hh, `"` and `\` escaped, everything else
 *    literal; a lone surrogate is an error;
 *  - numbers serialised as ECMAScript Number::toString (3.2.2.3), which is what
 *    String(number) returns in a conforming engine; NaN and infinities are
 *    errors; negative zero serialises as 0;
 *  - no whitespace; UTF-8 output (3.2.4).
 *
 * Input may be a decoded JsonValue (null-prototype objects) or a plain object
 * built by STRATOVIGIL code. Only own enumerable string-keyed data properties
 * are read; values that are not JSON (undefined, functions, symbols, bigint,
 * class instances, accessors) are errors, never silently dropped.
 */
import { err, ok, type Result } from './result.js';

/** Bound on nesting while canonicalising, to fail on cyclic or runaway input. */
export const MAX_CANONICAL_DEPTH = 256;

class CanonicalError extends Error {}

function escapeString(value: string): string {
  let out = '"';
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const low = value.charCodeAt(i + 1);
      if (!(low >= 0xdc00 && low <= 0xdfff)) {
        throw new CanonicalError('lone high surrogate in a string');
      }
      out += value.slice(i, i + 2);
      i++;
      continue;
    }
    if (c >= 0xdc00 && c <= 0xdfff) {
      throw new CanonicalError('lone low surrogate in a string');
    }
    switch (c) {
      case 0x08:
        out += '\\b';
        break;
      case 0x09:
        out += '\\t';
        break;
      case 0x0a:
        out += '\\n';
        break;
      case 0x0c:
        out += '\\f';
        break;
      case 0x0d:
        out += '\\r';
        break;
      case 0x22:
        out += '\\"';
        break;
      case 0x5c:
        out += '\\\\';
        break;
      default:
        out += c < 0x20 ? `\\u${c.toString(16).padStart(4, '0')}` : value.charAt(i);
    }
  }
  return `${out}"`;
}

function compareCodeUnits(a: string, b: string): number {
  // String relational comparison in ECMAScript compares UTF-16 code units.
  return a < b ? -1 : a > b ? 1 : 0;
}

function isPlainContainer(value: object): boolean {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function serialise(value: unknown, depth: number): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'string':
      return escapeString(value);
    case 'number':
      if (!Number.isFinite(value)) {
        throw new CanonicalError('NaN and infinities are not JSON numbers');
      }
      return String(value);
    case 'object':
      break;
    default:
      throw new CanonicalError(`a ${typeof value} is not a JSON value`);
  }
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new CanonicalError(`nesting deeper than ${String(MAX_CANONICAL_DEPTH)}`);
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i++) {
      if (!Object.hasOwn(value, i)) {
        throw new CanonicalError('sparse arrays are not JSON');
      }
      parts.push(serialise(value[i], depth + 1));
    }
    return `[${parts.join(',')}]`;
  }
  if (!isPlainContainer(value)) {
    throw new CanonicalError('only plain objects and arrays are JSON containers');
  }
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw new CanonicalError('symbol-keyed properties are not JSON');
  }
  const names = Object.getOwnPropertyNames(value).sort(compareCodeUnits);
  const parts: string[] = [];
  for (const name of names) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (descriptor === undefined || !('value' in descriptor) || descriptor.enumerable !== true) {
      throw new CanonicalError(`property ${JSON.stringify(name)} is not an enumerable data property`);
    }
    parts.push(`${escapeString(name)}:${serialise(descriptor.value, depth + 1)}`);
  }
  return `{${parts.join(',')}}`;
}

/** Returns the canonical JSON text of `value`, or an error naming why it has none. */
export function canonicalize(value: unknown): Result<string> {
  try {
    return ok(serialise(value, 1));
  } catch (caught) {
    if (caught instanceof CanonicalError) {
      return err(`not canonicalisable: ${caught.message}`);
    }
    if (caught instanceof RangeError) {
      return err('not canonicalisable: call stack exhausted');
    }
    throw caught;
  }
}

const UTF8 = new TextEncoder();

/** Canonical UTF-8 bytes of `value` (RFC 8785 3.2.4). */
export function canonicalBytes(value: unknown): Result<Uint8Array> {
  const text = canonicalize(value);
  return text.ok ? ok(UTF8.encode(text.value)) : text;
}
