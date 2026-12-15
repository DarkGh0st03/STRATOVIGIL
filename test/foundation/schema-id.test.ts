// SPDX-License-Identifier: AGPL-3.0-or-later
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  MAX_VERSION_COMPONENT,
  checkEnvelope,
  formatSchemaId,
  isReadableBy,
  parseSchemaId,
  schemaId,
  type SchemaId,
} from '../../src/foundation/index.js';

const kindArb = fc.stringMatching(/^[a-z][a-z0-9-]{0,62}$/);
const componentArb = fc.integer({ min: 0, max: MAX_VERSION_COMPONENT });
const idArb: fc.Arbitrary<SchemaId> = fc.record({ kind: kindArb, major: componentArb, minor: componentArb });

function must(id: ReturnType<typeof schemaId>): SchemaId {
  if (!id.ok) throw new Error(id.error);
  return id.value;
}

describe('schema identifiers', () => {
  it('round-trips format and parse (property)', () => {
    fc.assert(
      fc.property(idArb, (id) => {
        const parsed = parseSchemaId(formatSchemaId(id));
        expect(parsed).toEqual({ ok: true, value: id });
      }),
    );
  });

  it('accepts the documented form', () => {
    expect(parseSchemaId('stratovigil.traceability/v0.1')).toEqual({
      ok: true,
      value: { kind: 'traceability', major: 0, minor: 1 },
    });
  });

  it.each([
    '',
    'traceability/v0.1',
    'stratovigil.traceability/0.1',
    'stratovigil.traceability/v01.1',
    'stratovigil.traceability/v1.-1',
    'stratovigil.Traceability/v1.0',
    'stratovigil.trace ability/v1.0',
    'stratovigil.traceability/v1.0 ',
    'stratovigil.traceability/v1.0\n',
    'stratovigil.traceability/v1234567.0',
    'other.traceability/v1.0',
    `stratovigil.${'a'.repeat(64)}/v1.0`,
  ])('rejects malformed identifier %j', (text) => {
    expect(parseSchemaId(text).ok).toBe(false);
  });

  it('rejects arbitrary strings that are not well formed (property)', () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 120 }), (text) => {
        const parsed = parseSchemaId(text);
        if (parsed.ok) {
          expect(formatSchemaId(parsed.value)).toBe(text);
        }
      }),
    );
  });

  it('validates constructor arguments', () => {
    expect(schemaId('ok-kind', 1, 2).ok).toBe(true);
    expect(schemaId('Bad', 1, 2).ok).toBe(false);
    expect(schemaId('ok', -1, 0).ok).toBe(false);
    expect(schemaId('ok', 1.5, 0).ok).toBe(false);
    expect(schemaId('ok', MAX_VERSION_COMPONENT + 1, 0).ok).toBe(false);
    expect(schemaId('ok', Number.NaN, 0).ok).toBe(false);
  });
});

describe('compatibility rule', () => {
  const reader = must(schemaId('config', 1, 3));

  it('reads same-major artefacts up to the reader minor', () => {
    expect(isReadableBy(must(schemaId('config', 1, 0)), reader)).toBe(true);
    expect(isReadableBy(must(schemaId('config', 1, 3)), reader)).toBe(true);
    expect(isReadableBy(must(schemaId('config', 1, 4)), reader)).toBe(false);
    expect(isReadableBy(must(schemaId('config', 2, 0)), reader)).toBe(false);
    expect(isReadableBy(must(schemaId('other', 1, 0)), reader)).toBe(false);
  });

  it('treats major 0 as unstable: only the identical minor is readable', () => {
    const r0 = must(schemaId('config', 0, 2));
    expect(isReadableBy(must(schemaId('config', 0, 2)), r0)).toBe(true);
    expect(isReadableBy(must(schemaId('config', 0, 1)), r0)).toBe(false);
    expect(isReadableBy(must(schemaId('config', 0, 3)), r0)).toBe(false);
  });

  it('never accepts a newer minor or a different kind or major (property)', () => {
    fc.assert(
      fc.property(idArb, idArb, (artifact, readerId) => {
        if (isReadableBy(artifact, readerId)) {
          expect(artifact.kind).toBe(readerId.kind);
          expect(artifact.major).toBe(readerId.major);
          expect(artifact.minor).toBeLessThanOrEqual(readerId.minor);
        }
      }),
    );
  });

  it('is reflexive (property)', () => {
    fc.assert(fc.property(idArb, (id) => isReadableBy(id, id)));
  });
});

describe('envelope header check', () => {
  const reader = must(schemaId('traceability', 0, 1));

  it('accepts a matching own header', () => {
    expect(checkEnvelope({ schema: 'stratovigil.traceability/v0.1', items: [] }, reader).ok).toBe(true);
  });

  it.each([
    ['null', null],
    ['array', [{ schema: 'stratovigil.traceability/v0.1' }]],
    ['string', 'stratovigil.traceability/v0.1'],
    ['missing header', { items: [] }],
    ['non-string header', { schema: 1 }],
    ['other kind', { schema: 'stratovigil.config/v0.1' }],
    ['other version', { schema: 'stratovigil.traceability/v0.2' }],
    ['malformed', { schema: 'traceability' }],
  ])('rejects %s', (_label, document) => {
    expect(checkEnvelope(document, reader).ok).toBe(false);
  });

  it('ignores headers inherited through the prototype chain', () => {
    const inherited: unknown = Object.create({ schema: 'stratovigil.traceability/v0.1' });
    expect(checkEnvelope(inherited, reader).ok).toBe(false);
  });

  it('is not fooled by a JSON "__proto__" key', () => {
    const parsed: unknown = JSON.parse('{"__proto__": {"schema": "stratovigil.traceability/v0.1"}}');
    expect(checkEnvelope(parsed, reader).ok).toBe(false);
    expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
  });

  it('ignores accessor properties', () => {
    const doc = {};
    Object.defineProperty(doc, 'schema', { get: () => 'stratovigil.traceability/v0.1', enumerable: true });
    expect(checkEnvelope(doc, reader).ok).toBe(false);
  });

  it('rejects class instances and other non-plain objects', () => {
    class Doc {
      schema = 'stratovigil.traceability/v0.1';
    }
    expect(checkEnvelope(new Doc(), reader).ok).toBe(false);
    expect(checkEnvelope(Object.assign(Object.create(null) as object, { schema: 'stratovigil.traceability/v0.1' }), reader).ok).toBe(true);
  });
});
