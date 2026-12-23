// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { acquisitionOf, buildFixture, readFixture, withoutOperation } from '../../tools/harness/fixture.mjs';
import { sha256 } from '../../tools/harness/lib.mjs';
import { ENTRIES, fixtureText, stored } from './synthetic-run.js';

const problems = (...entries: object[]): string[] => readFixture(fixtureText(entries)).problems;
const { regions, roles, gap } = ENTRIES;

describe('fixture', () => {
  it('a valid fixture has no problem and keeps the provenance of every response', () => {
    const { entries, problems: found } = readFixture(fixtureText());
    expect(found).toEqual([]);
    expect(entries.map((entry) => [entry.provenance, entry.acquisition])).toEqual([
      ['recorded', 'ok'], ['override', 'ok'], ['recorded', 'ok'], ['recorded', 'access-denied'], ['recorded', 'not-found'], ['emulator-gap', 'error'],
    ]);
  });

  it('a response whose text changed is refused', () => {
    expect(problems({ ...roles, body: roles.body.replace('[]', '[1]') })).toEqual(['line 2: the response does not match its digest']);
    expect(problems({ ...roles, sha256: undefined })).toEqual(['line 2: the response does not match its digest']);
  });

  it.each([
    ['no provenance', { ...roles, provenance: undefined }, 'no valid provenance'],
    ['unknown provenance', { ...roles, provenance: 'guess' }, 'no valid provenance'],
    ['no source run', { ...roles, sourceRun: '' }, 'no source run'],
    ['no service', { ...roles, service: '' }, 'no service or operation'],
    ['no key', { ...roles, key: null }, 'the request key does not match the service and operation'],
    ['key of another operation', { ...roles, operation: 'ListUsers' }, 'the request key does not match the service and operation'],
    ['key of another service', { ...roles, service: 'sts' }, 'the request key does not match the service and operation'],
    ['unexplained hand-authored response', { ...roles, provenance: 'hand-authored' }, 'hand-authored without a rationale'],
    ['override of one request', { ...regions, key: '["ec2","us-east-1","DescribeRegions",{}]' }, 'an override answers an operation, not one request'],
    // The transport of a gap is AccessDenied: a different provenance would turn it into a denial.
    ['gap disguised as a recorded denial', { ...gap, provenance: 'recorded' }, 'emulator gap and provenance disagree'],
    ['recorded answer disguised as a gap', { ...roles, provenance: 'emulator-gap' }, 'emulator gap and provenance disagree'],
  ])('%s is refused', (_name, entry, message) => {
    expect(problems(entry)).toEqual([`line 2: ${message}`]);
  });

  it('either sign of a gap is enough to refuse the disguise', () => {
    const { response, status } = JSON.parse(gap.body) as { response: { Error: { Code: string; Message: string }; ResponseMetadata: object }; status: number };
    for (const changed of [
      { ...response, ResponseMetadata: { RequestId: 'x' } },
      { ...response, Error: { Code: 'AccessDenied', Message: 'not authorized' } },
    ]) {
      const body = JSON.stringify({ response: changed, status });
      expect(problems({ ...gap, provenance: 'recorded', body, sha256: sha256(body) })).toEqual(['line 2: emulator gap and provenance disagree']);
    }
  });

  it('two overrides of one operation, an override beside a response and a repeated response are refused', () => {
    expect(problems(regions, regions)).toEqual(['line 3: second override of the operation']);
    expect(problems(regions, stored('recorded', 'ec2', 'DescribeRegions'))).toEqual(['ec2:DescribeRegions has an override and a stored response']);
    expect(problems(roles, roles)).toEqual(['line 3: the same response is stored twice']);
  });

  it('text that is not a fixture is refused', () => {
    expect(readFixture('').problems).toEqual(['line 1: no valid header']);
    expect(readFixture(fixtureText().replace('v0.1', 'v9')).problems).toEqual(['line 1: no valid header']);
    expect(readFixture(`${fixtureText()}{"provenance"`).problems).toEqual(['line 8: not a JSON object']);
  });

  it('a gap is an error whatever its transport says', () => {
    expect(acquisitionOf('emulator-gap', 403, 'AccessDenied')).toBe('error');
    expect(acquisitionOf('emulator-gap', 200, null)).toBe('error');
    expect(acquisitionOf('recorded', 403, 'UnauthorizedOperation')).toBe('access-denied');
    expect(acquisitionOf('recorded', 400, 'NoSuchEntity')).toBe('not-found');
    expect(acquisitionOf('recorded', 400, 'ThrottlingException')).toBe('error');
    expect(acquisitionOf('recorded', 403, null)).toBe('error');
  });
});

describe('building a fixture', () => {
  const recording = (at: number, response: object, provenance = 'recorded', name = 'r'): string => {
    const entry = stored(provenance, 'iam', 'GetRole', 200, response, { RoleName: name });
    return `${JSON.stringify({ at, provenance, key: entry.key, sha256: entry.sha256, body: entry.body })}\n`;
  };
  const overrides = fixtureText([regions]);

  it('keeps the order in which one request was answered, across the files of several processes', () => {
    const text = buildFixture({}, overrides, [recording(3, { n: 3 }) + recording(1, { n: 1 }), recording(2, { n: 2 })], 'r1');
    const { entries, problems: found } = readFixture(text);
    expect(found).toEqual([]);
    expect(entries.map((entry) => entry.provenance)).toEqual(['override', 'recorded', 'recorded', 'recorded']);
    expect(entries.slice(1).map((entry) => (JSON.parse(entry.body) as { response: { n: number } }).response.n)).toEqual([1, 2, 3]);
  });

  it('drops a repetition that differs only in the metadata, and nothing else', () => {
    const same = [recording(1, { n: 1, ResponseMetadata: { RequestId: 'a' } }), recording(2, { n: 1, ResponseMetadata: { RequestId: 'b' } })];
    expect(readFixture(buildFixture({}, overrides, same, 'r1')).entries).toHaveLength(2);
    expect(readFixture(buildFixture({}, overrides, [...same, recording(3, { n: 1 }, 'recorded', 'other')], 'r1')).entries).toHaveLength(3);
  });

  it('refuses a recording without key', () => {
    expect(() => buildFixture({}, overrides, ['{"body":"x"}\n'], 'r1')).toThrow('no key');
  });

  it('removes one operation and leaves the rest as it was', () => {
    const removed = withoutOperation(fixtureText(), 'iam', 'ListRoles');
    expect(removed).toBe(fixtureText(Object.values(ENTRIES).filter((entry) => entry !== roles)));
    expect(withoutOperation(fixtureText(), 'sts', 'ListRoles')).toBe(fixtureText());
  });
});
