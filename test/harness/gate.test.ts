// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { readFixture } from '../../tools/harness/fixture.mjs';
import { type EvidenceProfile, evaluateRun, evaluateScenario, readCalls, readProtocol, syncFailureCause } from '../../tools/harness/gate.mjs';
import { mountedFiles } from '../../tools/harness/run.mjs';
import { ENTRIES, FAILURE, type Files, type Json, call, fixtureText, protocol, runRecord, seal, validRun } from './synthetic-run.js';

const codes = (files: Files, fixture = fixtureText(), rules = protocol()): string[] => [
  ...new Set(evaluateRun(files, fixture, rules).reasons.map((reason) => reason.code)),
];

function changed(name: string, edit: (text: string) => string): Files {
  const files = validRun();
  files.set(name, edit(files.get(name) ?? ''));
  return seal(files);
}

/** The valid run with one field of run.json replaced, given its path. */
function withRunField(route: readonly string[], value: unknown): Files {
  const run = runRecord();
  const last = route.at(-1) ?? '';
  // The record shares sub-objects, so it is copied before the change.
  const copy = structuredClone(JSON.parse(JSON.stringify(run)) as Json);
  let target = copy;
  for (const step of route.slice(0, -1)) target = target[step] as Json;
  if (value === undefined) Reflect.deleteProperty(target, last);
  else target[last] = value;
  return changed('run.json', () => JSON.stringify(copy));
}

describe('a complete run', () => {
  it('is VALID and reports its calls by task and by provenance', () => {
    expect(evaluateRun(validRun(), fixtureText(), protocol())).toEqual({
      schema: 'stratovigil.harness-gate/v0.1',
      status: 'VALID',
      reasons: [],
      calls: { scan: 4, paths: 2 },
      provenance: { override: 2, recorded: 3, 'emulator-gap': 1 },
    });
  });
});

describe('call log', () => {
  it.each(['calls/1.jsonl', 'calls/2.jsonl'])('one unmapped call in %s makes the run INVALID although everything else completed', (name) => {
    const files = changed(name, (text) => text.replace('"answered"', '"unmapped"'));
    expect(codes(files)).toEqual(['unmapped']);
  });

  it('a missing, empty, cut or unreadable log is never read as no unmapped call', () => {
    const none = validRun();
    none.delete('calls/1.jsonl');
    none.delete('calls/2.jsonl');
    expect(codes(seal(none))).toEqual(expect.arrayContaining(['call-log', 'call-count']));
    for (const edit of [() => '', (t: string) => t.slice(0, -1), (t: string) => t.slice(0, -20), (t: string) => `${t}{}\n`, (t: string) => `${t}x\n`]) {
      expect(codes(changed('calls/1.jsonl', edit))).toContain('call-log');
    }
  });

  it('a process without the hook leaves fewer calls than declared', () => {
    const files = validRun();
    files.delete('calls/2.jsonl');
    expect(codes(seal(files))).toEqual(expect.arrayContaining(['call-count']));
    expect(codes(changed('calls/1.jsonl', (t) => t + call('scan', ENTRIES.roles)))).toEqual(['call-count']);
    expect(codes(changed('calls/1.jsonl', (t) => t.replace('"scan"', 'null')))).toEqual(['call-count']);
  });

  it('an error of the hook makes the run INVALID', () => {
    expect(codes(changed('calls/1.jsonl', (t) => `${t}{"outcome":"hook-error","detail":"x"}\n`))).toEqual(['hook-error']);
  });

  it('an answer must be in the fixture, with the same provenance', () => {
    expect(codes(changed('calls/1.jsonl', (t) => t.replace(ENTRIES.roles.sha256, 'f'.repeat(64))))).toEqual(['call-log']);
    expect(codes(changed('calls/1.jsonl', (t) => t.replace('"provenance":"override"', '"provenance":"recorded"')))).toEqual(['call-log']);
    expect(codes(changed('calls/1.jsonl', (t) => t.replace('"operation":"ListRoles"', '"operation":"ListUsers"')))).toEqual(['call-log']);
  });
});

describe('failed synchronisations', () => {
  const graph = (edit: (row: Json) => void): Files =>
    changed('db/attack-paths-scans.json', (text) => {
      const rows = JSON.parse(text) as Json[];
      edit(rows[0] ?? {});
      return JSON.stringify(rows);
    });

  it('needs exactly the declared set', () => {
    for (const failures of [{}, null, { 'ecr:image_layers': FAILURE, 'ec2:instance': FAILURE }, { 'ec2:instance': FAILURE }]) {
      expect(codes(graph((row) => { row['ingestion_exceptions'] = failures; }))).toEqual(['sync']);
    }
  });

  it('the declared failure with another cause is unexpected', () => {
    for (const text of [
      FAILURE.replace('(AccessDenied)', '(StratovigilReplayUnmapped)'),
      FAILURE.replace('GetDownloadUrlForLayer operation', 'BatchGetImage operation'),
      FAILURE.replace('botocore.exceptions.ClientError', 'httpx.ConnectError'),
      `${FAILURE}KeyError: 'layers'\n`,
      'no traceback',
      '',
    ]) {
      expect(codes(graph((row) => { row['ingestion_exceptions'] = { 'ecr:image_layers': text }; }))).toEqual(['sync']);
    }
  });

  it('a recorded denial does not stand in for the declared emulator gap', () => {
    const denial = { ...ENTRIES.gap, provenance: 'recorded', body: ENTRIES.denied.body, sha256: ENTRIES.denied.sha256 };
    const fixture = fixtureText([ENTRIES.regions, ENTRIES.roles, ENTRIES.denied, ENTRIES.absent, denial]);
    const rules = protocol(fixture);
    const files = changed('calls/2.jsonl', () => call('paths', ENTRIES.regions) + call('paths', denial));
    files.set('run.json', JSON.stringify({ ...runRecord(), files: { before: rules.files, after: rules.files } }));
    expect(evaluateRun(seal(files), fixture, rules).reasons).toEqual([
      { code: 'sync', detail: 'provenance behind ecr:image_layers: ["recorded"], expected ["emulator-gap"]' },
    ]);
  });

  it('reads the cause from the last line only', () => {
    expect(syncFailureCause(FAILURE)).toEqual({ exception: 'botocore.exceptions.ClientError', code: 'AccessDenied', operation: 'GetDownloadUrlForLayer' });
    expect(syncFailureCause(`${FAILURE}During handling of the above exception\nValueError: x`)).toBeNull();
  });

  it('completed is necessary: every other state is INVALID', () => {
    for (const [field, value] of [['state', 'failed'], ['progress', 99], ['graph_data_ready', false]] as const) {
      expect(codes(graph((row) => { row[field] = value; }))).toEqual(['scan']);
    }
    for (const scans of ['[]', '[{"state":"failed"}]', '[{"state":"completed"},{"state":"completed"}]']) {
      expect(codes(changed('db/scans.json', () => scans))).toEqual(['scan']);
    }
  });

  it('every task ran once and succeeded', () => {
    for (const status of ['FAILURE', 'STARTED', 'RETRY', 'PENDING']) {
      expect(codes(changed('db/tasks.json', (t) => t.replace('SUCCESS', status)))).toEqual(['task']);
    }
    for (const names of [['scan'], ['scan', 'scan', 'paths'], ['scan', 'paths', 'other']]) {
      expect(codes(changed('db/tasks.json', () => JSON.stringify(names.map((name) => ({ name, status: 'SUCCESS' })))))).toEqual(['task']);
    }
  });
});

describe('identity of the run', () => {
  it.each([
    [['schema'], 'x', 'protocol'], [['mode'], 'record', 'protocol'],
    [['images', 'worker'], 'api@sha256:9', 'protocol'], [['images', 'worker'], undefined, 'protocol'], [['images', 'extra'], 'x', 'protocol'],
    [['versions', 'botocore'], '3', 'protocol'], [['versions', 'botocore'], undefined, 'protocol'],
    [['files', 'before', 'compose.yml'], 'x', 'protocol'], [['files', 'after', 'compose.yml'], 'x', 'protocol'],
    [['files', 'after', 'overrides'], undefined, 'protocol'], [['files', 'after', 'container/new.py'], 'x', 'protocol'],
    [['apoc', 'before'], 'x', 'plugin'], [['apoc', 'loaded'], 'x', 'plugin'], [['apoc', 'after'], 'x', 'plugin'], [['apoc', 'after'], undefined, 'plugin'],
  ])('%j = %j is refused', (route, value, code) => {
    expect(codes(withRunField(route, value))).toEqual([code]);
  });

  it('the query set is part of the protocol, and every query has a result', () => {
    expect(codes(changed('api/queries.json', (t) => t.replace('"q1"', '"q3"')))).toEqual(expect.arrayContaining(['protocol', 'incomplete']));
    expect(codes(changed('api/query-results.json', (t) => t.replace('404', '500')))).toEqual(['incomplete']);
    expect(codes(changed('api/query-results.json', () => '{"q1":{"status":200}}'))).toEqual(['incomplete']);
  });

  it('the gate and the run used the same fixture', () => {
    const other = fixtureText([...Object.values(ENTRIES), { ...ENTRIES.roles, key: '["iam","us-west-2","ListRoles",{}]' }]);
    expect(codes(validRun(), other)).toEqual(['fixture']);
  });

  it('a fixture with a problem is refused even when it is the pinned one', () => {
    const repeated = fixtureText([...Object.values(ENTRIES), ENTRIES.roles]);
    const rules = protocol(repeated);
    const files = changed('run.json', () => JSON.stringify({ ...runRecord(), files: { before: rules.files, after: rules.files } }));
    expect(codes(files, repeated, rules)).toEqual(['fixture']);
  });
});

describe('isolation and containers', () => {
  it.each([
    [['isolation', 'before', 'dns:sts.amazonaws.com'], true], [['isolation', 'after', 'dns:sts.amazonaws.com'], true],
    [['isolation', 'before', 'host'], true], [['isolation', 'after', 'host'], undefined],
    // A probe that reaches nothing at all shows nothing.
    [['isolation', 'before', 'tcp:postgres:5432'], false], [['isolation', 'hostListenerAlive'], false],
    [['isolation', 'after'], undefined],
    [['network', 'internal'], false], [['network', 'ipv6'], true], [['network', 'gatewayMode'], null],
  ])('%j = %j is not isolation', (route, value) => {
    expect(codes(withRunField(route, value))).toEqual(['isolation']);
  });

  it.each([
    ['ports', ['8080/tcp']], ['networks', ['isolated', 'bridge']], ['networks', ['bridge']], ['privileged', true],
    ['restarts', 1], ['oomKilled', true], ['state', 'exited:137'],
    ['environment', ['AWS_SECRET_ACCESS_KEY']], ['environment', ['AWS_SESSION_TOKEN']], ['environment', ['https_proxy']], ['environment', ['GITHUB_TOKEN']],
    ['mounts', []], ['mounts', undefined],
  ])('worker %s = %j is refused', (field, value) => {
    expect(codes(withRunField(['containers', 'worker', field], value))).toEqual(['container']);
  });

  const mounts = (runRecord()['containers'] as Record<string, { mounts: Json[] }>)['worker']?.mounts ?? [];

  it('nothing else of this computer is mounted, not even read-only', () => {
    const socket = { type: 'bind', target: '/var/run/docker.sock', writable: false };
    expect(codes(withRunField(['containers', 'worker', 'mounts'], [...mounts, socket]))).toEqual(['container']);
  });

  it('a probe that reaches nothing, before and after, is not isolation', () => {
    const blind = { 'tcp:postgres:5432': false, 'dns:sts.amazonaws.com': false, host: false };
    expect(codes(withRunField(['isolation'], { before: blind, after: blind, hostListenerAlive: true }))).toEqual(['isolation']);
  });

  it('a project file that a container can write is refused', () => {
    for (let i = 0; i < 3; i += 1) {
      const writable = mounts.map((mount, j) => (i === j ? { ...mount, writable: true } : mount));
      expect(codes(withRunField(['containers', 'worker', 'mounts'], writable))).toEqual(['container']);
    }
  });

  it('exactly the declared containers', () => {
    expect(codes(withRunField(['containers', 'worker'], undefined))).toEqual(['container']);
    expect(codes(withRunField(['containers', 'moto'], (runRecord()['containers'] as Json)['api']))).toEqual(['container']);
  });
});

describe('completeness', () => {
  it('an interrupted run has no digest list', () => {
    const files = validRun();
    files.delete('SHA256SUMS');
    expect(evaluateRun(files, fixtureText(), protocol()).reasons).toContainEqual({ code: 'incomplete', detail: 'SHA256SUMS is missing or empty' });
  });

  it('a file removed, added or changed after the run is noticed', () => {
    const names = [...validRun().keys()].filter((name) => name !== 'SHA256SUMS');
    fc.assert(fc.property(fc.constantFrom(...names), fc.constantFrom('remove', 'change'), (name, action) => {
      const files = validRun();
      if (action === 'remove') files.delete(name);
      else files.set(name, `${files.get(name) ?? ''} `);
      expect(codes(files)).toContain('incomplete');
    }));
    expect(codes(validRun().set('extra.txt', 'x'))).toEqual(['incomplete']);
  });

  it('a required output that is absent from a sealed run is noticed', () => {
    for (const name of ['db/tasks.json', 'db/scans.json', 'db/attack-paths-scans.json', 'db/findings.txt', 'api/queries.json', 'api/query-results.json', 'api/inventory.json', 'run.json']) {
      const files = validRun();
      files.delete(name);
      expect(codes(seal(files)), name).toContain('incomplete');
    }
  });
});

describe('evidence of a scenario', () => {
  const { entries } = readFixture(fixtureText());
  const calls = readCalls(validRun(), () => { throw new Error('unexpected'); });
  const status = (...evidence: EvidenceProfile['evidence']) => evaluateScenario({ id: 's', evidence }, calls, entries).status;

  it('is EVALUABLE when it was collected as declared', () => {
    expect(status({ service: 'iam', operation: 'ListRoles', expect: ['ok'] })).toBe('EVALUABLE');
  });

  it('is NOT-EVALUABLE with an undeclared gap', () => {
    expect(status({ service: 'ecr', operation: 'GetDownloadUrlForLayer', expect: ['ok'] })).toBe('NOT-EVALUABLE');
  });

  it('a gap never counts as a denied collection, although its transport is AccessDenied', () => {
    expect(status({ service: 'ecr', operation: 'GetDownloadUrlForLayer', expect: ['access-denied'] })).toBe('NOT-EVALUABLE');
    expect(status({ service: 'iam', operation: 'GetRole', expect: ['access-denied'] })).toBe('EVALUABLE');
    expect(status({ service: 'iam', operation: 'GetRole', expect: ['error'] })).toBe('NOT-EVALUABLE');
  });

  it('a deliberate omission is EVALUABLE when it happened and NOT-EVALUABLE when it did not', () => {
    expect(status({ service: 'ecr', operation: 'GetDownloadUrlForLayer', expect: ['error'] })).toBe('EVALUABLE');
    expect(status({ service: 'iam', operation: 'ListRoles', expect: ['error'] })).toBe('NOT-EVALUABLE');
    expect(status({ service: 'iam', operation: 'ListRoles', expect: ['ok', 'error'] })).toBe('NOT-EVALUABLE');
  });

  it('evidence that was never requested, and an empty profile, show nothing', () => {
    expect(status({ service: 'iam', operation: 'ListUsers', expect: ['ok'] })).toBe('NOT-EVALUABLE');
    expect(status()).toBe('NOT-EVALUABLE');
  });

  it('an unmapped call is NOT-EVALUABLE whatever the profile declares', () => {
    const unmapped = [{ task: 'scan', service: 'iam', operation: 'ListRoles', outcome: 'unmapped', provenance: null, sha256: null }];
    const profile: EvidenceProfile = { id: 's', evidence: [{ service: 'iam', operation: 'ListRoles', expect: ['ok', 'error', 'not-found', 'access-denied'] }] };
    expect(evaluateScenario(profile, unmapped, entries).status).toBe('NOT-EVALUABLE');
    // Beside a declared gap of the same operation it would otherwise pass for one.
    const beside = calls.filter((c) => c.service === 'ecr').flatMap((c) => [c, { ...c, outcome: 'unmapped', provenance: null, sha256: null }]);
    const gap: EvidenceProfile = { id: 's', evidence: [{ service: 'ecr', operation: 'GetDownloadUrlForLayer', expect: ['error'] }] };
    expect(evaluateScenario(gap, beside, entries).status).toBe('NOT-EVALUABLE');
  });
});

describe('the committed protocol', () => {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'tools', 'harness');
  const committed = readProtocol();

  it('pins the files that are mounted, and the committed fixture is valid', () => {
    const fixture = path.join(root, 'fixture', 'replay.v0.1.jsonl');
    expect(committed.files).toEqual(mountedFiles(fixture));
    expect(readFixture(readFileSync(fixture, 'utf8')).problems).toEqual([]);
  });

  it('pins every image of the Compose file by digest', () => {
    const compose = readFileSync(path.join(root, 'compose.yml'), 'utf8');
    const used = [...compose.matchAll(/^\s+image: (\S+)$/gm)].map((match) => match[1]);
    const { recordOnlyImages } = committed as unknown as { recordOnlyImages: Record<string, string> };
    expect(new Set(used)).toEqual(new Set([...Object.values(committed.images), ...Object.values(recordOnlyImages)]));
    for (const image of used) expect(image).toMatch(/^[a-z0-9/-]+@sha256:[0-9a-f]{64}$/);
  });
});
