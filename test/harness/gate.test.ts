// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { readFixture } from '../../tools/harness/fixture.mjs';
import { type EvidenceProfile, evaluateRun, evaluateScenario, readProtocol, syncFailureCause } from '../../tools/harness/gate.mjs';
import { mountedFiles } from '../../tools/harness/run.mjs';
import { ENTRIES, FAILURE, type Files, type Json, NODES, PARAMETERS, answer, call, fixtureText, protocol, runRecord, seal, stored, validRun } from './synthetic-run.js';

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
      schema: 'stratovigil.harness-gate/v0.2',
      status: 'VALID',
      reasons: [],
      calls: { scan: 4, paths: 2 },
      provenance: { override: 1, recorded: 4, 'emulator-gap': 1 },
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
    // The total is right: one call is missing and another is repeated.
    expect(codes(changed('calls/1.jsonl', (t) => t.replace(call('scan', ENTRIES.denied), call('scan', ENTRIES.roles))))).toEqual(['call-count']);
    // Nor may the call of one task stand in for the same call of another.
    expect(codes(changed('calls/1.jsonl', (t) => t.replace(call('scan', ENTRIES.roles), call('paths', ENTRIES.roles))))).toEqual(['call-count']);
    expect(codes(changed('calls/1.jsonl', (t) => t.replace('"scan"', 'null')))).toEqual(['call-count']);
  });

  it('an error of the hook makes the run INVALID', () => {
    expect(codes(changed('calls/1.jsonl', (t) => `${t}{"outcome":"hook-error","detail":"x"}\n`))).toEqual(['hook-error']);
  });

  it('an answer must be in the fixture, with the same provenance', () => {
    expect(codes(changed('calls/1.jsonl', (t) => t.replace(ENTRIES.roles.sha256, 'f'.repeat(64))))).toEqual(['call-log']);
    expect(codes(changed('calls/1.jsonl', (t) => t.replace('"provenance":"recorded"', '"provenance":"override"')))).toEqual(['call-log']);
    expect(codes(changed('calls/1.jsonl', (t) => t.replace('"operation":"ListRoles"', '"operation":"ListUsers"')))).toEqual(['call-log', 'call-count']);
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
    const fixture = fixtureText([ENTRIES.instances, ENTRIES.regions, ENTRIES.roles, ENTRIES.denied, ENTRIES.absent, denial]);
    const rules = protocol(fixture);
    const files = changed('calls/2.jsonl', () => call('paths', ENTRIES.regions) + call('paths', denial));
    files.set('run.json', JSON.stringify({ ...runRecord(), files: { before: rules.files, after: rules.files } }));
    expect(evaluateRun(seal(files), fixture, rules).reasons).toEqual([
      { code: 'sync', detail: 'provenance behind ecr:image_layers: ["recorded"], expected ["emulator-gap"]' },
    ]);
  });

  it('every answer behind the declared failure counts, not only the first', () => {
    const denial = stored('recorded', 'ecr', 'GetDownloadUrlForLayer', 403, { Error: { Code: 'AccessDenied', Message: 'no' } }, { layer: 2 });
    const fixture = fixtureText([...Object.values(ENTRIES), denial]);
    const rules = protocol(fixture);
    rules.expected = { ...rules.expected, calls: { ...rules.expected.calls, paths: { 'ec2:DescribeRegions': 1, 'ecr:GetDownloadUrlForLayer': 2 } } };
    const files = changed('calls/2.jsonl', (t) => t + call('paths', denial));
    files.set('run.json', JSON.stringify({ ...runRecord(), files: { before: rules.files, after: rules.files } }));
    expect(codes(seal(files), fixture, rules)).toEqual(['sync']);
  });

  it('reads the cause from the last line only', () => {
    expect(syncFailureCause(FAILURE)).toEqual({ exception: 'botocore.exceptions.ClientError', code: 'AccessDenied', operation: 'GetDownloadUrlForLayer' });
    expect(syncFailureCause(`${FAILURE}During handling of the above exception\nValueError: x`)).toBeNull();
  });

  it('completed is necessary: every other state is INVALID', () => {
    for (const [field, value] of [['state', 'failed'], ['progress', 99], ['graph_data_ready', false]] as const) {
      expect(codes(graph((row) => { row[field] = value; }))).toEqual(['scan']);
    }
    const twice = changed('db/attack-paths-scans.json', (text) => JSON.stringify([...(JSON.parse(text) as Json[]), { state: 'completed', progress: 100, graph_data_ready: true }]));
    expect(codes(twice)).toEqual(['scan']);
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

describe('results', () => {
  const results = (edit: (answers: Record<string, Json>) => void): Files =>
    changed('api/query-results.json', (text) => {
      const answers = JSON.parse(text) as Record<string, Json>;
      edit(answers);
      return JSON.stringify(answers);
    });
  const attributes = (value: Json | undefined): Json =>
    ((value?.['result'] as Json)['data'] as Json)['attributes'] as Json;

  it.each<[string, (answers: Record<string, Json>) => void]>([
    ['no query has a result', (a) => { a['q1'] = { status: 404, parameters: PARAMETERS, result: {} }; }],
    ['200 without a body', (a) => { a['q1'] = { status: 200, parameters: PARAMETERS }; }],
    ['200 without a graph', (a) => { a['q1'] = { status: 200, parameters: PARAMETERS, result: { data: null } }; }],
    ['a result where none is expected', (a) => { a['q2'] = answer([], [], {}); }],
    ['an error', (a) => { a['q2'] = { status: 400, parameters: {}, result: {} }; }],
    ['an error with the expected graph', (a) => { (a['q1'] as Json)['status'] = 500; }],
    ['a truncated result', (a) => { attributes(a['q1'])['truncated'] = true; }],
    ['a result that does not say whether it is truncated', (a) => { delete attributes(a['q1'])['truncated']; }],
    ['more nodes than were returned', (a) => { attributes(a['q1'])['total_nodes'] = 3; }],
    ['fewer nodes', (a) => { a['q1'] = answer(NODES.slice(1), [{}], PARAMETERS); }],
    ['fewer relationships', (a) => { a['q1'] = answer(NODES, [], PARAMETERS); }],
    ['the second address of the fixture', (a) => { (a['q1'] as Json)['parameters'] = { ...PARAMETERS, ip: '192.0.2.7' }; }],
    ['no address found', (a) => { (a['q1'] as Json)['parameters'] = { ...PARAMETERS, ip: '0.0.0.0' }; }],
    ['another tag', (a) => { (a['q1'] as Json)['parameters'] = { ...PARAMETERS, tag_key: 'x' }; }],
    ['a missing parameter', (a) => { (a['q1'] as Json)['parameters'] = { ip: PARAMETERS.ip }; }],
    ['a parameter the query does not define', (a) => { (a['q2'] as Json)['parameters'] = PARAMETERS; }],
  ])('%s is INVALID', (_name, edit) => {
    expect(codes(results(edit))).toEqual(['results']);
  });

  it.each<[string, unknown]>([
    ['empty', {}],
    ['without a result', { AWSRole: { status: 404, result: {} } }],
    ['with fewer nodes', { AWSRole: answer(NODES.slice(1)) }],
    ['with another kind', { AWSRole: answer(NODES), S3Bucket: answer([]) }],
  ])('an inventory %s is INVALID', (_name, inventory) => {
    expect(codes(changed('api/inventory.json', () => JSON.stringify(inventory)))).toEqual(['results']);
  });

  it('the number of findings of each check and status counts', () => {
    expect(codes(changed('db/findings.txt', () => 'check|PASS|a\n'))).toEqual(['results']);
    expect(codes(changed('db/findings.txt', (t) => t.replace('FAIL', 'PASS')))).toEqual(['results']);
    expect(codes(changed('db/findings.txt', (t) => t.replace('check|FAIL', 'other|FAIL')))).toEqual(['results']);
    expect(codes(changed('db/findings.txt', (t) => `${t}check|PASS|c\n`))).toEqual(['results']);
    expect(codes(changed('db/findings.txt', (t) => `${t}other|PASS|a\n`))).toEqual(['results']);
    expect(evaluateRun(changed('db/findings.txt', () => ''), fixtureText(), protocol()).reasons).toContainEqual({ code: 'incomplete', detail: 'db/findings.txt is missing or empty' });
  });

  it('an expected result of a query that no longer exists is missed', () => {
    const rules = protocol();
    rules.expected = { ...rules.expected, queries: { ...rules.expected.queries, q9: { nodes: 1, relationships: 0 } } };
    expect(codes(validRun(), fixtureText(), rules)).toEqual(['results']);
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
    expect(codes(changed('api/queries.json', (t) => t.replace('"q1"', '"q3"')))).toEqual(['protocol', 'incomplete', 'results']);
    expect(codes(changed('api/query-results.json', (t) => t.replace(/,"q2".*$/, '}')))).toEqual(['incomplete']);
    expect(codes(changed('api/query-results.json', (t) => t.replace('{"q1"', '{"q0":{"status":404},"q1"')))).toEqual(['incomplete']);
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

  it('the rules hold for every container', () => {
    const socket = { type: 'bind', target: '/etc', writable: false };
    for (const name of Object.keys(protocol().images)) {
      const own = name === 'api' || name === 'worker' ? mounts : [];
      expect(codes(withRunField(['containers', name, 'mounts'], [...own, socket])), name).toEqual(['container']);
    }
    for (const name of ['api', 'worker']) expect(codes(withRunField(['containers', name, 'mounts'], mounts.slice(1))), name).toEqual(['container']);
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
    // One character near the end of a digest.
    const sums = validRun();
    sums.set('SHA256SUMS', (sums.get('SHA256SUMS') ?? '').replace(/([0-9a-f])( {2}api\/inventory)/, (_all, digit: string, rest: string) => (digit === '0' ? '1' : '0') + rest));
    expect(codes(sums)).toEqual(['incomplete']);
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
  type Evidence = EvidenceProfile['evidence'][number];
  const evaluate = (files: Files, ...evidence: Evidence[]) => evaluateScenario({ id: 's', evidence }, files, fixtureText(), protocol());
  const status = (...evidence: Evidence[]) => evaluate(validRun(), ...evidence).status;
  const roles: Evidence = { task: 'scan', service: 'iam', operation: 'ListRoles', expect: ['ok'] };
  const denied: Evidence = { task: 'scan', service: 'iam', operation: 'GetRole', expect: ['access-denied'] };
  const layers: Evidence = { task: 'paths', service: 'ecr', operation: 'GetDownloadUrlForLayer', expect: ['error'] };

  it('is EVALUABLE when it was collected as declared, and names what was collected', () => {
    expect(evaluate(validRun(), roles, layers)).toEqual({
      id: 's', status: 'EVALUABLE', reasons: [],
      evidence: [
        { task: 'scan', service: 'iam', operation: 'ListRoles', states: ['ok'], provenance: ['recorded'] },
        { task: 'paths', service: 'ecr', operation: 'GetDownloadUrlForLayer', states: ['error'], provenance: ['emulator-gap'] },
      ],
    });
  });

  it('says when the evidence was written by hand', () => {
    const { roles: entry } = ENTRIES;
    const written = { ...entry, provenance: 'hand-authored', rationale: 'because' };
    const fixture = fixtureText(Object.values(ENTRIES).map((e) => (e === entry ? written : e)));
    const rules = protocol(fixture);
    const files = changed('calls/1.jsonl', (t) => t.replace(call('scan', entry), call('scan', written)));
    files.set('run.json', JSON.stringify({ ...runRecord(), files: { before: rules.files, after: rules.files } }));
    expect(evaluateScenario({ id: 's', evidence: [roles] }, seal(files), fixture, rules)).toMatchObject({ status: 'EVALUABLE', evidence: [{ provenance: ['hand-authored'] }] });
  });

  it('what one task collected is not evidence of another', () => {
    expect(status({ ...roles, task: 'paths' })).toBe('NOT-EVALUABLE');
    expect(status({ ...layers, task: 'scan' })).toBe('NOT-EVALUABLE');
  });

  it('a gap is neither an answer nor a denied collection, although its transport is AccessDenied', () => {
    expect(status({ ...layers, expect: ['ok'] })).toBe('NOT-EVALUABLE');
    expect(status({ ...layers, expect: ['access-denied'] })).toBe('NOT-EVALUABLE');
    expect(status(denied)).toBe('EVALUABLE');
    expect(status({ ...denied, expect: ['error'] })).toBe('NOT-EVALUABLE');
  });

  it('every declared state must occur, and no other', () => {
    expect(status({ ...roles, expect: ['error'] })).toBe('NOT-EVALUABLE');
    expect(status({ ...roles, expect: ['ok', 'error'] })).toBe('NOT-EVALUABLE');
    expect(status({ ...layers, expect: ['ok', 'error'] })).toBe('NOT-EVALUABLE');
    expect(status({ ...roles, expect: [] })).toBe('NOT-EVALUABLE');
  });

  it('one refused page among good ones is a state too', () => {
    const refused = stored('recorded', 'iam', 'ListRoles', 403, { Error: { Code: 'AccessDenied', Message: 'no' } }, { Marker: '2' });
    const fixture = fixtureText([...Object.values(ENTRIES), refused]);
    const rules = protocol(fixture);
    rules.expected = { ...rules.expected, calls: { ...rules.expected.calls, scan: { ...rules.expected.calls['scan'], 'iam:ListRoles': 2 } } };
    const files = changed('calls/1.jsonl', (t) => t + call('scan', refused));
    files.set('run.json', JSON.stringify({ ...runRecord(), files: { before: rules.files, after: rules.files } }));
    seal(files);
    const evaluated = (...expected: Evidence['expect']) => evaluateScenario({ id: 's', evidence: [{ ...roles, expect: expected }] }, files, fixture, rules);
    expect(evaluated('ok')).toMatchObject({ status: 'NOT-EVALUABLE', reasons: ['scan: iam:ListRoles: access-denied, declared ok'] });
    expect(evaluated('ok', 'access-denied').status).toBe('EVALUABLE');
  });

  it('evidence that was never requested, and an empty profile, show nothing', () => {
    expect(evaluate(validRun(), { ...roles, operation: 'ListUsers' }).reasons).toContain('scan: iam:ListUsers was never requested');
    expect(status()).toBe('NOT-EVALUABLE');
  });

  it('an INVALID run has no evaluable scenario, whatever was collected', () => {
    const files = changed('db/scans.json', () => '[{"state":"failed"}]');
    expect(evaluate(files, roles)).toMatchObject({ status: 'NOT-EVALUABLE', reasons: ['the run is INVALID'] });
    const unmapped = changed('calls/2.jsonl', (t) => t.replace('"answered"', '"unmapped"').replace(/"provenance":"[^"]*","sha256":"[^"]*"/, '"key":"k"'));
    expect(evaluate(unmapped, { task: 'paths', service: 'ec2', operation: 'DescribeRegions', expect: ['ok'] }).status).toBe('NOT-EVALUABLE');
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
