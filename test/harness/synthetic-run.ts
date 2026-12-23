// SPDX-License-Identifier: AGPL-3.0-or-later
/** A small valid run, its fixture and its protocol, for tests that alter one thing at a time. */
import { FIXTURE_SCHEMA } from '../../tools/harness/fixture.mjs';
import { type Protocol, RUN_SCHEMA } from '../../tools/harness/gate.mjs';
import { sha256, stableJson } from '../../tools/harness/lib.mjs';

export type Files = Map<string, string>;
export interface Stored {
  provenance: string;
  service: string;
  operation: string;
  key: string | null;
  sourceRun: string;
  rationale?: string;
  sha256: string;
  body: string;
}

const PLUGIN = 'a'.repeat(64);

export function stored(provenance: string, service: string, operation: string, status = 200, response: object = {}, parameters: object = {}): Stored {
  const gap = {
    Error: { Code: 'AccessDenied', Message: `StratovigilEmulatorGap: ${service}:${operation} not served by the emulator (HTTP 500)` },
    ResponseMetadata: { HTTPStatusCode: 403, RequestId: 'sv-emulator-gap' },
  };
  const body = JSON.stringify(provenance === 'emulator-gap' ? { response: gap, status: 403 } : { response, status });
  const key = provenance === 'override' ? null : JSON.stringify([service, 'us-east-1', operation, parameters]);
  return { provenance, service, operation, key, sourceRun: 'test', sha256: sha256(body), body };
}

export const ENTRIES = {
  regions: stored('override', 'ec2', 'DescribeRegions', 200, { Regions: [] }),
  roles: stored('recorded', 'iam', 'ListRoles', 200, { Roles: [] }),
  denied: stored('recorded', 'iam', 'GetRole', 403, { Error: { Code: 'AccessDenied', Message: 'no' } }),
  absent: stored('recorded', 's3', 'GetBucketPolicy', 404, { Error: { Code: 'NoSuchBucketPolicy', Message: 'none' } }),
  gap: stored('emulator-gap', 'ecr', 'GetDownloadUrlForLayer'),
};

export const fixtureText = (entries: readonly object[] = Object.values(ENTRIES)): string =>
  `${[{ schema: FIXTURE_SCHEMA }, ...entries].map((line) => JSON.stringify(line)).join('\n')}\n`;

export const call = (task: string | null, entry: Stored, changes: object = {}): string =>
  `${JSON.stringify({
    task, pid: 1, outcome: 'answered', client: 'sync', region: 'us-east-1',
    service: entry.service, operation: entry.operation, provenance: entry.provenance, sha256: entry.sha256, ...changes,
  })}\n`;

export const FAILURE = [
  '2026-01-02 03:04:05+00:00 - Exception for AWS sync function: ecr:image_layers',
  'Traceback (most recent call last):',
  'botocore.exceptions.ClientError: An error occurred (AccessDenied) when calling the GetDownloadUrlForLayer operation: StratovigilEmulatorGap: x',
  '',
].join('\n');

const QUERIES = [{ id: 'q1' }, { id: 'q2' }];

export const protocol = (fixture = fixtureText()): Protocol => ({
  images: { api: 'api@sha256:1', worker: 'api@sha256:1', permissions: 'box@sha256:2' },
  apoc: { sha256: PLUGIN, path: '', loadedPath: '', sourceImage: '' },
  versions: { prowler: '1', botocore: '2' },
  files: { 'compose.yml': 'c', overrides: 'o', fixture: sha256(fixture) },
  queries: { count: 2, sha256: sha256(stableJson(QUERIES)) },
  calls: { scan: 4, paths: 2 },
  tasks: ['scan', 'paths'],
  failedSyncs: {
    'ecr:image_layers': { exception: 'botocore.exceptions.ClientError', code: 'AccessDenied', operation: 'GetDownloadUrlForLayer', provenance: 'emulator-gap' },
  },
  isolation: { reachable: ['tcp:postgres:5432'], unreachable: ['dns:sts.amazonaws.com', 'host'] },
});

const container = (name: string): object => ({
  ports: [], networks: [name === 'permissions' ? 'none' : 'isolated'], privileged: false, restarts: 0, oomKilled: false,
  state: name === 'permissions' ? 'exited:0' : 'running',
  environment: ['PATH', 'SV_MODE', 'AWS_MAX_ATTEMPTS'],
  mounts: name === 'permissions'
    ? [{ type: 'volume', target: '/data', writable: true }]
    : [
        { type: 'bind', target: '/sv/container', writable: false },
        { type: 'bind', target: '/sv/fixture.jsonl', writable: false },
        { type: 'bind', target: '/sv/overrides.jsonl', writable: false },
        { type: 'volume', target: '/sv/data', writable: true },
      ],
});

export type Json = Record<string, unknown>;

export function runRecord(): Json {
  const p = protocol();
  const probe = { 'tcp:postgres:5432': true, 'dns:sts.amazonaws.com': false, host: false };
  return {
    schema: RUN_SCHEMA, mode: 'replay', startedAt: '2026-01-02T10:00:00.000Z', finishedAt: '2026-01-02T10:10:00.000Z',
    images: p.images, versions: p.versions, files: { before: p.files, after: p.files },
    apoc: { before: PLUGIN, loaded: PLUGIN, after: PLUGIN },
    isolation: { before: probe, after: probe, hostListenerAlive: true },
    network: { internal: true, ipv6: false, gatewayMode: 'isolated' },
    containers: Object.fromEntries(Object.keys(p.images).map((name) => [name, container(name)])),
  };
}

/** Writes SHA256SUMS for the current content, as the end of a run does. */
export function seal(files: Files): Files {
  files.delete('SHA256SUMS');
  files.set('SHA256SUMS', [...files].map(([name, content]) => `${sha256(content)}  ${name}\n`).join(''));
  return files;
}

export function validRun(): Files {
  const { regions, roles, denied, absent, gap } = ENTRIES;
  return seal(new Map([
    ['run.json', JSON.stringify(runRecord())],
    ['calls/1.jsonl', call('scan', regions) + call('scan', roles) + call('scan', denied) + call('scan', absent)],
    ['calls/2.jsonl', call('paths', regions) + call('paths', gap, { client: 'async' })],
    ['db/tasks.json', JSON.stringify([{ name: 'paths', status: 'SUCCESS' }, { name: 'scan', status: 'SUCCESS' }])],
    ['db/scans.json', JSON.stringify([{ state: 'completed' }])],
    ['db/attack-paths-scans.json', JSON.stringify([{ state: 'completed', progress: 100, graph_data_ready: true, ingestion_exceptions: { 'ecr:image_layers': FAILURE } }])],
    ['db/findings.txt', 'check|PASS|uid\n'],
    ['api/queries.json', JSON.stringify({ data: QUERIES })],
    ['api/query-results.json', JSON.stringify({ q1: { status: 200, result: { data: null } }, q2: { status: 404, result: {} } })],
    ['api/inventory.json', '{}'],
  ]));
}
