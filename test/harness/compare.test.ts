// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { comparable, compareRuns } from '../../tools/harness/compare.mjs';
import { type Files, runRecord, validRun } from './synthetic-run.js';

interface Node { id: string; labels: string[]; properties: Record<string, unknown> }
interface Edge { id: string; label: string; source: string; target: string }

/** A small graph; `run` gives the values that are new in every run. */
function graph(run = 'a'): { nodes: Node[]; relationships: Edge[] } {
  return {
    nodes: [
      { id: `${run}1`, labels: ['AWSRole', `_Tenant_${run}`, `_Provider_${run}`], properties: { arn: 'arn:role/r', name: 'r' } },
      { id: `${run}2`, labels: ['AWSRole'], properties: { arn: 'arn:role/s' } },
      { id: `${run}3`, labels: ['ProwlerFinding'], properties: { uid: 'f', status: 'FAIL', id: run, scan_id: run, inserted_at: run, updated_at: run, first_seen_at: run } },
    ],
    relationships: [
      { id: `${run}8`, label: 'TRUSTS', source: `${run}1`, target: `${run}2` },
      { id: `${run}9`, label: 'HAS', source: `${run}1`, target: `${run}3` },
    ],
  };
}

function run(answer: unknown = graph(), changes: object = {}): Files {
  const files = validRun();
  files.set('run.json', JSON.stringify({ ...runRecord(), ...changes }));
  files.set('api/query-results.json', JSON.stringify({ q1: { status: 200, result: answer } }));
  files.set('api/inventory.json', JSON.stringify({ roles: { result: graph() } }));
  return files;
}

const compare = (answer: unknown): string[] => compareRuns(run(), run(answer)).different;

describe('comparison of two runs', () => {
  it('sets aside identifiers and order, which are new in every run', () => {
    const other = graph('b');
    other.nodes.reverse();
    other.relationships.reverse();
    const report = compareRuns(run(), run(other));
    expect(report).toMatchObject({ status: 'IDENTICAL', compared: 3, different: [], obstacles: [] });
    expect(report.digests[0]).toBe(report.digests[1]);
  });

  it.each<[string, (g: ReturnType<typeof graph>) => void]>([
    ['a property of a node', (g) => { (g.nodes[1] as Node).properties['path'] = '/'; }],
    ['the status of a finding', (g) => { (g.nodes[2] as Node).properties['status'] = 'PASS'; }],
    ['a volatile field on a node that is not a finding', (g) => { (g.nodes[1] as Node).properties['updated_at'] = 'x'; }],
    ['a label', (g) => { (g.nodes[1] as Node).labels.push('AWSPrincipal'); }],
    ['an internal label', (g) => { (g.nodes[1] as Node).labels.push('_Tenant_x'); }],
    ['an internal label of the other kind', (g) => { (g.nodes[0] as Node).labels[1] = '_Provider_b'; }],
    ['a node', (g) => { g.nodes.push({ id: 'z', labels: ['S3Bucket'], properties: { arn: 'arn:b' } }); }],
    ['the direction of a relationship', (g) => { const e = g.relationships[0] as Edge; [e.source, e.target] = [e.target, e.source]; }],
    ['the type of a relationship', (g) => { (g.relationships[0] as Edge).label = 'ALLOWS'; }],
    ['a repeated relationship', (g) => { g.relationships.push({ ...(g.relationships[0] as Edge), id: 'z' }); }],
    ['a removed relationship', (g) => { g.relationships.pop(); }],
  ])('%s makes the runs different', (_name, change) => {
    const other = graph('b');
    change(other);
    expect(compare(other)).toEqual(['query-results/q1']);
  });

  it('a graph where two nodes would have the same name is refused, not merged', () => {
    const other = graph();
    (other.nodes[1] as Node).properties['arn'] = 'arn:role/r';
    expect(() => comparable(other)).toThrow('two nodes are called arn:role/r');
  });

  it('a relationship that points outside the graph is refused', () => {
    const other = graph();
    (other.relationships[0] as Edge).target = 'nowhere';
    expect(() => comparable(other)).toThrow('outside the graph');
  });

  it('findings and missing results count', () => {
    const findings = run();
    findings.set('db/findings.txt', 'check|FAIL|uid\n');
    expect(compareRuns(run(), findings).different).toEqual(['findings']);
    const missing = run();
    missing.set('api/query-results.json', '{}');
    expect(compareRuns(run(), missing)).toMatchObject({ status: 'DIFFERENT', different: ['query-results/q1'] });
  });

  it('runs of different UTC days or with different inputs cannot be compared', () => {
    const nextDay = run(graph(), { finishedAt: '2026-01-03T00:00:01.000Z' });
    expect(compareRuns(run(), nextDay)).toMatchObject({ status: 'NOT-COMPARABLE', different: [] });
    expect(compareRuns(nextDay, nextDay).status).toBe('NOT-COMPARABLE');
    expect(compareRuns(run(), run(graph(), { files: { before: { fixture: 'x' } } })).status).toBe('NOT-COMPARABLE');
  });
});
