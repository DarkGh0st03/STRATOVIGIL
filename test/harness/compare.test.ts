// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { comparable, compareRuns } from '../../tools/harness/compare.mjs';
import type { Protocol } from '../../tools/harness/gate.mjs';
import { type Files, PARAMETERS, answer, fixtureText, protocol, runRecord, seal, validRun } from './synthetic-run.js';

interface Node { id: string; labels: string[]; properties: Record<string, unknown> }
interface Edge { id: string; label: string; source: string; target: string }
interface Graph { nodes: Node[]; relationships: Edge[] }

/** A small graph; `run` gives the values that are new in every run. */
function graph(run = 'a'): Graph {
  return {
    nodes: [
      { id: `${run}1`, labels: ['AWSRole', `_Tenant_${run}`, `_Provider_${run}`], properties: { arn: 'arn:role/r', name: 'r' } },
      { id: `${run}2`, labels: ['AWSRole'], properties: { arn: 'arn:role/s' } },
      { id: `${run}3`, labels: ['ProwlerFinding'], properties: { uid: 'f', status: 'FAIL', id: run, scan_id: run, inserted_at: run, updated_at: run, first_seen_at: run } },
    ],
    relationships: [
      { id: `${run}7`, label: 'TRUSTS', source: `${run}1`, target: `${run}2` },
      { id: `${run}8`, label: 'TRUSTS', source: `${run}1`, target: `${run}2` },
      { id: `${run}9`, label: 'HAS', source: `${run}1`, target: `${run}3` },
    ],
  };
}

function rules(): Protocol {
  const base = protocol();
  return { ...base, expected: { ...base.expected, queries: { q1: { nodes: 3, relationships: 3 } }, inventory: { AWSRole: 3 } } };
}

function run(content: Graph = graph(), changes: object = {}): Files {
  const files = validRun();
  files.set('run.json', JSON.stringify({ ...runRecord(), ...changes }));
  files.set('api/query-results.json', JSON.stringify({ q1: answer(content.nodes, content.relationships, PARAMETERS), q2: { status: 404, parameters: {}, result: {} } }));
  files.set('api/inventory.json', JSON.stringify({ AWSRole: answer(graph().nodes, graph().relationships) }));
  return seal(files);
}

const compare = (left: Files, right: Files) => compareRuns(left, right, fixtureText(), rules());

describe('comparison of two runs', () => {
  it('sets aside identifiers and order, which are new in every run', () => {
    const other = graph('b');
    other.nodes.reverse();
    other.relationships.reverse();
    const report = compare(run(), run(other));
    expect(report).toMatchObject({ status: 'IDENTICAL', compared: 4, different: [], obstacles: [] });
    expect(report.digests[0]).toMatch(/^[0-9a-f]{64}$/);
    expect(report.digests[0]).toBe(report.digests[1]);
  });

  it.each<[string, (g: Graph) => void]>([
    ['a property of a node', (g) => { (g.nodes[1] as Node).properties['path'] = '/'; }],
    ['the status of a finding', (g) => { (g.nodes[2] as Node).properties['status'] = 'PASS'; }],
    ['a volatile field on a node that is not a finding', (g) => { (g.nodes[1] as Node).properties['updated_at'] = 'x'; }],
    ['a label', (g) => { (g.nodes[1] as Node).labels.push('AWSPrincipal'); }],
    ['an internal label', (g) => { (g.nodes[1] as Node).labels.push('_Tenant_x'); }],
    ['an internal label of the other kind', (g) => { (g.nodes[0] as Node).labels[1] = '_Provider_b'; }],
    ['another node', (g) => { (g.nodes[1] as Node).properties['arn'] = 'arn:role/t'; }],
    ['the direction of a relationship', (g) => { const e = g.relationships[0] as Edge; [e.source, e.target] = [e.target, e.source]; }],
    ['the type of a relationship', (g) => { (g.relationships[0] as Edge).label = 'ALLOWS'; }],
    ['how often each relationship occurs', (g) => { g.relationships[1] = { ...(g.relationships[2] as Edge), id: 'z' }; }],
  ])('%s makes the runs different', (_name, change) => {
    const other = graph('b');
    change(other);
    const report = compare(run(), run(other));
    expect(report).toMatchObject({ status: 'DIFFERENT', different: ['query-results/q1'], obstacles: [] });
    expect(report.digests[0]).not.toBe(report.digests[1]);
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

  it('the resources of the findings count', () => {
    const other = run();
    other.set('db/findings.txt', 'check|FAIL|b\ncheck|PASS|a\ncheck|PASS|b\n');
    expect(compare(run(), seal(other))).toMatchObject({ status: 'DIFFERENT', different: ['findings'] });
  });
});

describe('runs that cannot be compared', () => {
  const nothing = { status: 'NOT-COMPARABLE', compared: 0, different: [], digests: [null, null] };

  it('an INVALID run, on either side or on both, even with itself', () => {
    const invalid = run();
    invalid.set('calls/1.jsonl', (invalid.get('calls/1.jsonl') ?? '').replace('"answered"', '"unmapped"'));
    seal(invalid);
    expect(compare(invalid, invalid)).toMatchObject({ ...nothing, obstacles: ['run 1 is INVALID: unmapped', 'run 2 is INVALID: unmapped'] });
    expect(compare(run(), invalid)).toMatchObject({ ...nothing, obstacles: ['run 2 is INVALID: unmapped'] });
    expect(compare(invalid, run())).toMatchObject({ ...nothing, obstacles: ['run 1 is INVALID: unmapped'] });
  });

  it('empty folders, and folders with only a part of a run', () => {
    expect(compare(new Map(), new Map())).toMatchObject(nothing);
    const part = (): Files => new Map([...run()].filter(([name]) => name === 'api/query-results.json'));
    expect(compare(part(), part())).toMatchObject(nothing);
    expect(compare(seal(part()), seal(part()))).toMatchObject(nothing);
  });

  it('runs with other inputs', () => {
    expect(compare(run(), run(graph(), { files: { before: { fixture: 'x' } } })).status).toBe('NOT-COMPARABLE');
  });

  it('runs of different UTC days', () => {
    const nextDay = run(graph(), { finishedAt: '2026-01-03T00:00:01.000Z' });
    expect(compare(run(), nextDay)).toMatchObject({ ...nothing, obstacles: ['the runs span several UTC days: 2026-01-02, 2026-01-03'] });
    expect(compare(nextDay, nextDay).status).toBe('NOT-COMPARABLE');
  });

  it('runs without a readable date', () => {
    for (const startedAt of [undefined, null, '', 'today', '2026-01-02', 1767348000000]) {
      const undated = run(graph(), { startedAt, finishedAt: startedAt });
      expect(compare(undated, undated), String(startedAt)).toMatchObject({ ...nothing, obstacles: ['a run has no readable start or end'] });
    }
  });
});
