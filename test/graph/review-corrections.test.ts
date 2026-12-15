// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Regression tests for the M1 review corrections in the graph and the
 * candidate records: scoped references, identity existence (M1-R1, M1-R3).
 */
import { describe, expect, it } from 'vitest';
import { buildGraph, validateCandidates } from '../../src/graph/index.js';
import { CandidateRecords, GraphModel } from '../../src/domain/index.js';
import { A1, A2, T0, aliasOf, config, obs, role, roleSubject, snapshotOf, toJson } from '../evidence/helpers.js';

const SNAP_REF = { kind: 'canonical' as const, sha256: 'd'.repeat(64), size: 1 };
const RAW_REF = { kind: 'raw' as const, sha256: 'e'.repeat(64), size: 1 };
const BUCKET = 'arn:aws:s3:::data-bucket';
const OLD = 'AROAOLDOLDOLDOLDOLD1';
const NEW = 'AROANEWNEWNEWNEWNEW1';

const roleObs = (name: string, uniqueId: string, at: string = T0): Record<string, unknown> =>
  obs({ subject: roleSubject(name), at, content: { uniqueId, name, path: '/' } });
const absent = (name: string, at: string): Record<string, unknown> => obs({ subject: roleSubject(name), outcome: 'not-found', code: 'NoSuchEntity', at });

/** start: current; recreated: recreated (current NEW); stale: stale only; gone: evidenced absent. */
const observations = [
  roleObs('start', 'AROAEXAMPLEEXAMPLE01'),
  roleObs('recreated', OLD, '2026-11-25T00:00:00Z'),
  absent('recreated', '2026-11-27T00:00:00Z'),
  roleObs('recreated', NEW, '2026-11-29T00:00:00Z'),
  roleObs('stale', 'AROAEXAMPLEEXAMPLE03', '2026-10-01T00:00:00Z'),
  roleObs('gone', 'AROAEXAMPLEEXAMPLE04', '2026-11-26T00:00:00Z'),
  absent('gone', '2026-11-28T00:00:00Z'),
  obs({ service: 'sts', subject: { kind: 'session', sessionArn: `arn:aws:sts::${A1}:assumed-role/recreated/s1` }, content: { roleArn: role('recreated'), sessionName: 's1' } }),
];

describe('graph (M1-R1, M1-R3)', () => {
  const snapshot = snapshotOf(observations);
  const graph = buildGraph(snapshot, SNAP_REF);

  it('is schema-valid and carries the existence of every identity node', () => {
    expect(GraphModel.safeParse(graph).success).toBe(true);
    const existence = Object.fromEntries(graph.nodes.filter((n) => n.nodeType === 'role').map((n) => [n.nodeId.split('#')[1] ?? '', n.existence]));
    expect(existence).toMatchObject({ AROAEXAMPLEEXAMPLE01: 'current', [OLD]: 'superseded', [NEW]: 'current', AROAEXAMPLEEXAMPLE03: 'unknown', AROAEXAMPLEEXAMPLE04: 'evidenced-absent' });
    expect(graph.nodes.filter((n) => n.nodeType === 'unresolved-reference').every((n) => n.existence === null)).toBe(true);
  });

  it('resolves references through scoped keys to the identified incarnation, never by first match', () => {
    const session = graph.edges.find((e) => e.edgeType === 'SESSION_OF');
    expect(session?.to).toContain(NEW);
    // Accounts are referenced by the scoped account key; none was observed, so the reference is explicit.
    expect(graph.nodes.some((n) => n.nodeId === `unresolved:${aliasOf('account', A1)}`)).toBe(true);
  });
});

describe('candidates (M1-R1, M1-R3)', () => {
  const scoped = config({ scope: { partition: 'aws', accountIds: [A1], regions: ['us-east-1'], evidenceClasses: [] } });
  const snapshot = snapshotOf(observations, {}, scoped);

  function candidate(foothold: Record<string, unknown>, overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      candidateId: 'c1',
      initialState: { foothold, capabilities: [], abstractState: [] },
      goal: { kind: 'action-on-resource', action: 's3:GetObject', resource: { kind: 'resource', arn: BUCKET } },
      transitions: [{ step: 1, family: 's3-get-object', actor: foothold, target: { kind: 'resource', arn: BUCKET }, parameters: [] }],
      controlledParameters: [],
      assumptions: [],
      domain: { accountIds: [A1], regions: [], services: ['s3'] },
      bounds: { maxSteps: 2, maxBranches: 2, maxEvaluations: 2 },
      ...overrides,
    };
  }

  function record(c: Record<string, unknown>): CandidateRecords['records'][number] | undefined {
    const result = validateCandidates(toJson({ schema: 'stratovigil.candidate-set/v0.1', origin: 'synthetic', producer: 'test', candidates: [c] }), snapshot, SNAP_REF, RAW_REF);
    if (!result.ok) throw new Error(JSON.stringify(result.issues));
    expect(CandidateRecords.safeParse(result.value.records).success).toBe(true);
    return result.value.records.records[0];
  }

  const principal = (name: string, account = A1): Record<string, unknown> => ({ kind: 'principal', arn: role(name, account) });

  it('records the identified incarnation and its existence; a current reference has no existence blocker', () => {
    const r = record(candidate(principal('recreated')));
    expect(r?.references[0]).toMatchObject({ alias: aliasOf('principal', role('recreated')), resolution: 'recreated', existence: 'current' });
    expect(r?.references[0]?.identity).toContain(NEW);
    expect(r?.blockers).not.toContain('reference-not-current');
  });

  it.each([
    ['stale', 'unknown'],
    ['gone', 'evidenced-absent'],
  ])('a reference to a %s identity is kept with its existence (%s) and blocked as not current', (name, existence) => {
    const r = record(candidate(principal(name)));
    expect(r?.structure).toBe('well-formed');
    expect(r?.references[0]).toMatchObject({ existence });
    expect(r?.blockers).toContain('reference-not-current');
  });

  it.each([
    ['an account outside the snapshot scope', candidate(principal('x', A2), { domain: { accountIds: [A1, A2], regions: [], services: ['s3'] } }), 'outside-scope'],
    ['a domain account outside the snapshot scope', candidate(principal('start'), { domain: { accountIds: [A1, A2], regions: [], services: ['s3'] } }), 'outside-scope'],
    ['a domain region outside the snapshot scope', candidate(principal('start'), { domain: { accountIds: [A1], regions: ['eu-west-1'], services: ['s3'] } }), 'outside-scope'],
    ['another partition', candidate({ kind: 'principal', arn: `arn:aws-cn:iam::${A1}:role/start` }), 'outside-scope'],
    ['a principal reference that is not an IAM role or user', candidate({ kind: 'principal', arn: BUCKET }), 'reference-kind'],
    ['a managed-policy reference that is not an IAM policy', candidate(principal('start'), { goal: { kind: 'action-on-resource', action: 's3:GetObject', resource: { kind: 'managed-policy', arn: role('start') } } }), 'reference-kind'],
  ])('rejects %s as INPUT_ERROR', (_name, c, code) => {
    const r = record(c);
    expect(r).toMatchObject({ structure: 'input-error', outcome: 'INPUT_ERROR' });
    expect(r?.issues.map((i) => i.code)).toContain(code);
  });
});
