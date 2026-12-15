// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * CandidatePath structural validation (M1c; FR36, AC15 input part).
 */
import { describe, expect, it } from 'vitest';
import { validateCandidates } from '../../src/graph/index.js';
import { CandidateRecords } from '../../src/domain/index.js';
import { A1, A2, obs, role, roleSubject, snapshotOf, toJson } from '../evidence/helpers.js';

const SNAP_REF = { kind: 'canonical' as const, sha256: 'd'.repeat(64), size: 1 };
const RAW_REF = { kind: 'raw' as const, sha256: 'e'.repeat(64), size: 1 };
const BUCKET = 'arn:aws:s3:::data-bucket';

const snapshot = snapshotOf([
  obs({ subject: roleSubject('start'), content: { uniqueId: 'AROAEXAMPLEEXAMPLE01', name: 'start', path: '/' } }),
  obs({ subject: roleSubject('target'), content: { uniqueId: 'AROAEXAMPLEEXAMPLE02', name: 'target', path: '/' } }),
]);

function candidate(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    candidateId: 'c1',
    initialState: { foothold: { kind: 'principal', arn: role('start') }, capabilities: ['sts:AssumeRole'], abstractState: [] },
    goal: { kind: 'action-on-resource', action: 's3:GetObject', resource: { kind: 'resource', arn: BUCKET } },
    transitions: [
      { step: 1, family: 'assume-role', actor: { kind: 'principal', arn: role('start') }, target: { kind: 'principal', arn: role('target') }, parameters: [] },
      { step: 2, family: 's3-get-object', actor: { kind: 'principal', arn: role('target') }, target: { kind: 'resource', arn: BUCKET }, parameters: [{ name: 'key', value: 'x' }] },
    ],
    controlledParameters: [],
    assumptions: [{ assumptionId: 'a1', statement: 'synthetic' }],
    domain: { accountIds: [A1], regions: [], services: ['s3', 'sts'] },
    bounds: { maxSteps: 4, maxBranches: 16, maxEvaluations: 100 },
    ...overrides,
  };
}

function run(candidates: unknown[]): CandidateRecords {
  const result = validateCandidates(
    toJson({ schema: 'stratovigil.candidate-set/v0.1', origin: 'synthetic', producer: 'test', candidates }),
    snapshot,
    SNAP_REF,
    RAW_REF,
  );
  if (!result.ok) throw new Error(JSON.stringify(result.issues));
  expect(CandidateRecords.safeParse(result.value.records).success).toBe(true);
  return result.value.records;
}

describe('candidate structure', () => {
  it('retains a well-formed candidate as UNKNOWN with not-evaluated FR37 transitions', () => {
    const [record] = run([candidate()]).records;
    expect(record).toMatchObject({ structure: 'well-formed', outcome: 'UNKNOWN' });
    expect(record?.transitions.map((t) => t.status)).toEqual(['not-evaluated', 'not-evaluated']);
    expect(record?.blockers).toContain('semantic-validation-not-implemented-in-m1');
    expect(record?.canonical?.kind).toBe('canonical');
  });

  it('retains a well-formed candidate with an unsupported family as UNKNOWN, not as an error', () => {
    const c = candidate();
    const transitions = c['transitions'] as Record<string, unknown>[];
    const [record] = run([{ ...c, transitions: [{ ...transitions[0], family: 'lambda-invoke' }, transitions[1]] }]).records;
    expect(record).toMatchObject({ structure: 'well-formed', outcome: 'UNKNOWN' });
    expect(record?.transitions[0]).toMatchObject({ status: 'unsupported', blocker: 'family-not-in-fr37-catalog' });
    expect(record?.blockers).toContain('unsupported-transition');
  });

  it('reports a well-formed but unresolved reference as a blocker, not an input error', () => {
    const [record] = run([candidate({ initialState: { foothold: { kind: 'principal', arn: role('unknown-role') }, capabilities: [], abstractState: [] } })]).records;
    expect(record?.structure).toBe('well-formed');
    expect(record?.references.find((r) => r.path === '/initialState/foothold')).toMatchObject({ resolution: 'unresolved', identity: null });
    expect(record?.blockers).toContain('unresolved-reference');
  });

  it.each([
    ['missing goal', { goal: undefined }],
    ['malformed ARN', { initialState: { foothold: { kind: 'principal', arn: 'not-an-arn' }, capabilities: [], abstractState: [] } }],
    ['unknown member', { verdict: 'REJECTED' }],
    ['bounds below the transition count', { bounds: { maxSteps: 1, maxBranches: 1, maxEvaluations: 1 } }],
    ['reference outside the declared domain', { domain: { accountIds: [A2], regions: [], services: [] } }],
    ['goal service outside the declared domain', { domain: { accountIds: [A1], regions: [], services: ['ec2'] } }],
    ['no transitions', { transitions: [] }],
  ])('malformed (%s) gives a structured INPUT_ERROR, never REJECTED', (_name, overrides) => {
    const value = JSON.parse(JSON.stringify(candidate(overrides))) as unknown;
    const [record] = run([value]).records;
    expect(record).toMatchObject({ structure: 'input-error', outcome: 'INPUT_ERROR', canonical: null });
    expect(record?.issues.length).toBeGreaterThan(0);
  });

  it('rejects out-of-order steps and duplicate parameters', () => {
    const c = candidate();
    const [t1, t2] = c['transitions'] as Record<string, unknown>[];
    const [order] = run([{ ...c, transitions: [{ ...t2, step: 2 }, { ...t1, step: 1 }] }]).records;
    expect(order?.issues.map((i) => i.code)).toContain('transition-order');
    const [dup] = run([{ ...c, transitions: [t1, { ...t2, parameters: [{ name: 'k', value: '1' }, { name: 'k', value: '2' }] }] }]).records;
    expect(dup?.issues.map((i) => i.code)).toContain('duplicate-parameter');
  });

  it('validates each candidate on its own and flags repeated ids', () => {
    const records = run([candidate(), { candidateId: 'broken' }, candidate()]).records;
    expect(records.map((r) => r.structure)).toEqual(['well-formed', 'input-error', 'input-error']);
    expect(records[1]?.candidateId).toBe('broken');
    expect(records[2]?.issues.map((i) => i.code)).toContain('duplicate-id');
  });

  it('never produces any outcome other than UNKNOWN or INPUT_ERROR', () => {
    const records = run([candidate(), { nonsense: true }]).records;
    expect(new Set(records.map((r) => r.outcome))).toEqual(new Set(['UNKNOWN', 'INPUT_ERROR']));
  });

  it('rejects label or holdout material smuggled into a candidate set (no label input)', () => {
    for (const extra of [{ labels: [{ candidateId: 'c1', expected: 'ACCEPTED' }] }, { holdout: true }, { expectedOutcome: 'REJECTED' }]) {
      const result = validateCandidates(
        toJson({ schema: 'stratovigil.candidate-set/v0.1', origin: 'synthetic', producer: 'test', candidates: [candidate()], ...extra }),
        snapshot,
        SNAP_REF,
        RAW_REF,
      );
      expect(result.ok).toBe(false);
    }
    const [record] = run([{ ...candidate(), expected: 'ACCEPTED' }]).records;
    expect(record).toMatchObject({ structure: 'input-error', outcome: 'INPUT_ERROR' });
  });

  it('rejects a malformed candidate set file as a whole', () => {
    const result = validateCandidates(toJson({ schema: 'stratovigil.candidate-set/v0.1', candidates: [] }), snapshot, SNAP_REF, RAW_REF);
    expect(result.ok).toBe(false);
  });
});
