// SPDX-License-Identifier: AGPL-3.0-or-later
/** Contracts of the classification of a supplied request and of its verification (M4c): contradictory records do not parse. */
import { describe, expect, it } from 'vitest';
import { CLASSIFICATION_VERIFICATION_SCHEMA, ClassificationVerification, DeclaredKeyDomain, REQUEST_CLASSIFICATION_SCHEMA, RequestClassification } from '../../src/domain/index.js';

const d = 'a'.repeat(64);
const binding = { specDigest: d, snapshotDigest: d, semanticConfigDigest: d, profileDigest: d, domainsDigest: d, groupEvidenceDigest: null };
const accepts = (schema: { safeParse: (v: unknown) => { success: boolean } }, value: object, change: object): boolean => schema.safeParse({ ...value, ...change }).success;

describe('the verification record', () => {
  const pass = { id: 'a', status: 'pass', detail: '' };
  const record = { schema: CLASSIFICATION_VERIFICATION_SCHEMA, classificationDigest: d, binding, verifierVersion: '0.1.0', engineStatus: 'allowed-in-every-region', verificationStatus: 'VERIFIED', outcome: 'VALIDATED', dependsOn: null, evaluatorCalls: 1, checks: [pass], authorization: 'not-established' };
  const failed = { verificationStatus: 'FAILED', checks: [pass, { ...pass, status: 'inconclusive' }, { ...pass, status: 'fail' }] };
  const open = { verificationStatus: 'INCONCLUSIVE', checks: [{ ...pass, status: 'inconclusive' }] };

  it('has an outcome only when verified, and the status of its checks', () => {
    const ok = (change: object): boolean => accepts(ClassificationVerification, record, change);
    expect(ok({})).toBe(true);
    expect([ok({ ...failed, outcome: 'UNKNOWN' }), ok({ ...open, outcome: 'UNKNOWN' })]).toEqual([true, true]);
    expect([ok(failed), ok(open)]).toEqual([false, false]);
    expect([ok({ verificationStatus: 'FAILED', outcome: 'UNKNOWN' }), ok({ checks: failed.checks, outcome: 'UNKNOWN' }), ok({ ...failed, verificationStatus: 'INCONCLUSIVE', outcome: 'UNKNOWN' })]).toEqual([false, false, false]);
    expect([ok({ checks: [] }), ok({ authorization: 'established' })]).toEqual([false, false]);
  });

  it('names a key exactly when the outcome is conditional', () => {
    const ok = (outcome: string, dependsOn: string | null): boolean => accepts(ClassificationVerification, record, { outcome, dependsOn });
    expect([ok('CONDITIONAL', 'aws:sourceip'), ok('CONDITIONAL', null), ok('VALIDATED', 'aws:sourceip'), ok('UNKNOWN', null)]).toEqual([true, false, false, true]);
  });
});

describe('the classification', () => {
  const cell = { regions: [], decision: 'allow', basis: null, decisive: [] };
  const reason = { code: 'x', subject: '', source: '', stage: 'input' };
  const versions = { classifier: '1', resolver: '1', contextBuilder: '1', conclusionRules: '1', catalog: '1', registry: '1', keyApplicability: '1', evaluationContract: '1', evaluator: null };
  const base = { schema: REQUEST_CLASSIFICATION_SCHEMA, binding, versions, limits: { maxCells: 4 }, policies: [], coverage: [], fixed: [], regions: null, keys: [], cellCount: 1, cells: [cell], assumptions: [], engineStatus: 'allowed-in-every-region', reasons: [], authorization: 'not-established' };
  const ok = (change: object): boolean => accepts(RequestClassification, base, change);

  it('concludes only over every cell, and an unknown has a reason', () => {
    expect([ok({}), ok({ cells: [] }), ok({ cells: [], cellCount: 0 }), ok({ cellCount: 2 }), ok({ cellCount: null })]).toEqual([true, false, false, false, false]);
    expect([ok({ engineStatus: 'unknown' }), ok({ engineStatus: 'unknown', reasons: [reason] }), ok({ engineStatus: 'unknown', reasons: [reason], cells: [], cellCount: 9 })]).toEqual([false, true, true]);
  });

  it('gives every cell a region for each key, and a basis to denials only', () => {
    const keys = [{ key: 'k', classification: 'U', regions: 1 }];
    expect([ok({ keys }), ok({ keys, cells: [{ ...cell, regions: [0] }] }), ok({ cells: [{ ...cell, regions: [0] }] })]).toEqual([false, true, false]);
    expect([ok({ cells: [{ ...cell, basis: 'explicit-deny' }] }), ok({ cells: [{ ...cell, decision: 'deny' }] }), ok({ cells: [{ ...cell, decision: 'deny', basis: 'explicit-deny' }] })]).toEqual([false, false, true]);
  });
});

it('a declared domain holds a state, and only a set may be empty', () => {
  const domain = { key: 'aws:SourceIp', valued: 'single', absent: false, empty: false, values: ['x'], assumptionId: 'a' };
  const ok = (change: object): boolean => accepts(DeclaredKeyDomain, domain, change);
  expect([ok({}), ok({ values: [] }), ok({ values: [], absent: true }), ok({ empty: true }), ok({ valued: 'multi', values: [], empty: true })]).toEqual([true, false, true, false, true]);
});
