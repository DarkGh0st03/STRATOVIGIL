// SPDX-License-Identifier: AGPL-3.0-or-later
/** The contracts of history classifications (M4c): what a claim and a record cannot say. */
import { describe, expect, it } from 'vitest';
import { HISTORY_CLASSIFICATION_SCHEMA, HISTORY_CLASSIFICATION_VERIFICATION_SCHEMA, HistoryClassification, HistoryClassificationVerification } from '../../src/domain/index.js';

const D = 'a'.repeat(64);
const ref = { kind: 'canonical', sha256: D, size: 1 };
const reason = { code: 'x', subject: '', source: '', stage: 'input' };
const claim = (over: object = {}): unknown => ({
  schema: HISTORY_CLASSIFICATION_SCHEMA,
  binding: { suppliedHistory: ref, historyVerification: ref, snapshotDigest: D, requestsDigest: D, documentsDigest: D, groupEvidenceDigest: null, profileDigest: D },
  classifier: '0.1.0',
  limits: { maxCells: 1 },
  positions: [],
  cells: 0,
  engineStatus: 'unknown',
  decidedBy: null,
  reasons: [reason],
  authorization: 'not-established',
  ...over,
});
const record = (over: object = {}): unknown => ({
  schema: HISTORY_CLASSIFICATION_VERIFICATION_SCHEMA,
  classificationDigest: D,
  verifierVersion: '0.1.0',
  engineStatus: 'unknown',
  verificationStatus: 'VERIFIED',
  outcome: 'UNKNOWN',
  dependsOn: null,
  checks: [{ id: 'a', status: 'pass', detail: '' }],
  positions: [],
  authorization: 'not-established',
  ...over,
});
const accepts = (v: unknown): boolean => HistoryClassification.safeParse(v).success;
const records = (v: unknown): boolean => HistoryClassificationVerification.safeParse(v).success;

describe('a claim', () => {
  it('that is unknown gives a reason', () => {
    expect([accepts(claim()), accepts(claim({ reasons: [] }))]).toEqual([true, false]);
  });

  it('names its step exactly when it is about one', () => {
    for (const engineStatus of ['denied-at-a-position', 'constraint-violated', 'depends-on-context']) {
      expect([accepts(claim({ engineStatus, decidedBy: 's1' })), accepts(claim({ engineStatus }))], engineStatus).toEqual([true, false]);
    }
    for (const engineStatus of ['unknown', 'allowed-at-every-position']) {
      expect([accepts(claim({ engineStatus })), accepts(claim({ engineStatus, decidedBy: 's1' }))], engineStatus).toEqual([true, false]);
    }
  });

  it('has for each position a classification or reasons, not neither', () => {
    const at = (reasons: unknown[]): unknown => claim({ positions: [{ stepId: 's1', kind: 'operation', classification: null, reasons }] });
    expect([accepts(at([reason])), accepts(at([]))]).toEqual([true, false]);
  });

  it('never establishes an authorization', () => {
    expect([accepts(claim({ authorization: 'established' })), records(record({ authorization: 'established' }))]).toEqual([false, false]);
  });
});

describe('a verification record', () => {
  it('has an outcome only when verified, and the status of its checks', () => {
    const inconclusive = [{ id: 'a', status: 'inconclusive', detail: '' }];
    const failed = [...inconclusive, { id: 'b', status: 'fail', detail: '' }];
    expect(records(record({ outcome: 'REJECTED' }))).toBe(true);
    expect(records(record({ checks: inconclusive, verificationStatus: 'INCONCLUSIVE' }))).toBe(true);
    expect(records(record({ checks: inconclusive, verificationStatus: 'INCONCLUSIVE', outcome: 'REJECTED' }))).toBe(false);
    expect(records(record({ checks: inconclusive }))).toBe(false);
    expect(records(record({ checks: failed, verificationStatus: 'FAILED' }))).toBe(true);
    expect(records(record({ checks: failed, verificationStatus: 'INCONCLUSIVE' }))).toBe(false);
  });

  it('names a key exactly when it is conditional', () => {
    expect(records(record({ outcome: 'CONDITIONAL', dependsOn: 'aws:sourceip' }))).toBe(true);
    expect([records(record({ outcome: 'CONDITIONAL' })), records(record({ dependsOn: 'aws:sourceip' }))]).toEqual([false, false]);
  });
});
