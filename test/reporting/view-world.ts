// SPDX-License-Identifier: AGPL-3.0-or-later
/** A hand-written view of a history of two steps in which every kind of entry occurs. */
import { NETWORK_CONDITION_KEYS as KEYS, RESULT_VIEW_TEXTS, ResultView, type VerificationStatus } from '../../src/domain/index.js';

const [ACCOUNT, OTHER] = ['111111111111', '222222222222'];
export const sha = (c: string): string => c.repeat(64);
const citation = { source: 'iam-evaluation', section: 'Evaluating identity-based policies', url: 'https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html' };

const VIEW: ResultView = {
  schema: 'stratovigil.result-view/v0.2',
  subject: { kind: 'history', ids: [{ role: 'history', id: 'h-1' }, { role: 'request', id: 'req-1' }], accountIds: [ACCOUNT, OTHER], arns: [`arn:aws:iam::${ACCOUNT}:user/bob`, `arn:aws:iam::${OTHER}:role/app`], uniqueIds: ['AIDABOB0000000000001'] },
  outcome: { engineLabel: 'denied-at-a-position', verificationStatus: 'VERIFIED', exposed: { label: 'REJECTED', provisional: false, blocker: null }, inputError: false, content: 'verified', verification: 'stored-record', notBound: [], notPassed: [], refutation: null },
  scope: { statement: RESULT_VIEW_TEXTS.historyScope, limitations: [RESULT_VIEW_TEXTS.hypotheticalSteps, RESULT_VIEW_TEXTS.modelVersion], authorization: 'not-established' },
  assumptions: [
    { assumptionId: 'A-START', statement: 'The analysed actor holds the keys of the user.', usedFor: ['initial session'], initialPossession: true },
    { assumptionId: 'A-MODEL', statement: null, usedFor: [], initialPossession: false },
  ],
  configuration: {
    semanticConfigDigest: sha('1'),
    ingestSemanticConfigDigest: sha('2'),
    analysisAsOf: '2026-12-01T00:00:00Z',
    profile: { state: 'not-used', reason: 'paths have none' },
    freshness: { policyVersion: 'fresh-1', defaultMaxAgeSeconds: 86_400, perClass: [{ evidenceClass: 'principal', maxAgeSeconds: 3600 }] },
    consistencyWindowSeconds: 900,
    domains: [{ stepId: 's2', key: 'aws:PrincipalTag/team', assumptionId: 'team', absent: true, empty: false, values: 3, sha256: sha('3') }],
    budgets: [{ name: 'maxRegions', value: 64 }],
    nonDefault: [{ name: 'maxEvaluations', value: 5, default: 4096 }],
  },
  transitions: [
    { step: 1, stepId: 's1', actor: `arn:aws:iam::${ACCOUNT}:user/bob`, action: 'sts:AssumeRole', resource: `arn:aws:iam::${OTHER}:role/app`, preconditions: [{ id: 'state-session-live', kind: 'state', status: 'satisfied' }], effect: 'hypothetical', stateBefore: sha('4'), stateAfter: sha('5'), outcome: 'VALIDATED' },
    { step: 2, stepId: 's2', actor: null, action: null, resource: null, preconditions: [], effect: 'not-applied', stateBefore: sha('5'), stateAfter: null, outcome: 'REJECTED' },
  ],
  rules: {
    decisive: [
      { stepId: 's1', policy: 'policy-of-step-one', policyClass: 'identity', documentSha256: sha('6'), statement: 0, sid: 'AskRole' },
      { stepId: 's2', policy: 'policy-of-step-two', policyClass: 'identity', documentSha256: null, statement: 7, sid: null },
    ],
    registry: [{ entryId: 'sts-assume-role', version: '0.2.0', citations: [citation] }],
    catalog: [{ familyId: 'assume-role', version: '0.3.0', citations: [citation] }],
  },
  coverage: {
    evidence: [{ evidenceClass: 'principal', status: [{ value: 'ok', count: 4 }], freshness: [{ value: 'fresh', count: 3 }, { value: 'stale', count: 1 }], completeness: [{ value: 'complete', count: 4 }] }],
    missing: [{ evidenceClass: 'principal', accountId: null, region: null, selector: 'users/eve', status: 'access-denied', completeness: 'unknown' }],
    policySources: [{ stepId: 's1', policyClass: 'identity', applicability: 'applicable', completeness: 'complete' }, { stepId: 's2', policyClass: 'permissions-boundary', applicability: 'unknown', completeness: 'unknown' }],
    network: [
      { stepId: 's1', state: 'not-via-vpc-endpoint', assumptionId: 'direct', keys: KEYS.map((key, i) => ({ key, status: (['present', 'absent', 'declared', 'not-referenced', 'derived'] as const)[i % 5] ?? 'unknown' })) },
      { stepId: 's2', state: null, assumptionId: null, keys: KEYS.map((key) => ({ key, status: 'unknown' })) },
    ],
  },
  uncertainty: [
    { class: 'incomplete-evidence', code: 'evidence-of-step-one', stage: 'classify', stepId: 's1', bearing: 'recorded', subject: 'users/eve', source: 'principal' },
    { class: 'context-gap', code: 'key-of-step-two', stage: 'classify', stepId: 's2', bearing: 'blocks', subject: null, source: null },
  ],
  conditional: null,
  exposure: {
    validation: 'not-validated-by-stratovigil',
    runId: sha('0'),
    evidenceId: 'exposure-1',
    evidenceSha256: sha('1'),
    source: { tool: 'some-scanner', toolVersion: '4.2', method: 'configuration-analysis' },
    resources: [
      { arn: 'arn:aws:s3:::asked-bucket', inResult: true, inSnapshot: null, state: 'not-supplied', current: { exposed: 0, notExposed: 0, undetermined: 0 }, notCurrent: { exposed: 0, notExposed: 0, undetermined: 0 } },
      { arn: 'arn:aws:s3:::other-bucket', inResult: false, inSnapshot: true, state: 'unknown', current: { exposed: 11, notExposed: 0, undetermined: 12 }, notCurrent: { exposed: 13, notExposed: 18, undetermined: 19 } },
    ],
    omitted: 14,
    coverage: { snapshotResources: 17, withClaim: 1, withoutClaim: 16 },
  },
  provenance: {
    runId: sha('7'),
    runSemanticDigest: sha('8'),
    verificationRunId: sha('9'),
    ingestRunId: sha('a'),
    ingestRunSemanticDigest: sha('b'),
    inputs: [{ role: 'history', sha256: sha('c') }],
    outputs: [{ role: 'classification', sha256: sha('d') }],
    versions: [{ name: 'product', value: '0.0.0' }],
    build: { product: 'stratovigil 0.0.0', verifierVersion: '1.0.0', lockfileSha256: sha('e'), evaluatorIntegrity: 'sha512-x', distributionSha256: sha('f') },
  },
  omitted: { evidence: 0, rules: 2, uncertainty: 0 },
};

/** A copy of the view with a change; it has to stay one the contract accepts. */
export function sample(change: (v: ResultView) => void = () => undefined): ResultView {
  const v = structuredClone(VIEW);
  change(v);
  return ResultView.parse(v);
}
/** The same result with another status of its verification. */
export const withStatus = (status: Exclude<VerificationStatus, 'VERIFIED'>): ResultView =>
  sample((v) => {
    const blocker = status === 'FAILED' ? 'verification-failed' : status === 'PENDING' ? 'verification-pending' : 'verification-inconclusive';
    v.outcome = { ...v.outcome, verificationStatus: status, content: 'claimed', exposed: { label: 'UNKNOWN', provisional: false, blocker }, notBound: status === 'PENDING' ? ['other-build', 'other-result'] : [], notPassed: status === 'PENDING' ? [] : ['outcome'] };
  });
