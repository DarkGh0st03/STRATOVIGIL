// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Uncertainty reports (M4c, FR40): every way a classification stays unknown
 * has a class, a code, a source and, in a history, a step; and a bound that
 * is lowered only ever takes conclusions away. Synthetic requests only.
 */
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import type { ExposedHistoryClassification } from '../../src/application/history-exposure.js';
import { classifySuppliedRequest } from '../../src/application/request-classification.js';
import { exposeClassification } from '../../src/application/request-exposure.js';
import { historyUncertainty, requestUncertainty } from '../../src/application/uncertainty.js';
import { HISTORY_CLASSIFICATION_VERIFICATION_SCHEMA, HistoryClassificationVerification, UNCERTAINTY_CODES, UncertaintyReport, uncertaintyClass, type Uncertainty, type UncertaintyClass } from '../../src/domain/index.js';
import { canonicalDigest } from '../../src/foundation/index.js';
import type { Evaluator } from '../../src/ports/index.js';
import { classifyHistory, fragmentProfile, fragmentProfileDigest } from '../../src/validation/index.js';
import { HISTORY_CLASSIFICATION_VERIFIER_VERSION, verifyHistoryClassification } from '../../src/verification/index.js';
import { establishedCase, historyCase, type HistoryCase, type HistoryInput } from '../verification/history-classification-world.js';
import { CALLER, TARGET, allow, assumed, deny, doc, environment, supplied, trusts, type Case } from '../verification/request-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
let evaluator: WorkerEvaluator;
beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
});
afterAll(async () => {
  await evaluator.dispose();
});

const silent: Evaluator = { dispose: () => Promise.resolve(), evaluate: async (call) => ({ ...(await evaluator.evaluate(call)), observation: { kind: 'operational-error', code: 'timeout', message: 'no answer' } }) };
const PROFILE = fragmentProfileDigest(fragmentProfile());

async function request(c: Case, by: Evaluator = evaluator): Promise<UncertaintyReport> {
  const input = supplied(c, by);
  const r = await classifySuppliedRequest(input);
  if (!r.ok) throw new Error(r.issues.join('; '));
  return requestUncertainty(r.value, input.snapshot);
}
/** What `classifySuppliedHistory` exposes, for an input whose record was not stored. */
async function expose(input: HistoryInput, maxCells?: number, change: (c: ExposedHistoryClassification['classification']) => void = () => undefined, by: Evaluator = evaluator): Promise<ExposedHistoryClassification> {
  const c = await classifyHistory({ ...input, ...(maxCells === undefined ? {} : { limits: { maxCells } }) });
  if (!c.ok) throw new Error(c.issues.join('; '));
  change(c.value);
  const read = async (ref: Parameters<HistoryInput['store']['read']>[0]): Promise<Uint8Array | null> => {
    const r = await input.store.read(ref);
    return r.ok ? r.value : null;
  };
  const v = await verifyHistoryClassification({ ...input, evaluator: by, classification: c.value, profileDigest: PROFILE, read });
  const digest = canonicalDigest(c.value);
  const verification = HistoryClassificationVerification.parse({ schema: HISTORY_CLASSIFICATION_VERIFICATION_SCHEMA, classificationDigest: digest.ok ? digest.value : '', verifierVersion: HISTORY_CLASSIFICATION_VERIFIER_VERSION, engineStatus: c.value.engineStatus, verificationStatus: v.status, outcome: v.outcome, dependsOn: v.dependsOn, checks: v.checks, positions: v.positions, authorization: 'not-established' });
  return { outcome: v.outcome, dependsOn: v.dependsOn, undischarged: [], classification: c.value, verification };
}
const about = async (input: HistoryInput, ...rest: Parameters<typeof expose> extends [unknown, ...infer R] ? R : never): Promise<UncertaintyReport> => historyUncertainty(await expose(input, ...rest), input.snapshot);
const history = async (c: HistoryCase, maxCells?: number): Promise<UncertaintyReport> => about(historyCase(c, evaluator), maxCells);
const classes = (r: UncertaintyReport): UncertaintyClass[] => [...new Set(r.entries.map((e) => e.class))].sort();
const find = (r: UncertaintyReport, code: string): Uncertainty | undefined => r.entries.find((e) => e.code === code);

describe('one request', () => {
  it('has no uncertainty when it is decided from complete evidence', async () => {
    const r = await request({});
    expect([r.scope, r.outcome, r.entries, r.total, r.openSteps, r.cells]).toEqual(['request', 'VALIDATED', [], 0, [], { used: 1, limit: 256, reached: false }]);
  });

  const cases: Readonly<Record<string, readonly [Case, UncertaintyClass, string]>> = {
    'an operator outside the fragment': [{ inline: { a: doc(allow({ StringEqualsIgnoreCase: { 'aws:PrincipalTag/team': 'x' } })) } }, 'unsupported-semantics', 'condition-not-read'],
    'a key with conditions of two types': [{ inline: { a: doc(allow({ StringEquals: { 'aws:PrincipalTag/n': '1' }, NumericEquals: { 'aws:PrincipalTag/n': '1' } })) } }, 'unsupported-semantics', 'key-not-split'],
    'a declaration against the evidence': [{ inline: { a: doc(allow({ StringEquals: { 'aws:PrincipalAccount': '1' } })) }, spec: { declaredContext: [assumed('aws:PrincipalAccount', '999999999999')] } }, 'contradictory-observations', 'context-inconsistent-with-evidence'],
    'more cells than allowed': [{ inline: { a: doc(allow({ StringEquals: { 'aws:PrincipalTag/team': 'x' } })) }, maxCells: 1 }, 'budget-exhausted', 'cell-budget'],
    'an unknown key that decides': [{ inline: { a: doc(allow({ StringEquals: { 'aws:PrincipalTag/team': 'x' } })) } }, 'context-gap', 'condition-not-attributable'],
  };
  it.each(Object.entries(cases))('names %s', async (_name, [c, expected, code]) => {
    const r = await request(c);
    expect(r.outcome).toBe('UNKNOWN');
    expect(find(r, code)).toMatchObject({ class: expected, stepId: null, bearing: 'blocks' });
    expect(classes(r)).not.toContain('unclassified');
    expect(r.cells.reached).toBe(expected === 'budget-exhausted');
  });

  it('tells conflicting evidence from missing evidence', async () => {
    const role = { arn: CALLER, type: 'role', boundary: null } as const;
    const target = { arn: TARGET, type: 'role', trust: doc(trusts()), boundary: null } as const;
    // The same policy name was recorded twice at one time, with different contents.
    const conflicting = await request({ world: { principals: [{ ...role, inline: { ask: doc(allow()) } }, { ...role, inline: { ask: doc(deny()) } }, target] } });
    // Two complete listings of one time, with different names.
    const listings = await request({ world: { principals: [{ ...role, inline: { ask: doc(allow()) } }, { ...role, inline: { other: doc(allow()) } }, target] } });
    // One ARN with two unique identifiers at one time.
    const identities = await request({ world: { principals: [{ ...role, uniqueId: 'AROAAAAAAAAAAAAAAAAA1', inline: { ask: doc(allow()) } }, { ...role, uniqueId: 'AROAAAAAAAAAAAAAAAAA2', inline: { ask: doc(allow()) } }, target] } });
    expect([identities.outcome, classes(identities).includes('contradictory-observations')]).toEqual(['UNKNOWN', true]);
    const missing = await request({ world: { principals: [{ ...role, inline: { ask: doc(allow()) }, listings: 'truncated' }, target] } });
    const seen = (r: UncertaintyReport): unknown => [r.outcome, find(r, 'source-not-complete')?.class, classes(r).includes('contradictory-observations')];
    expect([seen(conflicting), seen(listings), seen(missing)]).toEqual([['UNKNOWN', 'contradictory-observations', true], ['UNKNOWN', 'contradictory-observations', true], ['UNKNOWN', 'incomplete-evidence', false]]);
  });

  it('names an evaluator without an answer, and a claim the verifier refutes or cannot rebuild', async () => {
    const none = await request({}, silent);
    expect([none.outcome, find(none, 'operational:timeout')?.class]).toEqual(['UNKNOWN', 'evaluator-failure']);
    const input = supplied({}, evaluator);
    const good = await classifySuppliedRequest(input);
    if (!good.ok) throw new Error('not classified');
    const inconclusive = await exposeClassification(good.value.classification, { ...input, evaluator: silent });
    const refuted = await exposeClassification({ ...good.value.classification, assumptions: [] }, input);
    if (!inconclusive.ok || !refuted.ok) throw new Error('not exposed');
    expect(find(requestUncertainty(inconclusive.value, input.snapshot), 'verification-inconclusive')).toMatchObject({ class: 'verification-failure', bearing: 'blocks' });
    expect(find(requestUncertainty(refuted.value, input.snapshot), 'verification-fail')).toMatchObject({ class: 'verification-failure', subject: 'assumptions', bearing: 'blocks' });
  });

  it('what a denial does not need is recorded and does not block', async () => {
    const r = await request({ inline: { a: doc(allow({ StringEqualsIgnoreCase: { 'aws:PrincipalTag/team': 'x' } }), deny()) } });
    expect([r.outcome, r.entries.map((e) => [e.code, e.bearing])]).toEqual(['REJECTED', [['condition-not-read', 'recorded']]]);
  });
});

describe('a history', () => {
  it('says which step each reason is about, and which steps stay open', async () => {
    const r = await history({ changes: [{ op: 'delete', name: 'ask' }] });
    expect(find(r, 'position-unknown')).toBeUndefined();
    expect([r.scope, r.outcome, r.openSteps, r.cells.reached]).toEqual(['history', 'REJECTED', ['s1', 'o1'], false]);
    expect(r.entries.every((e) => e.bearing === 'recorded')).toBe(true);
    expect(r.entries.find((e) => e.stepId === 's1' && e.code === 'source-not-complete')?.class).toBe('incomplete-evidence');
    expect(r.entries.find((e) => e.stepId === 'o1' && e.code === 'no-registry-entry')?.class).toBe('unsupported-semantics');
  });

  const cases: Readonly<Record<string, readonly [HistoryCase, UncertaintyClass, string, string | null]>> = {
    'a violated constraint': [{ first: { sourceIdentity: 'alice' }, last: { sourceIdentity: 'carol' } }, 'constraint-failure', 'constraint-violated', null],
    'a history that is not established': [{ first: { sessionPolicy: true } }, 'unverifiable-state-change', 'history:session-policy-persistence', null],
    'a state that is not projected': [{ world: { sessions: [{ arn: 'arn:aws:sts::111111111111:assumed-role/app/session-s1', roleArn: 'arn:aws:iam::111111111111:role/app', sessionName: 'session-s1' }] } }, 'unverifiable-state-change', 'state-not-projected', 's2'],
    'a document that was written and not supplied': [{ changes: [{ op: 'put', name: 'x', document: doc(deny()), supplied: false }] }, 'incomplete-evidence', 'source-not-complete', 's2'],
    'a missing request': [{ requests: { s2: null } }, 'input-mismatch', 'no-request', 's2'],
    'a request that is not the act of the step': [{ requests: { s2: { action: 'sts:TagSession' } } }, 'input-mismatch', 'request-mismatch', 's2'],
  };
  it.each(Object.entries(cases))('names %s', async (_name, [c, expected, code, stepId]) => {
    const r = await history(c);
    expect(r.entries.find((e) => e.code === code && e.stepId === stepId)?.class).toBe(expected);
    expect(classes(r)).not.toContain('unclassified');
  });

  it('names a refuted position and one that is not rebuilt', async () => {
    const input = establishedCase({ steps: 2 }, evaluator);
    const open = await about(input, undefined, () => undefined, silent);
    expect([open.outcome, open.openSteps]).toEqual(['UNKNOWN', ['s2', 's3']]);
    expect(open.entries.filter((e) => e.code === 'verification-inconclusive').map((e) => e.stepId)).toEqual([null, 's2', 's3']);
    const wrong = await about(input, undefined, (c) => { c.positions[0]?.classification?.assumptions.pop(); });
    expect(wrong.entries.filter((e) => e.code === 'verification-fail').map((e) => e.stepId)).toEqual([null, 's2']);
  });

  it('names two positions that depend on context', async () => {
    const ip = { IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } };
    const varies = { declaredContext: [environment('aws:SourceIp', 'network')] };
    const r = await about(establishedCase({ steps: 2, trust: doc(trusts(ip)), back: ip, requests: { s2: varies, s3: varies } }, evaluator));
    expect([r.outcome, r.entries.map((e) => [e.code, e.class])]).toEqual(['UNKNOWN', [['several-positions-depend', 'context-gap'], ['several-positions-depend', 'context-gap']]]);
  });
});

describe('a dependence that is not a condition', () => {
  it('names the step whose decision depends on a key nobody declared', async () => {
    const input = establishedCase({ steps: 1, trust: doc(trusts({ IpAddress: { 'aws:SourceIp': '203.0.113.0/24' } })) }, evaluator);
    const e = await expose(input);
    const r = historyUncertainty(e, input.snapshot);
    expect([e.classification.engineStatus, r.outcome]).toEqual(['depends-on-context', 'UNKNOWN']);
    expect(r.entries.map((x) => [x.code, x.class, x.stepId, x.bearing])).toEqual([['condition-not-attributable', 'context-gap', 's2', 'blocks']]);
  });
});

describe('a lowered bound only takes conclusions away', () => {
  it('for every total of a history, and it is reported', async () => {
    const team = (value: string) => ({ 'aws:PrincipalTag/team': value });
    const inline = { a: doc(allow({ StringEquals: team('blue') }), allow({ StringNotEquals: team('blue') })) };
    const allowed = establishedCase({ steps: 3, inline }, evaluator);
    const denied = historyCase({ changes: [{ op: 'delete', name: 'ask' }] }, evaluator);
    for (const input of [allowed, denied]) {
      const full = await about(input);
      expect([full.outcome, full.cells.reached]).toEqual([input === allowed ? 'VALIDATED' : 'REJECTED', false]);
      for (let n = 1; n <= full.cells.used; n++) {
        const r = await about(input, n);
        expect([n, r.cells.limit, r.cells.used <= n]).toEqual([n, n, true]);
        expect([n, r.outcome]).toEqual([n, n < full.cells.used ? 'UNKNOWN' : full.outcome]);
        expect([n, r.cells.reached]).toEqual([n, n < full.cells.used]);
      }
    }
  });
});

describe('the table of codes', () => {
  it('knows every code the engine writes', () => {
    const found = new Set<string>();
    for (const f of ['resolver', 'context', 'conclusion', 'call', 'evaluate', 'request-classification', 'history-classification']) {
      const text = readFileSync(new URL(`../../src/validation/${f}.ts`, import.meta.url), 'utf8');
      for (const m of text.matchAll(/(?:blocker\(|reasons\.add\(|reason\(|code: )'([a-z][a-z-]+)'/gu)) found.add(m[1] ?? '');
    }
    expect(found.size).toBeGreaterThan(40);
    // The report leaves this one out: the position it points at has reasons of its own.
    expect([...found].filter((c) => !Object.hasOwn(UNCERTAINTY_CODES, c))).toEqual(['position-unknown']);
  });

  it('reads the stage of a code, and does not guess', () => {
    expect(['input:document-unavailable', 'operational:timeout', 'policy-validation:whatever', 'history:claim-invalid'].map(uncertaintyClass)).toEqual(['incomplete-evidence', 'evaluator-failure', 'unsupported-semantics', 'unverifiable-state-change']);
    expect(['new-code', 'other:new-code', 'toString', 'constructor:x', ''].map(uncertaintyClass)).toEqual(Array(5).fill('unclassified'));
  });
});

describe('a report cannot say', () => {
  const entry = { class: 'context-gap', code: 'x', subject: '', source: '', stage: 'context', stepId: null, bearing: 'blocks' };
  const base = { schema: 'stratovigil.uncertainty-report/v0.1', scope: 'request', classificationDigest: 'a'.repeat(64), outcome: 'UNKNOWN', cells: { used: 0, limit: 1, reached: false }, entries: [entry], total: 1, openSteps: [] };
  const ok = (over: object): boolean => UncertaintyReport.safeParse({ ...base, ...over }).success;
  it('that nothing blocks an unknown, that something blocks a conclusion, or that it left nothing out when it did', () => {
    const recorded = [{ ...entry, bearing: 'recorded' }];
    const reached = { used: 1, limit: 1, reached: true };
    expect([ok({}), ok({ entries: recorded }), ok({ entries: [], total: 0 })]).toEqual([true, false, false]);
    expect([ok({ outcome: 'REJECTED', entries: recorded }), ok({ outcome: 'REJECTED' })]).toEqual([true, false]);
    expect((['VALIDATED', 'CONDITIONAL', 'REJECTED'] as const).map((outcome) => ok({ outcome, entries: recorded, cells: reached }))).toEqual([false, false, true]);
    expect([ok({ total: 0 }), ok({ total: 2 }), ok({ entries: Array(1024).fill(entry), total: 5000 })]).toEqual([false, false, true]);
  });
});
