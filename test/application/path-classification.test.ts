// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A declared candidate path over a stored history (M4d): the history, its
 * classification and the binding are all verified before an outcome is
 * exposed. What each difference gives is tested with the verifier. Synthetic.
 */
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WorkerEvaluator } from '../../src/adapters/index.js';
import { classifySuppliedPath } from '../../src/application/path-classification.js';
import { exposePath, type ExposePathResult, type ExposedPath, type SuppliedPath } from '../../src/application/path-exposure.js';
import { LONG_TERM_CAPABILITY, PathBindingVerification, REQUEST_SPEC_SCHEMA } from '../../src/domain/index.js';
import { A1 } from '../evidence/helpers.js';
import { BOB, M1_EVIDENCE, TWIN } from '../validation/operation-world.js';
import { HENV, LONG_TERM, S1, assumeStep, historyDoc } from '../validation/history-world.js';
import { withStore } from './ancestry-world.js';
import { BUILD, PROFILE, storeHistory, storedHistoryWorld, type StoredHistory, type StoredHistoryWorld } from './stored-history-world.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 180_000 });
const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);
const scratch = mkdtempSync(path.join(os.tmpdir(), 'stratovigil-path-'));
let evaluator: WorkerEvaluator;
let w: StoredHistoryWorld;
let violated: StoredHistory;
let plain: StoredHistory;

beforeAll(async () => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('run `npm run build` first');
  evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
  w = await storedHistoryWorld(scratch);
  violated = await storeHistory(w, historyDoc([assumeStep('s1', LONG_TERM(BOB), { sourceIdentity: 'alice' }), assumeStep('s2', S1, { target: TWIN, sourceIdentity: 'carol' })]), PROFILE);
  plain = await storeHistory(w, historyDoc([assumeStep('s1', LONG_TERM(BOB), { sourceIdentity: 'alice' }), assumeStep('s2', S1, { target: TWIN })]), PROFILE);
});
afterAll(async () => {
  await evaluator.dispose();
  rmSync(scratch, { recursive: true, force: true });
});

const arn = (name: string): string => `arn:aws:iam::${A1}:${name}`;
const principal = (name: string) => ({ kind: 'principal', arn: arn(name) });
const request = (stepId: string, from: string, to: string) => ({
  stepId,
  spec: { schema: REQUEST_SPEC_SCHEMA, requestId: `req-${stepId}`, principalArn: arn(from), action: 'sts:AssumeRole', resourceArn: arn(to), resourceAccountId: A1, sessionPolicy: { state: 'unknown' }, network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' }, declaredContext: [] },
  domains: [],
});
const FIRST = request('s1', 'user/bob', 'role/app');
const SECOND = request('s2', 'role/app', 'role/twin');
/** The first session has a source identity, which goes on with it: each step needs the permission to set it. */
const setting = (r: typeof FIRST) => ({ ...r, stepId: `${r.stepId}.set-source-identity`, spec: { ...r.spec, requestId: `${r.spec.requestId}-set`, action: 'sts:SetSourceIdentity' } });
const REQUESTS = [FIRST, setting(FIRST), SECOND, setting(SECOND)];
const step = (n: number, from: string, to: string, extra: readonly { name: string; value: string }[] = []) => ({ step: n, family: 'assume-role', actor: principal(from), target: principal(to), parameters: [{ name: 'RoleSessionName', value: `session-s${String(n)}` }, ...extra] });
const identity = (value: string) => [{ name: 'SourceIdentity', value }];
const candidate = (second: readonly { name: string; value: string }[]) => ({
  candidateId: 'bob-to-twin',
  initialState: { foothold: principal('user/bob'), capabilities: [LONG_TERM_CAPABILITY], abstractState: [] },
  goal: { kind: 'action-on-resource', action: 'sts:AssumeRole', resource: principal('role/twin') },
  transitions: [step(1, 'user/bob', 'role/app', identity('alice')), step(2, 'role/app', 'role/twin', second)],
  controlledParameters: [],
  assumptions: [{ assumptionId: 'no-endpoint', statement: 'declared by the test' }],
  domain: { accountIds: [A1], regions: [], services: ['sts'] },
  bounds: { maxSteps: 2, maxBranches: 1, maxEvaluations: 2 },
});

type Over = Partial<Omit<SuppliedPath, 'store'>>;
const input = (store: SuppliedPath['store'], h: StoredHistory, over: Over): SuppliedPath => ({ store, ...h, profile: PROFILE, build: BUILD, snapshot: M1_EVIDENCE.snapshot, requests: REQUESTS, documents: [], evaluator, candidate: candidate(identity('carol')), ...over });
const run = (h: StoredHistory, over: Over = {}): Promise<ExposePathResult> => withStore(w.ws, (store) => classifySuppliedPath(input(store, h, over)));
const again = (e: ExposedPath, h: StoredHistory, over: Over = {}, binding: unknown = e.binding): Promise<ExposePathResult> => withStore(w.ws, (store) => exposePath(binding, e.history.classification, input(store, h, over)));
const got = (r: ExposePathResult): ExposedPath => {
  if (!r.ok) throw new Error(r.issues.join('; '));
  return r.value;
};
const brief = (e: ExposedPath): unknown[] => [e.binding.bound, e.verification.verificationStatus, e.history.outcome, e.outcome, e.dependsOn];
const issue = (r: ExposePathResult): string => (r.ok ? 'ok' : (r.issues[0] ?? ''));

describe('the outcome of a declared candidate path', () => {
  it('is the one of its history when the two are about the same path', async () => {
    const e = got(await run(violated));
    expect(e.binding.issues).toEqual([]);
    expect(brief(e)).toEqual([true, 'VERIFIED', 'REJECTED', 'REJECTED', null]);
    expect(PathBindingVerification.parse(e.verification)).toEqual(e.verification);
    expect(e.verification.authorization).toBe('not-established');
    expect(got(await again(e, violated))).toEqual(e);
  });

  it('is UNKNOWN for another candidate over the same history', async () => {
    const e = got(await run(violated, { candidate: candidate(identity('alice')) }));
    expect(e.binding.issues.map((i) => [i.code, i.stepId, i.subject])).toEqual([['parameter', 's2', 'SourceIdentity']]);
    expect(brief(e)).toEqual([false, 'VERIFIED', 'REJECTED', 'UNKNOWN', null]);
  });

  it('is UNKNOWN when the binding or the classification is of other inputs', async () => {
    const e = got(await run(violated));
    expect(brief(got(await again(e, violated, { candidate: { ...candidate(identity('carol')), candidateId: 'other' } })))).toEqual([true, 'FAILED', 'REJECTED', 'UNKNOWN', null]);
    expect(brief(got(await again(e, plain)))).toEqual([true, 'FAILED', 'UNKNOWN', 'UNKNOWN', null]);
    // A binding that holds does not carry a classification that does not.
    const p = got(await run(plain, { candidate: candidate([]) }));
    expect(brief(p).slice(0, 2)).toEqual([true, 'VERIFIED']);
    const mixed = got(await again(e, plain, { candidate: candidate([]) }, p.binding));
    expect([mixed.history.verification.verificationStatus, ...brief(mixed)]).toEqual(['FAILED', true, 'VERIFIED', 'UNKNOWN', 'UNKNOWN', null]);
  });

  it('is UNKNOWN for a history that starts from a state already changed, whatever a binding says', async () => {
    const steps = [assumeStep('s1', LONG_TERM(BOB), { sourceIdentity: 'alice' }), assumeStep('s2', S1, { target: TWIN, sourceIdentity: 'carol' })];
    const later = await storeHistory(w, { ...historyDoc(steps), pre: { environmentDigest: HENV.environmentDigest, overlayDigest: HENV.steps.at(-1)?.overlay.overlayDigest } }, PROFILE);
    const e = got(await run(later));
    expect(e.binding.issues.map((i) => i.code)).toEqual(['initial-state']);
    expect(brief(e).slice(0, 2)).toEqual([false, 'VERIFIED']);
    const claimed = got(await again(e, later, {}, { ...e.binding, bound: true, issues: [] }));
    expect([claimed.verification.verificationStatus, claimed.outcome]).toEqual(['FAILED', 'UNKNOWN']);
  });

  it('nothing is exposed without a candidate, a binding and a verified history', async () => {
    const e = got(await run(violated));
    expect(issue(await run(violated, { candidate: {} }))).toContain('candidate');
    expect(issue(await again(e, violated, { candidate: {} }))).toContain('candidate');
    expect(issue(await again(e, violated, {}, {}))).toBe('binding: malformed');
    expect(issue(await run({ ...violated, verification: plain.verification }))).toContain('history: ');
    expect(issue(await again(e, { ...violated, verification: plain.verification }))).toContain('history: ');
  });
});
