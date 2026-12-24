// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * M2b.3: the production evaluator adapter with a real worker_threads worker
 * from the ESM build (dist), and misbehaving test workers. Operational
 * failures are never decisions. Synthetic inputs only.
 */
import { existsSync, readFileSync } from 'node:fs';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { EVALUATOR_VERSION, WorkerEvaluator } from '../../src/adapters/index.js';
import { EVALUATOR_CALL_SCHEMA, EvaluatorRun, type EvaluatorCall } from '../../src/domain/index.js';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

export const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);

const call = (identity: object[], extra: Partial<EvaluatorCall['policies']> = {}, principal = 'arn:aws:iam::111111111111:user/alice'): EvaluatorCall => ({
  schema: EVALUATOR_CALL_SCHEMA,
  mode: 'Strict',
  request: { principal, action: 'sqs:SendMessage', resource: 'arn:aws:sqs:us-east-1:111111111111:orders', resourceAccount: '111111111111', context: [] },
  policies: { identity: identity.map((document, i) => ({ name: `identity:${String(i)}`, document })), resource: null, permissionsBoundary: [], session: null, scp: [], rcp: [], vpcEndpoint: [], ...extra },
});
const ALLOW = { Version: '2012-10-17', Statement: [{ Sid: 'A', Effect: 'Allow', Action: 'sqs:SendMessage', Resource: '*' }] };
const DENY = { Version: '2012-10-17', Statement: [{ Sid: 'D', Effect: 'Deny', Action: 'sqs:SendMessage', Resource: '*' }] };

/** A test worker from source text (data: URL); it speaks the adapter protocol badly on purpose. */
function fakeWorker(body: string): URL {
  const code = `import { parentPort } from 'node:worker_threads';\nparentPort.on('message', (m) => { ${body} });`;
  return new URL(`data:text/javascript,${encodeURIComponent(code)}`);
}
const VALID = JSON.stringify({ kind: 'evaluated', decision: 'Allowed', sameAccount: true, ignoredContextKeys: [], grants: [], explicitDenials: [], implicitDenials: [], residualConditions: false, ignoredConditions: false, ignoredRoleSessionName: false });

beforeAll(() => {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('dist/adapters/iam-evaluator/worker.js is missing: run `npm run build` first (the worker is tested from the ESM build)');
});

describe('real worker from the ESM build', () => {
  const evaluator = new WorkerEvaluator({ workerUrl: DIST_WORKER });
  afterAll(async () => {
    await evaluator.dispose();
  });

  it('pins the evaluator identity to the installed package', () => {
    const pkg = JSON.parse(readFileSync(new URL('../../node_modules/@actsecurity/iam-simulate/package.json', import.meta.url), 'utf8')) as { version: string };
    expect(pkg.version).toBe(EVALUATOR_VERSION);
  });

  it('returns schema-valid observations with attributions, and keeps explicit and implicit denials distinct', async () => {
    const allowed = await evaluator.evaluate(call([ALLOW]));
    expect(EvaluatorRun.safeParse(allowed).success).toBe(true);
    expect(allowed.observation).toMatchObject({ kind: 'evaluated', decision: 'Allowed', grants: [{ policyClass: 'identity', policyName: 'identity:0', statementId: 'A', statementIndex: 0 }] });
    expect(allowed.callDigest).toMatch(/^[0-9a-f]{64}$/);
    const denied = await evaluator.evaluate(call([ALLOW, DENY]));
    expect(denied.observation).toMatchObject({ kind: 'evaluated', decision: 'ExplicitlyDenied', explicitDenials: [{ policyName: 'identity:1', statementId: 'D', statementIndex: 0 }] });
    const implicit = await evaluator.evaluate(call([]));
    expect(implicit.observation).toMatchObject({ kind: 'evaluated', decision: 'ImplicitlyDenied', implicitDenials: ['identity'] });
  });

  it('reports ignored context keys (KEY-01) instead of dropping them silently', async () => {
    const c = call([ALLOW]);
    const run = await evaluator.evaluate({ ...c, request: { ...c.request, context: [{ key: 's3:prefix', value: 'home/' }] } });
    expect(run.observation).toMatchObject({ kind: 'evaluated', ignoredContextKeys: ['s3:prefix'] });
  });

  it('D1, D6: an invalid Deny never reaches the evaluator, so it cannot disappear', async () => {
    const started = evaluator.started;
    const d1 = await evaluator.evaluate(call([ALLOW, { Version: '2012-10-17', Statement: [{ Effect: 'Deny', Action: 'sqs:SendMessage', Resource: '*', Condition: { StringEqualsSometimes: { 'aws:PrincipalOrgID': 'o-x' } } }] }]));
    expect(d1.observation).toMatchObject({ kind: 'invalid-input', issues: [{ code: 'condition-operator' }] });
    const d6 = await evaluator.evaluate(call([ALLOW], { resource: { policyClass: 'resource', policy: { name: 'resource', document: DENY } } }));
    expect(d6.observation).toMatchObject({ kind: 'invalid-input', issues: [{ code: 'principal-element' }] });
    const d5 = await evaluator.evaluate(call([ALLOW], {}, 'arn:aws:iam::111111111111:usr/alice'));
    expect(d5.observation).toMatchObject({ kind: 'invalid-input', issues: [{ code: 'request-principal' }] });
    const unsupported = await evaluator.evaluate(call([{ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 'sqs:SendMessage', Resource: 'arn:aws:sqs:us-east-1:111111111111:${aws:username}' }] }]));
    expect(unsupported.observation).toMatchObject({ kind: 'unsupported', issues: [{ code: 'policy-variable' }] });
    expect(evaluator.started).toBe(started);
  });

  it('refuses a call that violates the contract, and an oversized call, without evaluating', async () => {
    const bad = await evaluator.evaluate({ ...call([ALLOW]), mode: 'Discovery' } as unknown as EvaluatorCall);
    expect(bad.observation).toMatchObject({ kind: 'invalid-input', issues: [{ code: 'call-contract' }] });
    const small = new WorkerEvaluator({ workerUrl: DIST_WORKER, maxCallBytes: 64 });
    expect((await small.evaluate(call([ALLOW]))).observation).toMatchObject({ kind: 'operational-error', code: 'oversize-input' });
    expect(small.started).toBe(0);
    await small.dispose();
  });

  it('serialises concurrent calls on one worker', async () => {
    const runs = await Promise.all([evaluator.evaluate(call([ALLOW])), evaluator.evaluate(call([ALLOW, DENY])), evaluator.evaluate(call([]))]);
    expect(runs.map((r) => (r.observation.kind === 'evaluated' ? r.observation.decision : r.observation.kind))).toEqual(['Allowed', 'ExplicitlyDenied', 'ImplicitlyDenied']);
  });
});

describe('operational failures are errors, never decisions', () => {
  const cases: [string, string, Partial<ConstructorParameters<typeof WorkerEvaluator>[0]>, string][] = [
    ['a hanging worker', '', { deadlineMs: 300 }, 'timeout'],
    ['an uncaught exception', "throw new Error('boom');", {}, 'worker-crash'],
    ['an exit', 'process.exit(3);', {}, 'worker-exit'],
    ['heap exhaustion', 'const a = []; for (;;) a.push(new Array(1e5).fill(Math.random()));', { resourceLimits: { maxOldGenerationSizeMb: 16, maxYoungGenerationSizeMb: 4 }, deadlineMs: 30_000 }, 'resource-limit'],
    // Arrays of this size pass the heap limits; a bounded loop, so that a missing check fails the test and not the machine.
    ['memory that the heap limits miss', 'const a = []; for (let i = 0; i < 150000; i++) { const x = new Array(1024); for (let j = 0; j < 1024; j++) x[j] = j + 0.5; a.push(x); }', { maxResidentGrowthBytes: 200 * 1024 * 1024, deadlineMs: 30_000 }, 'resource-limit'],
    ['an oversized reply', "parentPort.postMessage({ id: m.id, ok: true, response: 'x'.repeat(2 * 1024 * 1024) });", {}, 'oversize-response'],
    ['a non-JSON reply', "parentPort.postMessage({ id: m.id, ok: true, response: '{' });", {}, 'malformed-response'],
    ['a reply to another call', `parentPort.postMessage({ id: m.id + 1, ok: true, response: ${JSON.stringify(VALID)} });`, {}, 'malformed-response'],
    ['a reply violating the contract', `parentPort.postMessage({ id: m.id, ok: true, response: JSON.stringify({ kind: 'evaluated', decision: 'Maybe' }) });`, {}, 'malformed-response'],
    ['a worker claiming an operational result', `parentPort.postMessage({ id: m.id, ok: true, response: JSON.stringify({ kind: 'operational-error', code: 'timeout', message: '' }) });`, {}, 'malformed-response'],
    ['a reply that is not an object', 'parentPort.postMessage(42);', {}, 'malformed-response'],
  ];

  it('counts the growth during the call and not what the process already had', async () => {
    const bound = 80 * 1024 * 1024;
    expect(process.memoryUsage.rss()).toBeGreaterThan(bound);
    const evaluator = new WorkerEvaluator({ workerUrl: fakeWorker(`setTimeout(() => parentPort.postMessage({ id: m.id, ok: true, response: ${JSON.stringify(VALID)} }), 200);`), maxResidentGrowthBytes: bound });
    expect((await evaluator.evaluate(call([ALLOW]))).observation).toMatchObject({ kind: 'evaluated' });
    await evaluator.dispose();
  });

  it('stops watching the memory with the call, however it ended', async () => {
    const [started, stopped] = [vi.spyOn(globalThis, 'setInterval'), vi.spyOn(globalThis, 'clearInterval')];
    try {
      for (const body of [`parentPort.postMessage({ id: m.id, ok: true, response: ${JSON.stringify(VALID)} });`, 'process.exit(3);']) {
        const evaluator = new WorkerEvaluator({ workerUrl: fakeWorker(body) });
        await evaluator.evaluate(call([ALLOW]));
        await evaluator.dispose();
      }
      const watches = started.mock.results.map((r) => r.value as unknown);
      expect(watches).toHaveLength(2);
      expect(stopped.mock.calls.map(([handle]) => handle)).toEqual(watches);
    } finally {
      started.mockRestore();
      stopped.mockRestore();
    }
  });

  it.each(cases)('%s', async (_name, body, options, code) => {
    const evaluator = new WorkerEvaluator({ workerUrl: fakeWorker(body), ...options });
    const run = await evaluator.evaluate(call([ALLOW]));
    expect(EvaluatorRun.safeParse(run).success).toBe(true);
    expect(run.observation).toMatchObject({ kind: 'operational-error', code });
    await evaluator.dispose();
  });

  it('replaces a failed worker for the next call, and a disposed adapter refuses further calls', async () => {
    const evaluator = new WorkerEvaluator({ workerUrl: fakeWorker(`if (m.call.includes('"identity:1"')) process.exit(1); parentPort.postMessage({ id: m.id, ok: true, response: ${JSON.stringify(VALID)} });`) });
    expect((await evaluator.evaluate(call([ALLOW, DENY]))).observation).toMatchObject({ kind: 'operational-error', code: 'worker-exit' });
    expect((await evaluator.evaluate(call([ALLOW]))).observation).toMatchObject({ kind: 'evaluated', decision: 'Allowed' });
    expect(evaluator.started).toBe(2);
    await evaluator.dispose();
    expect((await evaluator.evaluate(call([ALLOW]))).observation).toMatchObject({ kind: 'operational-error', code: 'disposed' });
  });

  it('turns a worker-side failure report into an evaluator error, not a decision', async () => {
    const evaluator = new WorkerEvaluator({ workerUrl: fakeWorker("parentPort.postMessage({ id: m.id, ok: false, message: 'cannot evaluate' });") });
    expect((await evaluator.evaluate(call([ALLOW]))).observation).toEqual({ kind: 'evaluator-error', message: 'cannot evaluate' });
    await evaluator.dispose();
  });
});
