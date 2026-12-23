// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Production evaluator adapter (M2b.3): implements the Evaluator port with a
 * bounded `worker_threads` worker.
 *
 * Order of work for one call:
 * 1. the call is validated against the contract (shape and bounds);
 * 2. every policy and the request principal are checked against the
 *    documented grammar (P5): invalid → `invalid-input`, valid but not
 *    modelled → `unsupported`; neither reaches the evaluator, so a typo can
 *    never make a Deny disappear (D1, D6);
 * 3. the serialised call is bounded (`maxCallBytes`) and sent to the worker;
 * 4. the reply is bounded (`maxResponseBytes`), parsed and validated against
 *    the observation contract before it is used.
 *
 * Operational failures (deadline, crash, exit, memory limit, oversized or
 * malformed reply, disposal) become `operational-error` observations. They
 * are never a decision and never a proof. After any failure the worker is
 * terminated and a new one is started for the next call. Calls are
 * serialised: one evaluation at a time per adapter.
 *
 * `resourceLimits` bound the worker's heap and stack; they are a resource
 * boundary, not a sandbox. Inputs must be synthetic. They miss some
 * allocations: with Node 26.14.0 a worker that keeps arrays of numbers of 8 KB
 * passes them by gigabytes. So the adapter also watches how much the memory of
 * the process has grown since the call was sent, and ends the worker past a
 * bound. That bound is above every other one: it decides only when they fail.
 */
import { Worker, type ResourceLimits } from 'node:worker_threads';
import { Buffer } from 'node:buffer';
import process from 'node:process';
import { canonicalDigest } from '../../foundation/index.js';
import {
  EVALUATION_LIMITS,
  EVALUATOR_RUN_SCHEMA,
  EvaluatorCall,
  EvaluatorObservation,
  type EvaluatorRun,
  type OperationalErrorCode,
  type ValidationIssue,
} from '../../domain/index.js';
import type { Evaluator } from '../../ports/index.js';
import { validateCall } from './policy-grammar.js';
import { ADAPTER_NAME, ADAPTER_VERSION, EVALUATOR_NAME, EVALUATOR_VERSION, type WorkerReply } from './protocol.js';

export const DEFAULT_RESOURCE_LIMITS: Readonly<Required<Pick<ResourceLimits, 'maxOldGenerationSizeMb' | 'maxYoungGenerationSizeMb' | 'codeRangeSizeMb' | 'stackSizeMb'>>> = Object.freeze({
  maxOldGenerationSizeMb: 256,
  maxYoungGenerationSizeMb: 32,
  codeRangeSizeMb: 64,
  stackSizeMb: 4,
});

/** Growth of the resident memory of the process during one call, above the sum of the limits of the worker. */
export const MAX_RESIDENT_GROWTH_BYTES = 512 * 1024 * 1024;
const MEMORY_CHECK_MS = 25;

export interface WorkerEvaluatorOptions {
  /** Worker module (ESM). Default: the built `worker.js` next to this module. */
  readonly workerUrl?: URL;
  /** Deadline of one evaluation, including a worker start (ms). */
  readonly deadlineMs?: number;
  readonly resourceLimits?: ResourceLimits;
  readonly maxResidentGrowthBytes?: number;
  readonly maxCallBytes?: number;
  readonly maxResponseBytes?: number;
}

type Exchange = { readonly ok: true; readonly observation: EvaluatorObservation } | { readonly ok: false; readonly code: OperationalErrorCode; readonly message: string };

export class WorkerEvaluator implements Evaluator {
  private readonly workerUrl: URL;
  private readonly deadlineMs: number;
  private readonly resourceLimits: ResourceLimits;
  private readonly maxResidentGrowthBytes: number;
  private readonly maxCallBytes: number;
  private readonly maxResponseBytes: number;
  private worker: Worker | null = null;
  private disposed = false;
  private nextId = 1;
  private chain: Promise<unknown> = Promise.resolve();
  /** Workers started so far (diagnostics: restarts after failures). */
  started = 0;

  constructor(options: WorkerEvaluatorOptions = {}) {
    this.workerUrl = options.workerUrl ?? new URL('./worker.js', import.meta.url);
    this.deadlineMs = options.deadlineMs ?? 15_000;
    this.resourceLimits = { ...DEFAULT_RESOURCE_LIMITS, ...(options.resourceLimits ?? {}) };
    this.maxResidentGrowthBytes = options.maxResidentGrowthBytes ?? MAX_RESIDENT_GROWTH_BYTES;
    this.maxCallBytes = Math.min(options.maxCallBytes ?? EVALUATION_LIMITS.maxCallBytes, EVALUATION_LIMITS.maxCallBytes);
    this.maxResponseBytes = Math.min(options.maxResponseBytes ?? EVALUATION_LIMITS.maxResponseBytes, EVALUATION_LIMITS.maxResponseBytes);
  }

  evaluate(call: EvaluatorCall): Promise<EvaluatorRun> {
    const next = this.chain.then(() => this.evaluateNow(call));
    this.chain = next.catch(() => undefined);
    return next;
  }

  async dispose(): Promise<void> {
    this.disposed = true;
    await this.stop();
  }

  private run(callDigest: string | null, observation: EvaluatorObservation): EvaluatorRun {
    return {
      schema: EVALUATOR_RUN_SCHEMA,
      evaluator: { name: EVALUATOR_NAME, version: EVALUATOR_VERSION },
      adapter: { name: ADAPTER_NAME, version: ADAPTER_VERSION },
      mode: 'Strict',
      callDigest,
      observation,
    };
  }

  private async evaluateNow(input: EvaluatorCall): Promise<EvaluatorRun> {
    if (this.disposed) return this.run(null, { kind: 'operational-error', code: 'disposed', message: 'the evaluator was disposed' });
    const parsed = EvaluatorCall.safeParse(input);
    if (!parsed.success) {
      return this.run(null, {
        kind: 'invalid-input',
        issues: [{ code: 'call-contract', policyClass: null, policyName: null, path: parsed.error.issues[0]?.path.join('/').slice(0, 512) ?? null, message: (parsed.error.issues[0]?.message ?? 'invalid call').slice(0, EVALUATION_LIMITS.maxMessageLength) }],
      });
    }
    const call = parsed.data;
    const digest = canonicalDigest(call);
    const callDigest = digest.ok ? digest.value : null;
    const issues = validateCall(call);
    const strip = (i: (typeof issues)[number]): ValidationIssue => ({ code: i.code, policyClass: i.policyClass, policyName: i.policyName, path: i.path, message: i.message });
    const invalid = issues.filter((i) => i.verdict === 'invalid');
    if (invalid.length > 0) return this.run(callDigest, { kind: 'invalid-input', issues: invalid.map(strip) });
    if (issues.length > 0) return this.run(callDigest, { kind: 'unsupported', issues: issues.map(strip) });
    const text = JSON.stringify(call);
    if (Buffer.byteLength(text, 'utf8') > this.maxCallBytes) {
      return this.run(callDigest, { kind: 'operational-error', code: 'oversize-input', message: `serialised call exceeds ${String(this.maxCallBytes)} bytes` });
    }
    const exchange = await this.exchange(text);
    return this.run(callDigest, exchange.ok ? exchange.observation : { kind: 'operational-error', code: exchange.code, message: exchange.message.slice(0, EVALUATION_LIMITS.maxMessageLength) });
  }

  private start(): Worker {
    const worker = new Worker(this.workerUrl, { resourceLimits: this.resourceLimits, stdout: true, stderr: true });
    // Output of the evaluator is not evidence; drain it so the worker never blocks.
    worker.stdout.resume();
    worker.stderr.resume();
    worker.unref();
    this.started++;
    this.worker = worker;
    return worker;
  }

  private async stop(): Promise<void> {
    const worker = this.worker;
    this.worker = null;
    if (worker !== null) await worker.terminate();
  }

  private exchange(text: string): Promise<Exchange> {
    const worker = this.worker ?? this.start();
    const id = this.nextId++;
    return new Promise<Exchange>((resolve) => {
      let settled = false;
      const finish = (result: Exchange, restart: boolean): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        clearInterval(memory);
        worker.off('message', onMessage);
        worker.off('error', onError);
        worker.off('exit', onExit);
        if (restart && this.worker === worker) {
          this.worker = null;
          void worker.terminate();
        }
        resolve(result);
      };
      const onMessage = (reply: unknown): void => {
        const result = this.readReply(id, reply);
        // A malformed or oversized reply leaves the worker in an unknown state: replace it.
        finish(result, !result.ok);
      };
      const onError = (error: Error & { code?: string }): void => {
        const code: OperationalErrorCode = error.code === 'ERR_WORKER_OUT_OF_MEMORY' ? 'resource-limit' : 'worker-crash';
        finish({ ok: false, code, message: `${error.name}: ${error.message}` }, true);
      };
      const onExit = (exitCode: number): void => {
        finish({ ok: false, code: 'worker-exit', message: `worker exited with code ${String(exitCode)}` }, true);
      };
      const timer = setTimeout(() => {
        finish({ ok: false, code: 'timeout', message: `no reply within ${String(this.deadlineMs)} ms` }, true);
      }, this.deadlineMs);
      const before = process.memoryUsage.rss();
      const memory = setInterval(() => {
        if (process.memoryUsage.rss() - before > this.maxResidentGrowthBytes) finish({ ok: false, code: 'resource-limit', message: `the process grew by more than ${String(this.maxResidentGrowthBytes)} bytes during the call` }, true);
      }, MEMORY_CHECK_MS);
      worker.on('message', onMessage);
      worker.on('error', onError);
      worker.on('exit', onExit);
      worker.postMessage({ id, call: text });
    });
  }

  private readReply(id: number, reply: unknown): Exchange {
    if (typeof reply !== 'object' || reply === null) return { ok: false, code: 'malformed-response', message: 'reply is not an object' };
    const r = reply as Partial<WorkerReply> & { response?: unknown; message?: unknown };
    if (r.id !== id) return { ok: false, code: 'malformed-response', message: 'reply does not answer this call' };
    if (r.ok === false) return { ok: true, observation: { kind: 'evaluator-error', message: typeof r.message === 'string' ? r.message.slice(0, EVALUATION_LIMITS.maxMessageLength) : 'worker failure' } };
    if (r.ok !== true || typeof r.response !== 'string') return { ok: false, code: 'malformed-response', message: 'reply has no response text' };
    if (Buffer.byteLength(r.response, 'utf8') > this.maxResponseBytes) return { ok: false, code: 'oversize-response', message: `reply exceeds ${String(this.maxResponseBytes)} bytes` };
    let value: unknown;
    try {
      value = JSON.parse(r.response);
    } catch {
      return { ok: false, code: 'malformed-response', message: 'reply is not JSON' };
    }
    const parsed = EvaluatorObservation.safeParse(value);
    if (!parsed.success) return { ok: false, code: 'malformed-response', message: `reply violates the observation contract: ${parsed.error.issues[0]?.message ?? ''}` };
    // The worker reports evaluator results only; operational errors are the adapter's to decide.
    if (parsed.data.kind === 'operational-error' || parsed.data.kind === 'unsupported') return { ok: false, code: 'malformed-response', message: `worker may not report ${parsed.data.kind}` };
    return { ok: true, observation: parsed.data };
  }
}
