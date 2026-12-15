// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Evaluator worker entry (ESM, built to dist/adapters/iam-evaluator/worker.js).
 *
 * Receives one serialised EvaluatorCall at a time, re-validates it against
 * the contract, runs one Strict evaluation and replies with a serialised
 * observation. It has no file, network or process access of its own beyond
 * what the evaluator package does. The worker is a resource boundary, not a
 * security sandbox: inputs must be synthetic (threat model, NFR limits).
 */
import { parentPort } from 'node:worker_threads';
import { EvaluatorCall } from '../../domain/index.js';
import type { WorkerReply, WorkerRequest } from './protocol.js';
import { evaluateStrict } from './simulation.js';

const port = parentPort;
if (port === null) throw new Error('the evaluator worker must run in a worker thread');

port.on('message', (message: WorkerRequest) => {
  void (async (): Promise<void> => {
    const id = typeof message.id === 'number' ? message.id : -1;
    let reply: WorkerReply;
    try {
      const parsed = EvaluatorCall.safeParse(JSON.parse(message.call));
      if (!parsed.success) {
        reply = { id, ok: false, message: 'call violates the evaluator call contract' };
      } else {
        reply = { id, ok: true, response: JSON.stringify(await evaluateStrict(parsed.data)) };
      }
    } catch (error) {
      reply = { id, ok: false, message: error instanceof Error ? error.message.slice(0, 512) : 'worker failure' };
    }
    port.postMessage(reply);
  })();
});
