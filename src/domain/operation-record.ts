// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * What a command that writes leaves behind about itself (M6; SEC06): one
 * record when it starts and one when it ends, also when it published
 * nothing. A start without an end is a command that was stopped.
 *
 * A record is never an input of anything. It holds no argument, path, message
 * or received value, and nothing shows that it was not changed.
 */
import { z } from 'zod';
import { DeclaredConfinement } from './analysis-run.js';
import { BuildIdentity } from './path.js';
import { Sha256Hex, Timestamp } from './primitives.js';

export const OPERATION_RECORD_SCHEMA = 'stratovigil.operation-record/v0.1';
export const OPERATION_COMMANDS = ['ingest', 'validate', 'verify', 'classify', 'classify-path', 'import-exposure'] as const;

const common = {
  schema: z.literal(OPERATION_RECORD_SCHEMA),
  /** The same in both records of one command. */
  operationId: z.string().regex(/^[0-9a-f]{32}$/u),
  command: z.enum(OPERATION_COMMANDS),
  startedAt: Timestamp,
  /** What ran: the product and its built modules; null when they could not be read. */
  build: z.union([BuildIdentity, z.null()]),
  declaredConfinement: DeclaredConfinement,
  /** The run it was given; null when there was none or it was not a run id. */
  run: z.union([Sha256Hex, z.null()]),
  /** The files it was given, as they were when it started; null for one that could not be read. */
  files: z.array(z.strictObject({ role: z.string().min(1).max(64), sha256: z.union([Sha256Hex, z.null()]) })).max(16),
};

export const OperationRecord = z.discriminatedUnion('state', [
  z.strictObject({ ...common, state: z.literal('started') }),
  z.strictObject({
    ...common,
    state: z.literal('ended'),
    finishedAt: Timestamp,
    ending: z.enum(['completed', 'input-error', 'store-error', 'internal-error']),
    /** Where it stopped; null when it completed. */
    stage: z.union([z.string().max(64), z.null()]),
    /** Codes only: a message may hold a value of the input. */
    codes: z.array(z.string().max(64)).max(32),
    published: z.union([Sha256Hex, z.null()]),
  }),
]);
export type OperationRecord = z.infer<typeof OperationRecord>;
