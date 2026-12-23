// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Records that a command that writes was run and how it ended (M6; SEC06).
 * The first record is written before any work: when it cannot be, the command
 * does not run. The last one is written whatever happened.
 */
import { randomBytes } from 'node:crypto';
import { openOperationLog, readOperatorFile } from '../adapters/index.js';
import { OPERATION_RECORD_SCHEMA, OperationRecord } from '../domain/index.js';
import { canonicalBytes, isSha256Hex, sha256Hex } from '../foundation/index.js';
import { buildIdentity } from './build-info.js';
import { declaredConfinement } from './declared-confinement.js';
import type { IngestOutcome } from './ingest.js';
import { CommandFailure } from './path-common.js';
import type { CommandOutcome } from './validate.js';
import { outputOf, workspaceProblem, type WorkspaceLocation } from './workspace.js';

/** Largest file that is read for its digest; the command has its own, smaller bounds. */
const MAX_DIGESTED_BYTES = 64 * 1024 * 1024;

export interface Operation {
  readonly command: OperationRecord['command'];
  readonly workspace: WorkspaceLocation;
  readonly run: string | null;
  /** The files it was given, by role; null for one that was not. */
  readonly files: Readonly<Record<string, string | null>>;
}
type Outcome = CommandOutcome | IngestOutcome;
type Ended = Extract<OperationRecord, { state: 'ended' }>;

async function digestOf(file: string): Promise<string | null> {
  const read = await readOperatorFile(file, MAX_DIGESTED_BYTES).catch(() => null);
  return read?.state === 'read' ? sha256Hex(read.bytes) : null;
}
/** The code of an issue when it is one, and never its text. */
function codeOf(issue: unknown): string {
  const code = typeof issue === 'object' && issue !== null && 'code' in issue ? issue.code : null;
  return typeof code === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/u.test(code) ? code : 'other';
}
function endingOf(outcome: Outcome | null): Pick<Ended, 'ending' | 'stage' | 'codes' | 'published'> {
  if (outcome === null) return { ending: 'internal-error', stage: null, codes: [], published: null };
  if (outcome.kind === 'published') {
    const id = outcome.summary['runId'];
    return { ending: 'completed', stage: null, codes: [], published: typeof id === 'string' && isSha256Hex(id) ? id : null };
  }
  const issues = 'issues' in outcome ? outcome.issues : [];
  return { ending: outcome.kind, stage: outcome.stage.slice(0, 64), codes: [...new Set(issues.map(codeOf))].slice(0, 32), published: null };
}

const refused = (stage: string, code: string, message: string): Extract<Outcome, { kind: 'store-error' }> & { issues: readonly unknown[] } => ({ kind: 'store-error', stage, issues: [{ code, message }] });

/** Runs `work` between its two records. `warn` gets one sentence when only the last one could not be written. */
export async function recorded<T extends Outcome>(operation: Operation, work: () => Promise<T>, warn: (message: string) => void): Promise<T | CommandOutcome> {
  const output = outputOf(operation.workspace);
  // The command itself refuses these places; no record is written there.
  if (output === null || (await workspaceProblem(operation.workspace)) !== null) return work();
  const started = new Date();
  const operationId = randomBytes(16).toString('hex');
  let write: (state: 'started' | 'ended', more: object) => Promise<void>;
  try {
    const common = {
      schema: OPERATION_RECORD_SCHEMA,
      operationId,
      command: operation.command,
      startedAt: started.toISOString(),
      build: await buildIdentity().catch(() => null),
      declaredConfinement: declaredConfinement(),
      run: operation.run !== null && isSha256Hex(operation.run) ? operation.run : null,
      files: await Promise.all(Object.entries(operation.files).flatMap(([role, file]) => (file === null ? [] : [digestOf(file).then((sha256) => ({ role, sha256 }))]))),
    };
    const log = await openOperationLog(output);
    write = async (state, more) => {
      const bytes = canonicalBytes(OperationRecord.parse({ ...common, state, ...more }));
      if (!bytes.ok) throw new Error(bytes.error);
      // Names in the order of time, for whoever lists the directory.
      await log.write(`${started.toISOString().replace(/[^0-9]/gu, '')}-${operationId}.${state}.json`, bytes.value);
    };
    await write('started', {});
  } catch (error) {
    if (error instanceof CommandFailure) return { kind: error.kind, stage: error.stage, issues: error.issues };
    return refused('operation-record', 'not-recorded', 'the start of the command could not be recorded in the output directory; nothing was run');
  }
  let outcome: T | null = null;
  try {
    outcome = await work();
    return outcome;
  } finally {
    try {
      await write('ended', { finishedAt: new Date().toISOString(), ...endingOf(outcome) });
    } catch {
      warn('the end of the command could not be recorded; what it published stands');
    }
  }
}
