// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `verify` command over any run that has something to verify: a validate run
 * or a classify run. Which of the two it is comes from the stored manifest,
 * never from the caller. The engine is not reachable from this module.
 */
import { FsArtifactStore, WorkerEvaluator } from '../adapters/index.js';
import { ANALYSIS_RUN_SCHEMA, type BuildIdentity } from '../domain/index.js';
import type { Evaluator } from '../ports/index.js';
import { CLASSIFICATION_EVALUATION_DEADLINE_MS } from './analysis-run.js';
import { classificationBuildIdentity } from './build-info.js';
import { CommandFailure, fail } from './path-common.js';
import type { CommandOutcome } from './validate.js';
import { verifyClassificationRun } from './verify-classification-run.js';
import { verify } from './verify.js';
import { workspaceProblem } from './workspace.js';

export interface VerifyRunOptions {
  readonly workspace: string;
  readonly run: string;
  /** Test seams: the evaluator (disposed here) and the running build of classifications. */
  readonly evaluatorFactory?: (deadlineMs: number) => Evaluator;
  readonly classificationBuild?: BuildIdentity;
}

export async function verifyRun(options: VerifyRunOptions): Promise<CommandOutcome> {
  const started = new Date();
  const problem = await workspaceProblem(options.workspace);
  if (problem !== null) return { kind: 'input-error', stage: 'workspace', issues: [problem] };
  let store: FsArtifactStore;
  try {
    store = await FsArtifactStore.open(options.workspace);
  } catch (error) {
    return { kind: 'store-error', stage: 'workspace', issues: [{ message: error instanceof Error ? error.message : String(error) }] };
  }
  try {
    const run = await store.readRun(options.run);
    if (!run.ok) return fail('store-error', 'run', { code: run.error.code, message: run.error.message });
    if (run.value.manifest.schema !== ANALYSIS_RUN_SCHEMA) return await verify({ workspace: options.workspace, run: options.run, ...(options.evaluatorFactory === undefined ? {} : { evaluatorFactory: options.evaluatorFactory }) });
    const build = options.classificationBuild ?? (await classificationBuildIdentity());
    const evaluator = options.evaluatorFactory === undefined ? new WorkerEvaluator({ deadlineMs: CLASSIFICATION_EVALUATION_DEADLINE_MS }) : options.evaluatorFactory(CLASSIFICATION_EVALUATION_DEADLINE_MS);
    try {
      return { kind: 'published', summary: await verifyClassificationRun(store, options.run, evaluator, build, started) };
    } finally {
      await evaluator.dispose();
    }
  } catch (error) {
    if (error instanceof CommandFailure) return { kind: error.kind, stage: error.stage, issues: error.issues };
    throw error;
  } finally {
    await store.dispose();
  }
}
