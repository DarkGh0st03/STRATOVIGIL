// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Shared harness of the M3 tests: copies of the frozen T1 fixtures (the
 * originals are never written), real ingest and validate runs with the
 * production worker from the ESM build, and readers for published path runs.
 * Variants are built by editing a copy, so that the frozen fixtures and the
 * frozen expected outcomes stay as they were committed.
 */
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FsArtifactStore, WorkerEvaluator } from '../../src/adapters/index.js';
import { ingest } from '../../src/application/ingest.js';
import { validate, type CommandOutcome, type ValidateOptions } from '../../src/application/validate.js';
import type { CanonicalRef, PathRunManifest } from '../../src/domain/index.js';
import type { Evaluator } from '../../src/ports/index.js';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const M3_FIXTURES = path.join(ROOT, 'test', 'fixtures', 'm3');
export const SCENARIOS = ['t1a', 't1b', 't1c', 't1d'] as const;
export type Scenario = (typeof SCENARIOS)[number];
export const DIST_WORKER = new URL('../../dist/adapters/iam-evaluator/worker.js', import.meta.url);

export function requireBuild(): void {
  if (!existsSync(fileURLToPath(DIST_WORKER))) throw new Error('dist/adapters/iam-evaluator/worker.js is missing: run `npm run build` first');
}

export const workerFactory = (deadlineMs: number): Evaluator => new WorkerEvaluator({ workerUrl: DIST_WORKER, deadlineMs });

export interface Expected {
  readonly requestConclusion: string;
  readonly denyBasis: string | null;
  readonly requestBlockers: readonly string[];
  readonly engineLabel: string;
  readonly certificate: { kind: string; refutation?: string } | null;
  readonly verificationStatus: string;
  readonly exposedBeforeVerification: { label: string; provisional: boolean; blocker: string | null };
  readonly exposedAfterVerification: { label: string; provisional: boolean; blocker: string | null };
}

export function expectedOutcomes(): Record<Scenario, Expected> {
  const file = JSON.parse(readFileSync(path.join(M3_FIXTURES, 'expected-outcomes.v0.1.json'), 'utf8')) as { scenarios: Record<Scenario, Expected> };
  return file.scenarios;
}

export class Scratch {
  readonly dir: string;
  private counter = 0;
  constructor(prefix: string) {
    this.dir = mkdtempSync(path.join(os.tmpdir(), `stratovigil-${prefix}-`));
  }
  fresh(name: string): string {
    this.counter += 1;
    return path.join(this.dir, `${String(this.counter)}-${name}`);
  }
  dispose(): void {
    rmSync(this.dir, { recursive: true, force: true });
  }
}

type Json = Record<string, unknown>;
export interface FixtureEdit {
  bundle?: (bundle: Json & { observations: Json[] }) => void;
  candidates?: (candidates: Json & { candidates: Json[] }) => void;
  spec?: (spec: Json) => void;
  files?: Record<string, string>;
}

/** A copy of a frozen T1 fixture, optionally edited. */
export function fixtureCopy(scratch: Scratch, scenario: Scenario, edit: FixtureEdit = {}): string {
  const dir = scratch.fresh(`fixture-${scenario}`);
  cpSync(path.join(M3_FIXTURES, scenario), dir, { recursive: true });
  const rewrite = (file: string, fn: ((v: never) => void) | undefined): void => {
    if (fn === undefined) return;
    const p = path.join(dir, file);
    const value = JSON.parse(readFileSync(p, 'utf8')) as never;
    fn(value);
    writeFileSync(p, `${JSON.stringify(value, null, 2)}\n`);
  };
  rewrite('bundle.json', edit.bundle);
  rewrite('candidates.json', edit.candidates);
  rewrite('validation-spec.json', edit.spec);
  for (const [name, content] of Object.entries(edit.files ?? {})) writeFileSync(path.join(dir, name), content);
  return dir;
}

export interface Published {
  readonly runId: string;
  readonly semanticDigest: string;
  readonly engineLabel: string;
  readonly exposed: { label: string; provisional: boolean; blocker: string | null };
  readonly blockers: string[];
  readonly outputs: Record<string, string>;
  readonly [k: string]: unknown;
}

export function summaryOf(outcome: CommandOutcome): Published {
  if (outcome.kind !== 'published') throw new Error(`expected a published run, got ${JSON.stringify(outcome)}`);
  return outcome.summary as unknown as Published;
}

export async function ingestFixture(fixture: string, workspace: string): Promise<string> {
  const outcome = await ingest({ fixture, config: path.join(fixture, 'ingest-config.json'), candidates: path.join(fixture, 'candidates.json'), workspace });
  if (outcome.kind !== 'published') throw new Error(`ingest failed: ${JSON.stringify(outcome)}`);
  return (outcome.summary as { runId: string }).runId;
}

export interface Validated {
  readonly workspace: string;
  readonly fixture: string;
  readonly ingestRun: string;
  readonly outcome: CommandOutcome;
}

/** Ingest of a fixture directory into a fresh workspace, then validate with the production worker. */
export async function ingestAndValidate(scratch: Scratch, fixture: string, overrides: Partial<ValidateOptions> = {}): Promise<Validated> {
  const workspace = scratch.fresh('ws');
  const ingestRun = await ingestFixture(fixture, workspace);
  const outcome = await validate({ workspace, run: ingestRun, spec: path.join(fixture, 'validation-spec.json'), evaluatorFactory: workerFactory, ...overrides });
  return { workspace, fixture, ingestRun, outcome };
}

/** Reads a published path run and its outputs by role (parsed JSON). */
export async function readPathRun(workspace: string, runId: string): Promise<{ manifest: PathRunManifest; outputs: Map<string, { ref: CanonicalRef; value: unknown }> }> {
  const store = await FsArtifactStore.open(workspace);
  try {
    const run = await store.readRun(runId);
    if (!run.ok) throw new Error(run.error.message);
    const manifest = run.value.manifest as PathRunManifest;
    const outputs = new Map<string, { ref: CanonicalRef; value: unknown }>();
    for (const o of manifest.semantic.outputs) {
      const bytes = await store.read(o.ref);
      if (!bytes.ok) throw new Error(bytes.error.message);
      outputs.set(o.role, { ref: o.ref, value: JSON.parse(Buffer.from(bytes.value).toString('utf8')) as unknown });
    }
    return { manifest, outputs };
  } finally {
    await store.dispose();
  }
}
