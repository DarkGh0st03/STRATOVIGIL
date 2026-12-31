// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * One confined run (M6): create, compare, start, bound, stop, remove. The
 * container is started only when the settings the engine reports are those of
 * the profile. There is no option that skips a step and no fallback to a run
 * without confinement.
 */
import { randomBytes } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import type { ContainerRuntime, EngineDescription } from '../../ports/container-runtime.js';
import { CONFINED_LABEL, changedSettings, createArguments, differences, effectiveConfiguration, imageEnvironment, imageProblems, type ConfinementLimits, type ContainerSpec } from './profile.js';

/**
 * How a started run ended. Only `exited` lets the command speak for itself:
 * after any other ending nothing it wrote or printed may be used.
 */
/** What a workspace in use has too much of: what is in it, or what its disk lost, perhaps to another program. */
export type Excess = 'output-limit' | 'disk-space';
export type Ending = 'exited' | 'timeout' | 'out-of-memory' | Excess | 'interrupted' | 'killed' | 'output-lost';

export interface ConfinedRequest {
  readonly image: string;
  /** Digest of the product build the image must hold. */
  readonly distribution: string;
  readonly argv: readonly string[];
  readonly input: string;
  readonly workspace: string | null;
  readonly user: string;
  readonly limits: ConfinementLimits;
  /** True while the workspace is within its bounds; called again and again during the run and once after it. */
  readonly excess: () => Promise<Excess | null>;
  readonly signal?: AbortSignal;
}

export interface ConfinedRun {
  readonly ending: Ending;
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly engine: EngineDescription;
  readonly effective: Record<string, unknown>;
  /** Names of the settings that the engine reports otherwise after the run. A run with one speaks for nothing. */
  readonly changed: readonly string[];
  readonly wallMs: number;
  readonly removed: boolean;
  /** Containers of earlier runs that were still there when this one began. They are not touched. */
  readonly leftovers: readonly string[];
}

/** The profile could not be applied: nothing was started. */
export class ConfinementRefused extends Error {
  override readonly name = 'ConfinementRefused';
  readonly reasons: readonly string[];
  constructor(reasons: readonly string[]) {
    super(reasons.join('; '));
    this.reasons = reasons;
  }
}

const POLL_MS = 200;
/** How long the engine has to end a container that was killed. */
const KILL_GRACE_MS = 30_000;

const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));
const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null;
const stateOf = (container: unknown): Record<string, unknown> => {
  const state = isRecord(container) ? container['State'] : undefined;
  return isRecord(state) ? state : {};
};

async function attempt<T>(what: Promise<T>): Promise<T> {
  try {
    return await what;
  } catch (error) {
    throw new ConfinementRefused([messageOf(error)]);
  }
}

export async function executeConfined(runtime: ContainerRuntime, request: ConfinedRequest): Promise<ConfinedRun> {
  const engine = await attempt(runtime.describe());
  if (engine.osType !== 'linux') throw new ConfinementRefused(['the engine does not run Linux containers']);
  if (!engine.securityOptions.some((option) => option.startsWith('name=seccomp'))) throw new ConfinementRefused(['the engine does not support seccomp']);
  const image = await attempt(runtime.inspectImage(request.image));
  const problems = imageProblems(image, request.image, request.distribution);
  if (problems.length > 0) throw new ConfinementRefused(problems);
  const leftovers = await attempt(runtime.list(CONFINED_LABEL));

  const spec: ContainerSpec = { ...request, imageEnvironment: imageEnvironment(image), run: randomBytes(16).toString('hex') };
  const id = await attempt(runtime.create(createArguments(spec)));
  let removed = false;
  const remove = async (): Promise<void> => {
    if (!removed) removed = await runtime.remove(id).then(() => true, () => false);
  };
  try {
    const before = await attempt(runtime.inspect(id));
    const found = differences(before, spec);
    if (found.length > 0) throw new ConfinementRefused(found);
    if (request.signal?.aborted === true) throw new ConfinementRefused(['interrupted before the start']);
    const run = await supervise(runtime, id, request);
    const after = await runtime.inspect(id);
    const state = stateOf(after);
    const { StartedAt: started, Error: startError } = state;
    // The engine gives year 1 for a container that never ran.
    if (typeof started !== 'string' || started.startsWith('0001-') || (typeof startError === 'string' && startError !== '')) {
      throw new ConfinementRefused([`the container did not start: ${typeof startError === 'string' ? startError : ''} ${run.stderr.trim().slice(0, 500)}`.trim()]);
    }
    const effective = effectiveConfiguration(before, spec);
    const changed = changedSettings(before, after, spec);
    const exitCode = typeof state['ExitCode'] === 'number' ? state['ExitCode'] : -1;
    const ended = state['Running'] === false && changed.length === 0 && exitCode >= 0 && exitCode < 128;
    const ending: Ending = run.stopped ?? (state['OOMKilled'] === true ? 'out-of-memory' : (await request.excess()) ?? (!ended ? 'killed' : run.clientCode === exitCode ? 'exited' : 'output-lost'));
    await remove();
    return { ending, exitCode, stdout: run.stdout, stderr: run.stderr, engine, effective, changed, wallMs: run.wallMs, removed, leftovers };
  } finally {
    await remove();
  }
}

/** Starts the container and returns when it has ended or was stopped by a bound. */
async function supervise(runtime: ContainerRuntime, id: string, request: ConfinedRequest): Promise<{ stopped: Ending | null; stdout: string; stderr: string; clientCode: number | null; wallMs: number }> {
  const progress: { stopped: Ending | null; finished: boolean } = { stopped: null, finished: false };
  let release: () => void = () => undefined;
  const killed = new Promise<void>((resolve) => { release = resolve; });
  const stop = (why: Ending): void => {
    if (progress.stopped !== null || progress.finished) return;
    progress.stopped = why;
    // A container that ends by itself in this moment cannot be killed; `inspect` tells afterwards.
    void runtime.kill(id).catch(() => undefined).then(() => sleep(KILL_GRACE_MS, undefined, { ref: false })).then(release);
  };
  const startedAt = performance.now();
  const deadline = setTimeout(() => { stop('timeout'); }, request.limits.wallMs);
  const interrupt = (): void => { stop('interrupted'); };
  request.signal?.addEventListener('abort', interrupt, { once: true });
  const over = new AbortController();
  // A workspace that cannot be measured is not within its bounds.
  const excess = (): Promise<Excess | null> => request.excess().catch(() => 'output-limit');
  const watch = (async () => {
    while (await sleep(POLL_MS, true, { signal: over.signal }).catch(() => false)) {
      const found = await excess();
      if (found !== null) stop(found);
    }
  })();
  try {
    const output = await Promise.race([
      runtime.start(id, { maxStreamBytes: request.limits.streamBytes, onOverflow: () => { stop('output-limit'); } }),
      killed.then(() => null),
    ]);
    progress.finished = true;
    return { stopped: progress.stopped, stdout: output?.stdout ?? '', stderr: output?.stderr ?? '', clientCode: output?.clientCode ?? null, wallMs: Math.round(performance.now() - startedAt) };
  } finally {
    progress.finished = true;
    clearTimeout(deadline);
    request.signal?.removeEventListener('abort', interrupt);
    over.abort();
    await watch;
  }
}
