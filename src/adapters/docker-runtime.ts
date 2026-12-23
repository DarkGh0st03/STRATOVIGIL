// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * ContainerRuntime over the `docker` command line client (M6). Arguments are
 * passed as an array and never through a shell. It is imported only by the
 * confined profile, by path: it is not part of the adapters' index, and no
 * command of the product reaches it.
 */
import { spawn } from 'node:child_process';
import type { AttachedOutput, AttachOptions, ContainerRuntime, EngineDescription } from '../ports/container-runtime.js';

/** A single step of the engine that takes longer than this has failed. The run itself is bounded by the caller. */
const STEP_TIMEOUT_MS = 60_000;
const MAX_STEP_OUTPUT_BYTES = 16 * 1024 * 1024;

export class DockerError extends Error {
  override readonly name = 'DockerError';
  /** True when the client could not be started at all. */
  readonly unavailable: boolean;
  constructor(message: string, unavailable: boolean) {
    super(message);
    this.unavailable = unavailable;
  }
}

interface Finished {
  readonly code: number | null;
  readonly output: AttachedOutput;
}

function execute(executable: string, args: readonly string[], options: AttachOptions, timeoutMs?: number): Promise<Finished> {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, ...(timeoutMs === undefined ? {} : { timeout: timeoutMs, killSignal: 'SIGKILL' as const }) });
    const chunks = { stdout: [] as Buffer[], stderr: [] as Buffer[] };
    let overflow = false;
    for (const name of ['stdout', 'stderr'] as const) {
      let size = 0;
      child[name].on('data', (chunk: Buffer) => {
        const kept = chunk.subarray(0, Math.max(0, options.maxStreamBytes - size));
        size += chunk.byteLength;
        if (kept.byteLength > 0) chunks[name].push(kept);
        if (size > options.maxStreamBytes && !overflow) {
          overflow = true;
          options.onOverflow();
        }
      });
    }
    child.on('error', (error) => {
      reject(new DockerError(`the container engine client cannot be started: ${error.message}`, true));
    });
    child.on('close', (code) => {
      resolve({ code, output: { stdout: Buffer.concat(chunks.stdout).toString('utf8'), stderr: Buffer.concat(chunks.stderr).toString('utf8'), overflow } });
    });
  });
}

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const record = (value: unknown): Record<string, unknown> => (isRecord(value) ? value : {});
const text = (value: unknown): string => (typeof value === 'string' ? value : '');

export class DockerRuntime implements ContainerRuntime {
  private readonly executable: string;

  constructor(executable = 'docker') {
    this.executable = executable;
  }

  private async step(args: readonly string[]): Promise<string> {
    const { code, output } = await execute(this.executable, args, { maxStreamBytes: MAX_STEP_OUTPUT_BYTES, onOverflow: () => undefined }, STEP_TIMEOUT_MS);
    if (code !== 0 || output.overflow) {
      const reason = code === null ? 'it did not answer in time' : output.overflow ? 'its answer is too long' : output.stderr.trim().slice(0, 2_000);
      throw new DockerError(`docker ${args.slice(0, 2).join(' ')} failed: ${reason}`, false);
    }
    return output.stdout;
  }

  private async one(args: readonly string[]): Promise<unknown> {
    const parsed: unknown = JSON.parse(await this.step(args));
    if (!Array.isArray(parsed) || parsed.length !== 1) throw new DockerError(`docker ${args.slice(0, 2).join(' ')} did not describe exactly one object`, false);
    return parsed[0];
  }

  async describe(): Promise<EngineDescription> {
    const [versionText, infoText] = await Promise.all([this.step(['version', '--format', '{{json .}}']), this.step(['info', '--format', '{{json .}}'])]);
    const version = record(JSON.parse(versionText));
    const info = record(JSON.parse(infoText));
    return {
      clientVersion: text(record(version['Client'])['Version']),
      serverVersion: text(record(version['Server'])['Version']),
      osType: text(info['OSType']),
      operatingSystem: text(info['OperatingSystem']),
      kernelVersion: text(info['KernelVersion']),
      cgroupVersion: text(info['CgroupVersion']),
      storageDriver: text(info['Driver']),
      securityOptions: Array.isArray(info['SecurityOptions']) ? info['SecurityOptions'].map(text) : [],
    };
  }

  inspectImage(reference: string): Promise<unknown> {
    return this.one(['image', 'inspect', reference]);
  }

  async create(args: readonly string[]): Promise<string> {
    const id = (await this.step(['create', ...args])).trim();
    if (!/^[0-9a-f]{64}$/.test(id)) throw new DockerError('docker create did not answer with a container id', false);
    return id;
  }

  inspect(id: string): Promise<unknown> {
    return this.one(['container', 'inspect', id]);
  }

  async start(id: string, options: AttachOptions): Promise<AttachedOutput> {
    // The client's exit code repeats the one of the container; the caller reads it from `inspect`.
    return (await execute(this.executable, ['start', '--attach', id], options)).output;
  }

  async kill(id: string): Promise<void> {
    await this.step(['kill', id]);
  }

  async remove(id: string): Promise<void> {
    await this.step(['rm', '--force', '--volumes', id]);
  }

  async list(label: string): Promise<readonly string[]> {
    return (await this.step(['ps', '--all', '--quiet', '--no-trunc', '--filter', `label=${label}`])).split('\n').filter((line) => line !== '');
  }
}
