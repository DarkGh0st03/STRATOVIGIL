// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Port of the container engine used by the confined profile (M6). It carries
 * out single steps and draws no conclusion: what may run, and whether the
 * effective settings are the required ones, is decided by the caller.
 */

export interface EngineDescription {
  readonly clientVersion: string;
  readonly serverVersion: string;
  readonly osType: string;
  readonly operatingSystem: string;
  readonly kernelVersion: string;
  readonly cgroupVersion: string;
  readonly storageDriver: string;
  readonly securityOptions: readonly string[];
}

export interface AttachedOutput {
  readonly stdout: string;
  readonly stderr: string;
  /** True when a stream passed `maxStreamBytes`; what follows was dropped. */
  readonly overflow: boolean;
  /** Exit code of the client that carried the output, or null. Another one than that of the container means that output may be missing. */
  readonly clientCode: number | null;
}

export interface AttachOptions {
  readonly maxStreamBytes: number;
  /** Called once, as soon as a stream passes the bound. */
  readonly onOverflow: () => void;
}

/** Every method rejects when the engine cannot do what was asked. */
export interface ContainerRuntime {
  describe(): Promise<EngineDescription>;
  /** The engine's own description of a local image; never downloads one. */
  inspectImage(reference: string): Promise<unknown>;
  /** Creates a container without starting it; returns its id. */
  create(args: readonly string[]): Promise<string>;
  inspect(id: string): Promise<unknown>;
  /** Starts a created container and returns its output when it has ended. */
  start(id: string, options: AttachOptions): Promise<AttachedOutput>;
  kill(id: string): Promise<void>;
  remove(id: string): Promise<void>;
  /** Ids of all containers, running or not, that carry the label. */
  list(label: string): Promise<readonly string[]>;
}
