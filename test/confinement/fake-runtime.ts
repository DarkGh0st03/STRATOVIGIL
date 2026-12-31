// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * A container engine that starts nothing. It answers `inspect` as Docker
 * Engine does on cgroup v2 for the arguments it was given, and a test changes that
 * answer or decides what the "container" does.
 */
import { DISTRIBUTION_LABEL } from '../../src/application/confinement/profile.js';
import type { AttachedOutput, AttachOptions, ContainerRuntime, EngineDescription } from '../../src/ports/container-runtime.js';

export type Json = Record<string, unknown>;
export const IMAGE = `sha256:${'1'.repeat(64)}`;
export const DISTRIBUTION = '2'.repeat(64);
export const CONTAINER = '3'.repeat(64);
const PATH = 'PATH=/usr/local/bin:/usr/bin';

export interface Started {
  /** Host directories by the path the container would see. */
  readonly mounts: ReadonlyMap<string, string>;
  readonly argv: readonly string[];
  readonly options: AttachOptions;
  /** Resolves when the container is killed. */
  readonly killed: Promise<void>;
}

/** What `docker inspect` says about a container created with `args`. */
export function describeContainer(args: readonly string[]): Json {
  const values = new Map<string, string[]>();
  let i = 0;
  for (; args[i]?.startsWith('--') === true; i += 1) {
    const flag = args[i] ?? '';
    if (flag === '--read-only') values.set(flag, ['true']);
    else {
      i += 1;
      values.set(flag, [...(values.get(flag) ?? []), args[i] ?? '']);
    }
  }
  const [image, ...argv] = args.slice(i);
  const one = (flag: string): string => values.get(flag)?.[0] ?? '';
  const mounts = (values.get('--mount') ?? []).map((text) => new Map(text.split(',').map((part) => [part.split('=')[0] ?? '', part.split('=').slice(1).join('=')])));
  const [tmpfs = '', options = ''] = one('--tmpfs').split(/:(.*)/s);
  return {
    Id: CONTAINER,
    Path: one('--entrypoint'),
    Args: argv,
    Image: image,
    AppArmorProfile: '',
    State: { Status: 'created', Running: false, OOMKilled: false, ExitCode: 0, Error: '', StartedAt: '0001-01-01T00:00:00Z' },
    HostConfig: {
      Binds: null,
      LogConfig: { Type: one('--log-driver'), Config: {} },
      NetworkMode: one('--network'),
      PortBindings: {},
      RestartPolicy: { Name: one('--restart'), MaximumRetryCount: 0 },
      ConsoleSize: [0, 0],
      CapAdd: null,
      CapDrop: values.get('--cap-drop'),
      CgroupnsMode: one('--cgroupns'),
      IpcMode: one('--ipc'),
      PidMode: '',
      UTSMode: '',
      Privileged: false,
      ReadonlyRootfs: values.has('--read-only'),
      SecurityOpt: values.get('--security-opt'),
      Tmpfs: { [tmpfs]: options },
      ShmSize: Number(one('--shm-size')),
      Runtime: one('--runtime'),
      Memory: Number(one('--memory')),
      MemorySwap: Number(one('--memory-swap')),
      MemorySwappiness: null,
      NanoCpus: Number(one('--cpus')) * 1e9,
      PidsLimit: Number(one('--pids-limit')),
      OomKillDisable: false,
      Devices: [],
      Ulimits: (values.get('--ulimit') ?? []).map((text) => ({ Name: text.split('=')[0], Hard: Number(text.split('=')[1]), Soft: Number(text.split('=')[1]) })),
      Mounts: mounts.map((m) => ({ Type: m.get('type'), Source: m.get('source'), Target: m.get('target'), ...(m.has('readonly') ? { ReadOnly: true } : {}), BindOptions: { Propagation: m.get('bind-propagation') } })),
      MaskedPaths: ['/proc/acpi', '/proc/kcore', '/proc/keys', '/proc/timer_list', '/sys/firmware'],
      ReadonlyPaths: ['/proc/bus', '/proc/fs', '/proc/irq', '/proc/sys', '/proc/sysrq-trigger'],
    },
    Mounts: mounts.map((m) => ({ Type: m.get('type'), Source: m.get('source'), Destination: m.get('target'), Mode: '', RW: !m.has('readonly'), Propagation: m.get('bind-propagation') })),
    Config: {
      Hostname: one('--hostname'),
      User: one('--user'),
      AttachStdin: false,
      AttachStdout: true,
      AttachStderr: true,
      Tty: false,
      Env: [...(values.get('--env') ?? []), PATH],
      Cmd: argv,
      Image: image,
      Volumes: null,
      WorkingDir: one('--workdir'),
      Entrypoint: [one('--entrypoint')],
      ...(values.has('--stop-timeout') ? { StopTimeout: Number(one('--stop-timeout')) } : {}),
      Labels: Object.fromEntries((values.get('--label') ?? []).map((text) => text.split('=') as [string, string])),
    },
    NetworkSettings: { Ports: {}, Networks: { [one('--network')]: {} } },
  };
}

export class FakeRuntime implements ContainerRuntime {
  /** Every step, in order. */
  readonly steps: string[] = [];
  engine: EngineDescription = { clientVersion: '29.10.1', serverVersion: '29.10.1', osType: 'linux', operatingSystem: 'test', kernelVersion: '6', cgroupVersion: '2', storageDriver: 'overlayfs', securityOptions: ['name=seccomp,profile=builtin'] };
  image: Json = { Id: IMAGE, Os: 'linux', Config: { Env: [PATH], Labels: { [DISTRIBUTION_LABEL]: DISTRIBUTION } } };
  leftovers: string[] = [];
  /** Changes what the engine reports before the start. */
  alter: (container: Json) => void = () => undefined;
  /** Changes what the engine reports after the end. */
  alterAfter: (container: Json) => void = () => undefined;
  /** The container: its exit code, or null when it only ends by being killed. */
  behaviour: (started: Started) => Promise<{ code: number; stdout?: string; stderr?: string }> = () => Promise.resolve({ code: 0 });
  /** Exit code of the client, when it is not that of the container. */
  clientCode: number | null | undefined;
  removable = true;
  container: Json | null = null;
  private release: () => void = () => undefined;

  describe(): Promise<EngineDescription> {
    return Promise.resolve(this.engine);
  }
  inspectImage(): Promise<unknown> {
    return Promise.resolve(this.image);
  }
  create(args: readonly string[]): Promise<string> {
    this.steps.push('create');
    this.container = describeContainer(args);
    this.alter(this.container);
    return Promise.resolve(CONTAINER);
  }
  inspect(): Promise<unknown> {
    this.steps.push('inspect');
    return this.container === null ? Promise.reject(new Error('no such container')) : Promise.resolve(structuredClone(this.container));
  }
  async start(_id: string, options: AttachOptions): Promise<AttachedOutput> {
    this.steps.push('start');
    const container = this.container ?? {};
    const killed = new Promise<{ code: number }>((resolve) => { this.release = () => { resolve({ code: 137 }); }; });
    const mounts = new Map((container['Mounts'] as { Source: string; Destination: string }[]).map((m) => [m.Destination, m.Source]));
    const ended: { code: number; stdout?: string; stderr?: string } = await Promise.race([this.behaviour({ mounts, argv: container['Args'] as string[], options, killed: killed.then(() => undefined) }), killed]);
    container['State'] = { Status: 'exited', Running: false, OOMKilled: false, ExitCode: ended.code, Error: '', StartedAt: '2026-01-01T00:00:00Z' };
    (container['HostConfig'] as Json)['OomKillDisable'] = null;
    this.alterAfter(container);
    return { stdout: ended.stdout ?? '', stderr: ended.stderr ?? '', overflow: false, clientCode: this.clientCode === undefined ? ended.code : this.clientCode };
  }
  kill(): Promise<void> {
    this.steps.push('kill');
    this.release();
    return Promise.resolve();
  }
  remove(): Promise<void> {
    this.steps.push('remove');
    return this.removable ? Promise.resolve() : Promise.reject(new Error('cannot remove'));
  }
  list(): Promise<readonly string[]> {
    return Promise.resolve(this.leftovers);
  }
}
