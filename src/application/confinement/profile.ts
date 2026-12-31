// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The confined profile (M6): the settings every confined run has, the
 * arguments that ask the engine for them, and the comparison with what the
 * engine says it will apply.
 *
 * The comparison is closed. Each setting of the profile must be reported with
 * exactly its value, and every other setting the engine reports must be empty
 * (null, false, zero, or without members). A setting this build does not know
 * and that is not empty is therefore a difference, and a difference means
 * that nothing is started.
 */
import process from 'node:process';
import { canonicalBytes, sha256Hex } from '../../foundation/index.js';

export const PROFILE_VERSION = 'stratovigil.confinement-profile/v0.2';
export const CONFINED_LABEL = 'stratovigil.confined';
/** Label of the image with the digest of the compiled product and its lockfile. */
export const DISTRIBUTION_LABEL = 'stratovigil.distribution';
export const APPLICATION_DIRECTORY = '/app';
export const INPUT_DIRECTORY = '/in';
export const WORKSPACE_DIRECTORY = '/workspace';
/** User and group of the process where the host does not provide its own. */
export const CONFINED_ID = 10_001;

export interface ConfinementLimits {
  readonly memoryBytes: number;
  readonly cpus: number;
  readonly processes: number;
  readonly temporaryBytes: number;
  /** Wall time, enforced by the wrapper. */
  readonly wallMs: number;
  /** CPU time of one process, enforced by the kernel also when the wrapper is gone. */
  readonly cpuSeconds: number;
  /** Bound on each of standard output and standard error. */
  readonly streamBytes: number;
  /** Bounds on what a run adds to its workspace. The kernel holds each single file to `outputBytes`. */
  readonly outputBytes: number;
  readonly outputFiles: number;
}

const MiB = 1024 * 1024;

export const DEFAULT_LIMITS: ConfinementLimits = Object.freeze({
  memoryBytes: 1024 * MiB,
  cpus: 2,
  processes: 128,
  temporaryBytes: 64 * MiB,
  wallMs: 300_000,
  cpuSeconds: 600,
  streamBytes: 16 * MiB,
  outputBytes: 512 * MiB,
  outputFiles: 50_000,
});

export interface ContainerSpec {
  /** Immutable image id. */
  readonly image: string;
  /** Environment the image itself declares; it is checked, not trusted. */
  readonly imageEnvironment: readonly string[];
  /** Arguments of the Node.js process. */
  readonly argv: readonly string[];
  /** Host directory mounted read-only at `/in`. */
  readonly input: string;
  /** Host directory mounted read-write at `/workspace`, or null. */
  readonly workspace: string | null;
  readonly user: string;
  /** Value of the label that marks the container of this run. */
  readonly run: string;
  readonly limits: ConfinementLimits;
}

/** Names the image may set; anything else in it refuses the run. */
const IMAGE_VARIABLES = new Set(['PATH', 'NODE_VERSION']);

interface Mount {
  readonly source: string;
  readonly target: string;
  readonly writable: boolean;
}

const mountsOf = (spec: ContainerSpec): Mount[] => [
  { source: spec.input, target: INPUT_DIRECTORY, writable: false },
  ...(spec.workspace === null ? [] : [{ source: spec.workspace, target: WORKSPACE_DIRECTORY, writable: true }]),
];

const temporaryOptions = (limits: ConfinementLimits): string => `rw,noexec,nosuid,nodev,size=${String(limits.temporaryBytes)},mode=1777`;
/** What the process is told about its own confinement. A product command may repeat it as a statement; it proves nothing. */
const declared = (spec: ContainerSpec): string[] => ['HOME=/tmp', `STRATOVIGIL_PROFILE=${PROFILE_VERSION}`, `STRATOVIGIL_IMAGE=${spec.image}`];
const SHARED_MEMORY_BYTES = 64 * MiB; // No effect without /dev/shm (`--ipc none`); set so that no value is left to the engine.
/** No run is ended with `docker stop`. Docker Desktop reports 1 where none is asked for, other engines nothing. */
const STOP_TIMEOUT_SECONDS = 1;

/** The user of the process: the caller where the host has one that is not root, otherwise a fixed one. */
export function confinedUser(uid = process.getuid?.(), gid = process.getgid?.()): string {
  return uid === undefined || uid === 0 ? `${String(CONFINED_ID)}:${String(CONFINED_ID)}` : `${String(uid)}:${String(gid === undefined || gid === 0 ? CONFINED_ID : gid)}`;
}

/** Arguments of `docker create`. */
export function createArguments(spec: ContainerSpec): string[] {
  const { limits } = spec;
  return [
    '--pull', 'never',
    '--runtime', 'runc',
    '--network', 'none',
    '--read-only',
    '--user', spec.user,
    '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges',
    '--security-opt', 'seccomp=builtin',
    '--ipc', 'none',
    '--cgroupns', 'private',
    '--shm-size', String(SHARED_MEMORY_BYTES),
    '--tmpfs', `/tmp:${temporaryOptions(limits)}`,
    '--memory', String(limits.memoryBytes),
    '--memory-swap', String(limits.memoryBytes),
    '--cpus', String(limits.cpus),
    '--pids-limit', String(limits.processes),
    '--ulimit', 'core=0',
    '--ulimit', `cpu=${String(limits.cpuSeconds)}`,
    '--ulimit', `fsize=${String(limits.outputBytes)}`,
    '--log-driver', 'none',
    '--restart', 'no',
    '--stop-timeout', String(STOP_TIMEOUT_SECONDS),
    '--hostname', 'confined',
    '--workdir', APPLICATION_DIRECTORY,
    ...declared(spec).flatMap((variable) => ['--env', variable]),
    '--label', `${CONFINED_LABEL}=${spec.run}`,
    ...mountsOf(spec).flatMap((m) => ['--mount', `type=bind,source=${m.source},target=${m.target},bind-propagation=rprivate${m.writable ? '' : ',readonly'}`]),
    '--entrypoint', 'node',
    spec.image,
    ...spec.argv,
  ];
}

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const record = (value: unknown): Record<string, unknown> => (isRecord(value) ? value : {});
const list = (value: unknown): readonly unknown[] => (Array.isArray(value) ? value : []);

/** Null, false, zero, the empty string, and lists and objects that hold nothing else. */
function isEmpty(value: unknown): boolean {
  if (value === null || value === undefined || value === false || value === 0 || value === '') return true;
  if (Array.isArray(value)) return value.every(isEmpty);
  return isRecord(value) && Object.keys(value).length === 0;
}

/** JSON with sorted keys: equal exactly for equal JSON values. */
function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  if (isRecord(value)) return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stable(value[key])}`).join(',')}}`;
  return JSON.stringify(value ?? null);
}

const sorted = (values: readonly unknown[]): unknown[] => [...values].sort((a, b) => (stable(a) < stable(b) ? -1 : 1));

/**
 * True when the engine names `source`. Docker Desktop reports a host path as
 * its virtual machine sees it.
 */
export function sameSource(source: string, reported: unknown): boolean {
  if (typeof reported !== 'string') return false;
  if (reported === source) return true;
  const drive = /^([A-Za-z]):[\\/](.*)$/s.exec(source);
  if (drive !== null) {
    const letter = drive[1] ?? '';
    const rest = (drive[2] ?? '').replaceAll('\\', '/');
    return [`${letter}:/${rest}`, `/run/desktop/mnt/host/${letter}/${rest}`, `/host_mnt/${letter}/${rest}`, `/mnt/host/${letter}/${rest}`].some((known) => known.toLowerCase() === reported.replaceAll('\\', '/').toLowerCase());
  }
  return source.startsWith('/') && reported === `/host_mnt${source}`;
}

/** Paths the engine must hide or protect; it may protect more. */
const MASKED = ['/proc/kcore', '/proc/keys', '/proc/timer_list', '/sys/firmware'];
const PROTECTED = ['/proc/bus', '/proc/fs', '/proc/irq', '/proc/sys', '/proc/sysrq-trigger'];

type Check = (value: unknown) => boolean;
const is = (expected: unknown): Check => (value) => stable(value) === stable(expected);
const isSet = (expected: readonly unknown[]): Check => (value) => Array.isArray(value) && stable(sorted(value)) === stable(sorted(expected));
const covers = (expected: readonly string[]): Check => (value) => expected.every((path) => list(value).includes(path));

function isMounts(mounts: readonly Mount[], target: string, writable: (m: Record<string, unknown>) => boolean, propagation: (m: Record<string, unknown>) => unknown): Check {
  return (value) => {
    const seen = list(value).map(record);
    return seen.length === mounts.length && mounts.every((m) => seen.filter((s) => s['Type'] === 'bind' && s[target] === m.target && sameSource(m.source, s['Source']) && writable(s) === m.writable && propagation(s) === 'rprivate').length === 1);
  };
}

function hostChecks(spec: ContainerSpec): Record<string, Check> {
  const { limits } = spec;
  return {
    NetworkMode: is('none'),
    ReadonlyRootfs: is(true),
    CapDrop: is(['ALL']),
    SecurityOpt: isSet(['no-new-privileges', 'seccomp=builtin']),
    IpcMode: is('none'),
    CgroupnsMode: is('private'),
    Runtime: is('runc'),
    LogConfig: (value) => record(value)['Type'] === 'none' && isEmpty(record(value)['Config']),
    RestartPolicy: (value) => record(value)['Name'] === 'no' && isEmpty(record(value)['MaximumRetryCount']),
    Tmpfs: is({ '/tmp': temporaryOptions(limits) }),
    ShmSize: is(SHARED_MEMORY_BYTES),
    Memory: is(limits.memoryBytes),
    MemorySwap: is(limits.memoryBytes),
    NanoCpus: is(limits.cpus * 1_000_000_000),
    PidsLimit: is(limits.processes),
    Ulimits: isSet([
      { Name: 'core', Hard: 0, Soft: 0 },
      { Name: 'cpu', Hard: limits.cpuSeconds, Soft: limits.cpuSeconds },
      { Name: 'fsize', Hard: limits.outputBytes, Soft: limits.outputBytes },
    ]),
    Mounts: isMounts(mountsOf(spec), 'Target', (m) => m['ReadOnly'] !== true, (m) => record(m['BindOptions'])['Propagation']),
    MaskedPaths: covers(MASKED),
    ReadonlyPaths: covers(PROTECTED),
  };
}

function configChecks(spec: ContainerSpec): Record<string, Check> {
  const anything: Check = () => true;
  return {
    User: is(spec.user),
    Hostname: is('confined'),
    WorkingDir: is(APPLICATION_DIRECTORY),
    Entrypoint: is(['node']),
    Cmd: is(spec.argv),
    Env: isSet([...declared(spec), ...spec.imageEnvironment]),
    Image: is(spec.image),
    StopTimeout: is(STOP_TIMEOUT_SECONDS),
    Labels: (value) => record(value)[CONFINED_LABEL] === spec.run,
    AttachStdout: anything,
    AttachStderr: anything,
  };
}

function compare(part: string, value: unknown, checks: Record<string, Check>): string[] {
  const seen = record(value);
  const problems = Object.entries(checks).filter(([name, check]) => !check(seen[name])).map(([name]) => `${part}.${name} is ${stable(seen[name])}`);
  const unknown = Object.keys(seen).filter((name) => !Object.hasOwn(checks, name) && !isEmpty(seen[name])).map((name) => `${part}.${name} is not a setting of the profile: ${stable(seen[name])}`);
  return [...problems, ...unknown];
}

/** Why the image may not be used. Empty when it may. */
export function imageProblems(image: unknown, reference: string, distribution: string): string[] {
  const value = record(image);
  const config = record(value['Config']);
  const environment = list(config['Env']).map(String);
  return [
    ...(/^sha256:[0-9a-f]{64}$/.test(reference) ? [] : ['the image must be named by its id (sha256:...)']),
    ...(value['Id'] === reference ? [] : ['the engine answered with another image']),
    ...(value['Os'] === 'linux' ? [] : ['the image is not a Linux image']),
    ...(record(config['Labels'])[DISTRIBUTION_LABEL] === distribution ? [] : ['the image does not hold the build that runs this wrapper']),
    ...environment.map((entry) => entry.split('=')[0] ?? '').filter((name) => !IMAGE_VARIABLES.has(name)).map((name) => `the image sets the variable ${name}`),
  ];
}

export const imageEnvironment = (image: unknown): string[] => list(record(record(image)['Config'])['Env']).map(String);

/** What the engine says about a container besides its settings: names, times, places of its own files. */
const DESCRIPTIVE = new Set(['Id', 'Created', 'State', 'ResolvConfPath', 'HostnamePath', 'HostsPath', 'LogPath', 'Name', 'Driver', 'Platform', 'MountLabel', 'ProcessLabel', 'GraphDriver', 'Storage', 'ImageManifestDescriptor']);
const COMPARED = new Set(['HostConfig', 'Config', 'Image', 'Path', 'Args', 'Mounts', 'AppArmorProfile', 'NetworkSettings']);
const NETWORK_PARTS = new Set(['SandboxID', 'SandboxKey', 'Networks', 'Ports']);
const unknownParts = (value: Record<string, unknown>, known: (name: string) => boolean, prefix: string): string[] =>
  Object.keys(value).filter((name) => !known(name) && !isEmpty(value[name])).map((name) => `${prefix}${name} is not known: ${stable(value[name])}`);

/** Every difference between the profile and what the engine says it will apply. */
export function differences(container: unknown, spec: ContainerSpec): string[] {
  const value = record(container);
  const network = record(value['NetworkSettings']);
  return [
    ...compare('HostConfig', value['HostConfig'], hostChecks(spec)),
    ...compare('Config', value['Config'], configChecks(spec)),
    ...(value['Image'] === spec.image ? [] : [`Image is ${stable(value['Image'])}`]),
    ...(value['Path'] === 'node' && is(spec.argv)(value['Args']) ? [] : ['the process is not the requested one']),
    ...(isMounts(mountsOf(spec), 'Destination', (m) => m['RW'] !== false, (m) => m['Propagation'])(value['Mounts']) ? [] : [`Mounts is ${stable(value['Mounts'])}`]),
    ...(['', 'docker-default', undefined].includes(value['AppArmorProfile'] as string | undefined) ? [] : [`AppArmorProfile is ${stable(value['AppArmorProfile'])}`]),
    ...(is(['none'])(Object.keys(record(network['Networks']))) ? [] : [`Networks is ${stable(Object.keys(record(network['Networks'])))}`]),
    ...(isEmpty(network['Ports']) ? [] : [`Ports is ${stable(network['Ports'])}`]),
    ...unknownParts(value, (name) => DESCRIPTIVE.has(name) || COMPARED.has(name), ''),
    ...unknownParts(network, (name) => NETWORK_PARTS.has(name), 'NetworkSettings.'),
  ];
}

/**
 * The settings the engine reports, for the record. Host paths of the run are
 * replaced by the role of the directory.
 */
export function effectiveConfiguration(container: unknown, spec: ContainerSpec): Record<string, unknown> {
  const value = record(container);
  const roles = (mounts: unknown, target: string): unknown[] =>
    sorted(list(mounts).map((m) => ({ ...record(m), Source: record(m)[target] === INPUT_DIRECTORY ? '<input>' : '<workspace>' })));
  // Labels change nothing in a container, and the one of the wrapper differs in every run.
  const config = Object.fromEntries(Object.entries(record(value['Config'])).filter(([name]) => name !== 'Labels'));
  return {
    image: value['Image'],
    appArmorProfile: value['AppArmorProfile'] ?? '',
    networks: Object.keys(record(record(value['NetworkSettings'])['Networks'])),
    hostConfig: { ...record(value['HostConfig']), Mounts: roles(record(value['HostConfig'])['Mounts'], 'Target') },
    config,
    mounts: roles(value['Mounts'], 'Destination'),
    wallMs: spec.limits.wallMs,
  };
}

/**
 * The settings that the engine reports otherwise after the run than before the
 * start, by name. On a kernel that cannot switch off the out-of-memory killer
 * (cgroup v2) Docker answers `OomKillDisable: false` before the start and null
 * after it. Both say that the killer is on. Nothing else may change its form.
 */
export function changedSettings(before: unknown, after: unknown, spec: ContainerSpec): string[] {
  const [first, second] = [before, after].map((container) => {
    const { hostConfig, config, ...rest } = effectiveConfiguration(container, spec);
    const named = (part: string, value: unknown): [string, unknown][] => Object.entries(record(value)).map(([name, setting]) => [`${part}.${name}`, setting]);
    const settings = new Map([...named('HostConfig', hostConfig), ...named('Config', config), ...Object.entries(rest)]);
    settings.set('HostConfig.OomKillDisable', settings.get('HostConfig.OomKillDisable') ?? false);
    return settings;
  }) as [Map<string, unknown>, Map<string, unknown>];
  return [...new Set([...first.keys(), ...second.keys()])].filter((name) => first.has(name) !== second.has(name) || stable(first.get(name)) !== stable(second.get(name)));
}

export function digestOf(value: unknown): string {
  const bytes = canonicalBytes(value);
  if (!bytes.ok) throw new Error(`internal: not canonicalisable: ${bytes.error}`);
  return sha256Hex(bytes.value);
}
