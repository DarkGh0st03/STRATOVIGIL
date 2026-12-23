// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Runs the unmodified Prowler App on an isolated network against stored AWS
 * answers, and writes down what happened. It draws no conclusion: gate.mjs does.
 *
 *   node tools/harness/run.mjs pull                      downloads the pinned images
 *   node tools/harness/run.mjs replay <out> [fixture]    one replay run
 *   node tools/harness/run.mjs record <out> <fixture>    one run against the emulator; writes a new fixture
 *   node tools/harness/run.mjs files                     digests of the files a run mounts
 *
 * Only `pull` uses the network. A run refuses to start when an image is
 * missing, when another run is active, or when the probe can reach anything
 * outside: no scan starts before isolation has been shown in the same run.
 * It creates and removes only the containers, volumes and network of the
 * Compose project "stratovigil-harness". No AWS account, no real credential.
 */
import { execFile, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, connect } from 'node:net';
import { networkInterfaces, tmpdir } from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { buildFixture, readFixture } from './fixture.mjs';
import { RUN_SCHEMA, loadRun, readProtocol } from './gate.mjs';
import { array, parseJson, record, sha256, stableJson } from './lib.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const PROJECT = 'stratovigil-harness';
const PYTHON = '../.venv/bin/python'; // from the image's working directory
const OVERRIDES = path.join(here, 'fixture', 'overrides.v0.1.jsonl');
const FIXTURE = path.join(here, 'fixture', 'replay.v0.1.jsonl');
const execute = promisify(execFile);
const protocol = readProtocol();

/** @param {string} message */
const say = (message) => void process.stderr.write(`${new Date().toISOString().slice(11, 19)} ${message}\n`);

/** @param {string[]} args @param {NodeJS.ProcessEnv} [env] */
async function docker(args, env = process.env) {
  const { stdout } = await execute('docker', args, { env, maxBuffer: 256 * 1024 * 1024 });
  return stdout;
}

/** @param {string} service */
const container = (service) => `${PROJECT}-${service}-1`;

/** Digests of every file the containers see. @param {string} fixture @returns {Record<string, string>} */
export function mountedFiles(fixture) {
  /** @type {Record<string, string>} */
  const digests = {};
  for (const entry of readdirSync(path.join(here, 'container'), { recursive: true, withFileTypes: true })) {
    if (entry.isDirectory()) continue;
    const file = path.join(entry.parentPath, entry.name);
    digests[path.relative(here, file).split(path.sep).join('/')] = sha256(readFileSync(file));
  }
  digests['compose.yml'] = sha256(readFileSync(path.join(here, 'compose.yml')));
  digests['overrides'] = sha256(readFileSync(OVERRIDES));
  digests['fixture'] = sha256(readFileSync(fixture));
  return digests;
}

/** @param {string[]} references */
async function requireImages(references) {
  for (const reference of new Set(references)) {
    await docker(['image', 'inspect', reference]).catch(() => {
      throw new Error(`image ${reference} is missing; run "pull" first. A run never downloads an image.`);
    });
  }
}

/** The plugin of the pinned Neo4j image. @param {string} directory */
async function extractPlugin(directory) {
  const id = (await docker(['create', '--pull', 'never', '--network', 'none', protocol.apoc.sourceImage])).trim();
  const file = path.join(directory, 'apoc.jar');
  try {
    await docker(['cp', `${id}:${protocol.apoc.path}`, file]);
  } finally {
    await docker(['rm', '-v', id]);
  }
  if (sha256(readFileSync(file)) !== protocol.apoc.sha256) throw new Error('the APOC plugin does not match its pin');
  return file;
}

/** @param {string} service @param {string} file */
const digestIn = async (service, file) => (await docker(['exec', container(service), 'sha256sum', file])).slice(0, 64);

/** @param {string} query @returns {Promise<unknown>} */
async function database(query) {
  const sql = `select coalesce(json_agg(r), '[]') from (${query}) r`;
  return parseJson(await docker(['exec', container('postgres'), 'psql', '-U', 'prowler_admin', '-d', 'prowler_db', '-Atc', sql]));
}

/** @param {string} address @param {number} port @returns {Promise<boolean>} */
const answers = (address, port) =>
  new Promise((resolve) => {
    const socket = connect({ host: address, port, timeout: 3000 });
    const end = (/** @type {boolean} */ value) => {
      socket.destroy();
      resolve(value);
    };
    socket.on('connect', () => { end(true); }).on('error', () => { end(false); }).on('timeout', () => { end(false); });
  });

/**
 * What the worker container can reach, with a listener on this computer as one
 * of the targets.
 */
async function probe() {
  const server = createServer((socket) => socket.end());
  await new Promise((resolve) => server.listen(0, '0.0.0.0', () => { resolve(null); }));
  try {
    const address = server.address();
    if (address === null || typeof address === 'string') throw new Error('no listener');
    const bridge = record(array(parseJson(await docker(['network', 'inspect', 'bridge'])))[0]);
    const gateway = array(record(bridge['IPAM'])['Config']).map((c) => record(c)['Gateway']).filter((g) => typeof g === 'string');
    const own = Object.values(networkInterfaces()).flatMap((list) => list ?? []);
    const hosts = [...new Set([...gateway, ...own.filter((i) => i.family === 'IPv4' && !i.internal).map((i) => i.address)])];
    const alive = await Promise.all(hosts.map((host) => answers(host, address.port)));
    const hostTargets = hosts.map((host) => `tcp:${host}:${String(address.port)}`);
    const { reachable, unreachable } = protocol.isolation;
    const targets = [...reachable, ...unreachable.filter((t) => t !== 'host'), ...hostTargets];
    const output = await docker(['exec', '-e', 'SV_MODE=off', container('worker'), PYTHON, '/sv/container/probe.py', ...targets]);
    const raw = record(parseJson(output));
    const reached = (/** @type {string} */ target) => record(raw[target])['reached'] === true;
    const result = Object.fromEntries([...reachable, ...unreachable].map((t) => [t, t === 'host' ? hostTargets.some(reached) : reached(t)]));
    return { result, raw, hostListenerAlive: hosts.length > 0 && alive.every(Boolean) };
  } finally {
    server.close();
  }
}

/**
 * Why a probe does not show isolation. A probe that reaches nothing at all
 * shows nothing, so the reachable targets count as much as the others.
 * @param {import('./gate.mjs').Protocol['isolation']} targets
 * @param {{ result: Record<string, boolean>, hostListenerAlive: boolean }} observed
 */
export function isolationProblems({ reachable, unreachable }, { result, hostListenerAlive }) {
  return [
    ...unreachable.filter((target) => result[target] !== false).map((target) => `${target} was reached`),
    ...reachable.filter((target) => result[target] !== true).map((target) => `${target} was not reached`),
    ...(hostListenerAlive ? [] : ['the listener on this computer did not answer']),
  ];
}

/** The effective settings of the run's containers, as Docker reports them. @param {string[]} services */
async function inspectContainers(services) {
  /** @type {Record<string, unknown>} */
  const containers = {};
  /** @type {Record<string, unknown>} */
  const images = {};
  for (const service of services) {
    const value = record(array(parseJson(await docker(['inspect', container(service)])))[0]);
    const image = record(array(parseJson(await docker(['image', 'inspect', String(value['Image'])])))[0]);
    const pinned = { ...protocol.images, ...record(record(protocol)['recordOnlyImages']) }[service];
    const references = array(image['RepoDigests']);
    images[service] = references.includes(pinned) ? pinned : references;
    const state = record(value['State']);
    const config = record(value['HostConfig']);
    const networks = Object.keys(record(record(value['NetworkSettings'])['Networks']));
    containers[service] = {
      ports: Object.entries({ ...record(record(value['NetworkSettings'])['Ports']), ...record(config['PortBindings']) })
        .filter(([, bindings]) => array(bindings).length > 0)
        .map(([port]) => port),
      networks: networks.map((name) => (name === `${PROJECT}_isolated` ? 'isolated' : name)),
      privileged: config['Privileged'],
      restarts: value['RestartCount'],
      oomKilled: state['OOMKilled'],
      state: state['Running'] === true ? 'running' : `exited:${String(state['ExitCode'])}`,
      // Names only: some values are the passwords of this run.
      environment: array(record(value['Config'])['Env']).map((v) => String(v).split('=')[0]).sort(),
      mounts: array(value['Mounts']).map(record).map((m) => ({ type: m['Type'], target: m['Destination'], writable: m['RW'] }))
        .sort((a, b) => String(a.target).localeCompare(String(b.target))),
    };
  }
  return { containers, images };
}

/** @param {'record' | 'replay'} mode @param {string} out @param {string} fixture */
async function run(mode, out, fixture) {
  if (existsSync(out)) throw new Error(`${out} exists; a run never overwrites another`);
  const services = Object.keys(protocol.images);
  const emulator = record(record(protocol)['recordOnlyImages']);
  if (mode === 'record') services.push('moto');
  await requireImages([...Object.values(protocol.images), protocol.apoc.sourceImage, ...(mode === 'record' ? Object.values(emulator).map(String) : [])]);
  if ((await docker(['ps', '-aq', '--filter', `label=com.docker.compose.project=${PROJECT}`])).trim() !== '') {
    throw new Error(`containers of project ${PROJECT} exist: another run is active or was interrupted (docker compose -p ${PROJECT} down -v removes them)`);
  }

  const secret = () => randomBytes(24).toString('hex');
  const openFiles = Number((await execute('sh', ['-c', 'ulimit -Hn'])).stdout.trim());
  const env = {
    ...process.env,
    SV_MODE: mode,
    SV_FIXTURE_FILE: path.resolve(fixture),
    SV_DB_PASSWORD: secret(),
    SV_GRAPH_PASSWORD: secret(),
    SV_APP_PASSWORD: `Aa1!${secret()}`,
    SV_ENCRYPTION_KEY: randomBytes(32).toString('base64url') + '=',
    SV_NOFILE: String(Number.isFinite(openFiles) ? Math.min(openFiles, 65536) : 65536),
  };
  const compose = (/** @type {string[]} */ ...args) =>
    docker(['compose', '-p', PROJECT, '-f', path.join(here, 'compose.yml'), '--profile', mode, ...args], env);
  const scratch = mkdtempSync(path.join(tmpdir(), 'sv-harness-'));
  const before = mountedFiles(fixture);
  const startedAt = new Date().toISOString();
  const stop = new globalThis.AbortController();
  /** @type {Promise<{ peakMemoryMiB: number, samples: number }> | undefined} */
  let measuring;
  mkdirSync(path.join(out, 'db'), { recursive: true });
  mkdirSync(path.join(out, 'logs'));
  /** @param {string} name @param {unknown} value */
  const write = (name, value) => { writeFileSync(path.join(out, name), typeof value === 'string' ? value : `${JSON.stringify(value, null, 1)}\n`); };

  try {
    const plugin = await extractPlugin(scratch);
    await compose('create', '--pull', 'never');
    await docker(['cp', plugin, `${container('neo4j')}:${protocol.apoc.path}`]);
    measuring = measure(stop.signal);
    if (mode === 'record') {
      say('starting the emulator');
      await compose('up', '-d', '--wait', '--pull', 'never', 'postgres', 'valkey', 'neo4j', 'moto');
      write('logs/seed.json', await compose('run', '--rm', '--no-deps', '-T', '--pull', 'never', '-e', 'SV_MODE=off', '--entrypoint', PYTHON, 'api', '/sv/container/seed.py'));
    }
    say('starting Prowler');
    await compose('up', '-d', '--wait', '--pull', 'never', 'api').catch((/** @type {unknown} */ error) => {
      // --wait also reports the one-shot container that has finished.
      say(`start: ${String(record(error)['stderr'] ?? error).split('\n').slice(-2).join(' ')}`);
    });
    await compose('up', '-d', '--pull', 'never', 'worker');

    const apocBefore = await digestIn('neo4j', protocol.apoc.path);
    const apocLoaded = await digestIn('neo4j', protocol.apoc.loadedPath);
    const first = await probe();
    const problems = isolationProblems(protocol.isolation, first);
    if (problems.length > 0) throw new Error(`isolation not shown, no scan started: ${problems.join('; ')}`);
    say('isolation shown; scanning');
    await follow(['exec', container('api'), PYTHON, '/sv/container/driver.py']);

    // Tasks that follow the scan are still running.
    const unfinished = "select task_name from django_celery_results_taskresult where status in ('PENDING', 'RECEIVED', 'STARTED', 'RETRY')";
    for (let i = 0; i < 100; i += 1) {
      const names = array(await database('select task_name from django_celery_results_taskresult')).length;
      if (names >= protocol.tasks.length && array(await database(unfinished)).length === 0) break;
      await sleep(3000);
    }
    write('db/tasks.json', await database('select task_name as name, status from django_celery_results_taskresult order by 1, 2'));
    write('db/scans.json', await database('select state from scans'));
    write('db/attack-paths-scans.json', await database('select state, progress, graph_data_ready, ingestion_exceptions from attack_paths_scans'));
    write('db/findings.txt', await docker(['exec', container('postgres'), 'psql', '-U', 'prowler_admin', '-d', 'prowler_db', '-Atc',
      "select check_id || '|' || status || '|' || uid from findings order by 1"]));

    const last = await probe();
    const versions = record(parseJson(await docker(['exec', '-e', 'SV_MODE=off', container('worker'), PYTHON, '-c',
      `import importlib.metadata as m, json, platform; print(json.dumps({"python": platform.python_version(), **{n: m.version(n) for n in ${JSON.stringify(Object.keys(protocol.versions).filter((n) => n !== 'python'))}}}))`])));
    const network = record(array(parseJson(await docker(['network', 'inspect', `${PROJECT}_isolated`])))[0]);
    const { containers, images } = await inspectContainers(services);
    for (const directory of ['api', 'calls', ...(mode === 'record' ? ['recordings'] : [])]) {
      await docker(['cp', `${container('api')}:/sv/data/${directory}`, path.join(mode === 'record' && directory === 'recordings' ? scratch : out, directory)]);
    }
    const engine = record(parseJson(await docker(['version', '--format', '{{json .Server}}'])));
    stop.abort();
    write('run.json', {
      schema: RUN_SCHEMA,
      mode,
      startedAt,
      finishedAt: new Date().toISOString(),
      images,
      versions,
      files: { before, after: mountedFiles(fixture) },
      apoc: { before: apocBefore, loaded: apocLoaded, after: await digestIn('neo4j', protocol.apoc.path) },
      isolation: { before: first.result, after: last.result, hostListenerAlive: last.hostListenerAlive, details: { before: first.raw, after: last.raw } },
      network: {
        internal: network['Internal'],
        ipv6: network['EnableIPv6'],
        gatewayMode: record(network['Options'])['com.docker.network.bridge.gateway_mode_ipv4'] ?? null,
      },
      containers,
      host: { docker: engine['Version'], kernel: engine['KernelVersion'], openFiles: Number(env.SV_NOFILE) },
      resources: await measuring,
    });
    return mode === 'record'
      ? readdirSync(path.join(scratch, 'recordings')).sort().map((name) => readFileSync(path.join(scratch, 'recordings', name), 'utf8'))
      : [];
  } finally {
    stop.abort();
    await measuring?.catch(() => undefined);
    for (const service of ['api', 'worker', 'neo4j']) {
      const { stdout, stderr } = await execute('docker', ['logs', container(service)], { maxBuffer: 256 * 1024 * 1024 }).catch(() => ({ stdout: '', stderr: '' }));
      write(`logs/${service}.txt`, stdout + stderr);
    }
    await compose('down', '-v', '--timeout', '10');
    rmSync(scratch, { recursive: true, force: true });
    if (existsSync(path.join(out, 'run.json'))) {
      const sums = [...loadRun(out)].map(([name, content]) => `${sha256(content)}  ${name}`).sort((a, b) => (a.slice(66) < b.slice(66) ? -1 : 1));
      write('SHA256SUMS', `${sums.join('\n')}\n`);
    }
    say(`stopped; results in ${out}`);
  }
}

/** Runs docker and passes its output on. @param {string[]} args */
const follow = (args) =>
  new Promise((resolve, reject) => {
    const child = spawn('docker', args, { stdio: ['ignore', 2, 2] });
    child.on('error', reject);
    child.on('exit', (code) => { if (code === 0) resolve(null); else reject(new Error(`docker ${args[0] ?? ''} ended with ${String(code)}`)); });
  });

/** Highest sum of the containers' memory. @param {AbortSignal} signal */
async function measure(signal) {
  let peak = 0;
  let samples = 0;
  while (!signal.aborted) {
    const text = await docker(['stats', '--no-stream', '--format', '{{.Name}} {{.MemUsage}}']).catch(() => '');
    const total = [...text.matchAll(/^stratovigil-harness-\S+ ([\d.]+)(KiB|MiB|GiB)/gm)]
      .reduce((sum, [, amount, unit]) => sum + Number(amount) * (unit === 'GiB' ? 1024 : unit === 'KiB' ? 1 / 1024 : 1), 0);
    peak = Math.max(peak, total);
    samples += 1;
    await sleep(5000, undefined, { signal }).catch(() => undefined);
  }
  return { peakMemoryMiB: Math.round(peak), samples };
}

/** @param {string[]} args */
async function main([command, out, fixture]) {
  if (command === 'pull') {
    const references = [...Object.values(protocol.images), protocol.apoc.sourceImage, ...Object.values(record(record(protocol)['recordOnlyImages'])).map(String)];
    for (const reference of new Set(references)) {
      say(reference);
      await docker(['pull', '--quiet', reference]);
    }
  } else if (command === 'files') {
    process.stdout.write(`${JSON.stringify(mountedFiles(FIXTURE), null, 2)}\n`);
  } else if (command === 'replay' && out !== undefined) {
    const used = fixture ?? FIXTURE;
    const { problems } = readFixture(readFileSync(used, 'utf8'));
    if (problems.length > 0) throw new Error(`the fixture is not valid: ${problems.slice(0, 3).join('; ')}`);
    await run('replay', out, used);
  } else if (command === 'record' && out !== undefined && fixture !== undefined) {
    if (existsSync(fixture)) throw new Error(`${fixture} exists; a fixture is never overwritten`);
    const recordings = await run('record', out, OVERRIDES);
    const emulator = stableJson(record(record(protocol)['recordOnlyImages'])['moto']);
    writeFileSync(fixture, buildFixture(
      { account: '123456789012', regions: ['us-east-1'], recordedAt: new Date().toISOString().slice(0, 10), emulator: parseJson(emulator), versions: protocol.versions },
      readFileSync(OVERRIDES, 'utf8'), recordings, 'record-1'));
  } else {
    process.stderr.write('usage: node tools/harness/run.mjs pull | files | replay <out> [fixture] | record <out> <fixture>\n');
    process.exitCode = 2;
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((/** @type {unknown} */ error) => {
    const detail = record(error)['stderr'];
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}${typeof detail === 'string' ? `\n${detail}` : ''}\n`);
    process.exitCode = 1;
  });
}
