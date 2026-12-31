// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Shows on this computer that the confined profile does what it says.
 *
 *   node tools/confined/prove.mjs run <image.json> <report.json>
 *   node tools/confined/prove.mjs all <directory>     downloads the base image, builds, then runs
 *
 * The first test asks the engine for other settings than the profile and
 * expects a refusal. The others start a probe through the same steps as a
 * product command and try what the profile must prevent. The last ones compare
 * the results of confined and native commands and measure the cost. Only `all`
 * uses the network, for the base image and the production packages. Synthetic
 * fixtures only.
 *
 * A part that cannot run counts as a failed check, so there is always a report. The
 * name of the user is taken out of it. Exit code 0 only when every check passed.
 */
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { rm, writeFile } from 'node:fs/promises';
import { connect, createServer } from 'node:net';
import { arch, cpus, homedir, networkInterfaces, platform, release, tmpdir, totalmem, userInfo } from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import process from 'node:process';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..', '..');
const FIXTURES = path.join(root, 'test', 'fixtures');

/** @typedef {import('../../src/application/confinement/profile.js').ConfinementLimits} Limits */
/** @typedef {import('../../src/application/confinement/execute.js').ConfinedRun} ConfinedRun */

/** @param {string} name @returns {Promise<unknown>} */
const compiled = (name) => import(pathToFileURL(path.join(root, 'dist', ...name.split('/'))).href);

/** @param {string} text @returns {Record<string, unknown>} */
function parse(text) {
  /** @type {unknown} */
  const value = JSON.parse(text);
  return /** @type {Record<string, unknown>} */ (value);
}

/** @param {string} imageFile */
async function open(imageFile) {
  const { image, distribution } = /** @type {{ image: string, distribution: string }} */ (/** @type {unknown} */ (parse(readFileSync(imageFile, 'utf8'))));
  const { DockerRuntime } = /** @type {typeof import('../../src/adapters/docker-runtime.js')} */ (await compiled('adapters/docker-runtime.js'));
  const execution = /** @type {typeof import('../../src/application/confinement/execute.js')} */ (await compiled('application/confinement/execute.js'));
  const profile = /** @type {typeof import('../../src/application/confinement/profile.js')} */ (await compiled('application/confinement/profile.js'));
  const staging = /** @type {typeof import('../../src/application/confinement/staging.js')} */ (await compiled('application/confinement/staging.js'));
  return { image, distribution, DockerRuntime, execution, profile, staging };
}
/** @typedef {Awaited<ReturnType<typeof open>>} Product */

/**
 * One confined run of the probe.
 * @param {Product} product
 * @param {string} mode
 * @param {{ argument?: unknown, limits?: Partial<Limits>, runtime?: import('../../src/ports/container-runtime.js').ContainerRuntime, signal?: AbortSignal, image?: string, distribution?: string, neighbour?: string }} [options]
 */
async function probe(product, mode, options = {}) {
  const scratch = realpathSync(mkdtempSync(path.join(tmpdir(), 'stratovigil-prove-')));
  const input = path.join(scratch, 'in');
  const workspace = path.join(scratch, 'workspace');
  mkdirSync(input);
  mkdirSync(workspace);
  copyFileSync(path.join(here, 'probe.mjs'), path.join(input, 'probe.mjs'));
  // Beside the mounted directories, where a mount of their parent would show it.
  if (options.neighbour !== undefined) writeFileSync(path.join(scratch, 'expected.labels.json'), options.neighbour);
  const user = product.profile.confinedUser();
  const limits = { ...product.profile.DEFAULT_LIMITS, ...options.limits };
  try {
    await product.staging.giveTo(user, input);
    await product.staging.giveTo(user, workspace);
    return await product.execution.executeConfined(options.runtime ?? new product.DockerRuntime(), {
      image: options.image ?? product.image,
      distribution: options.distribution ?? product.distribution,
      argv: ['/in/probe.mjs', mode, ...(options.argument === undefined ? [] : [JSON.stringify(options.argument)])],
      input, workspace, user, limits,
      excess: await product.staging.watchWorkspace(workspace, { files: limits.outputFiles, bytes: limits.outputBytes }, limits.outputBytes),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
  } finally {
    rmSync(scratch, { recursive: true, force: true, maxRetries: 5 });
  }
}

/** Settings that are not those of the profile, added to the request behind the wrapper's back. */
const OTHER_SETTINGS = /** @type {const} */ ([
  ['--network', 'bridge'], ['--network', 'host'], ['--read-only=false'], ['--user', '0:0'], ['--cap-add', 'NET_ADMIN'], ['--privileged'],
  ['--security-opt', 'seccomp=unconfined'], ['--security-opt', 'label=disable'], ['--security-opt', 'systempaths=unconfined'], ['--device', '/dev/null'],
  ['--ipc', 'host'], ['--pid', 'host'], ['--cgroupns', 'host'], ['--memory-swap', '-1'], ['--memory', '2g', '--memory-swap', '2g'], ['--pids-limit', '-1'],
  ['--cpus', '3'], ['--tmpfs', '/run'], ['--volume', '/tmp:/host'], ['--volume', '/var/run/docker.sock:/var/run/docker.sock'], ['--env', 'AWS_PROFILE=x'],
  ['--add-host', 'x:127.0.0.1'], ['--dns', '127.0.0.1'], ['--group-add', '0'], ['--restart', 'always'], ['--log-driver', 'json-file'], ['--ulimit', 'nofile=5'],
  ['--publish', '127.0.0.1::80'], ['--init'], ['--interactive'], ['--workdir', '/'], ['--entrypoint', 'sh'], ['--stop-timeout', '10'], ['--oom-score-adj', '-1'], ['--sysctl', 'net.ipv4.ip_unprivileged_port_start=0'],
]);

/** @param {string} imageFile @param {string} reportFile */
async function prove(imageFile, reportFile) {
  if (existsSync(reportFile)) throw new Error(`${reportFile} exists`);
  const product = await open(imageFile);
  const { ConfinementRefused } = product.execution;
  const { CONFINED_LABEL, DEFAULT_LIMITS } = product.profile;
  const runtime = new product.DockerRuntime();
  const engine = await runtime.describe();
  if ((await runtime.list(CONFINED_LABEL)).length > 0) throw new Error(`containers with the label ${CONFINED_LABEL} exist: another run is active or was interrupted`);
  /** @type {{ check: string, passed: boolean, observed: unknown }[]} */
  const checks = [];
  /** @param {string} check @param {boolean} passed @param {unknown} observed */
  const note = (check, passed, observed) => {
    checks.push({ check, passed, observed });
    process.stderr.write(`${passed ? 'pass' : 'FAIL'}  ${check}${passed ? '' : `: ${JSON.stringify(observed)}`}\n`);
  };
  /** @param {string} name @param {() => Promise<void> | void} run */
  const part = async (name, run) => {
    await Promise.resolve().then(run).catch((/** @type {unknown} */ error) => { note(`the part "${name}" ran to its end`, false, error instanceof Error ? error.message : String(error)); });
  };
  /** @param {string} check @param {Promise<ConfinedRun>} run @param {string} expected */
  const refused = async (check, run, expected) => {
    const reasons = await run.then((r) => [`it ran: ${r.ending}`], (/** @type {unknown} */ error) => (error instanceof ConfinementRefused ? error.reasons : [`other error: ${String(error)}`]));
    const left = await runtime.list(CONFINED_LABEL);
    note(check, reasons.some((r) => r.includes(expected)) && left.length === 0, { reasons, left: left.length });
  };

  /** An image made from ours inherits its label. The command takes the description of an image, never an id. */
  const derivedImage = () => {
    /** @param {readonly string[]} args */
    const docker = (...args) => {
      const { status, stdout, stderr } = spawnSync('docker', args, { encoding: 'utf8' });
      if (status !== 0) throw new Error(`docker ${args[0] ?? ''} failed: ${stderr}`);
      return stdout.trim();
    };
    const container = docker('create', '--pull', 'never', '--network', 'none', product.image);
    let derived = '';
    const scratch = realpathSync(mkdtempSync(path.join(tmpdir(), 'stratovigil-derived-')));
    try {
      derived = docker('commit', container);
      const label = docker('image', 'inspect', '--format', `{{index .Config.Labels "${product.profile.DISTRIBUTION_LABEL}"}}`, derived);
      const fixture = path.join(FIXTURES, 'iam-group', 'review-a');
      const { status, stdout } = spawnSync(process.execPath, [path.join(root, 'dist', 'application', 'confinement', 'main.js'), '--image', derived, '--records', path.join(scratch, 'records'), 'access-review', '--fixture', fixture, '--config', `${fixture}.config.json`], { encoding: 'utf8', cwd: root });
      note('an image made from ours has its label and another id, and is refused', label === product.distribution && derived !== product.image && status === 65 && stdout === '', { sameLabel: label === product.distribution, status });
    } finally {
      docker('rm', '--force', container);
      if (derived !== '') docker('image', 'rm', '--no-prune', derived);
      rmSync(scratch, { recursive: true, force: true, maxRetries: 5 });
    }
  };

  // --- Refusals -------------------------------------------------------------------------------------------------
  await part('refusals', async () => {
    await refused('an image that is not here is not downloaded', probe(product, 'idle', { image: `sha256:${'0'.repeat(64)}` }), 'docker image inspect failed');
    await refused('an image of another build is refused', probe(product, 'idle', { distribution: '0'.repeat(64) }), 'does not hold the build');
    derivedImage();
    /** @param {readonly string[]} setting */
    const altered = async (setting) => {
      const other = new product.DockerRuntime();
      const create = other.create.bind(other);
      // Before the image, and in place of the entry point when that is what changes.
      other.create = (args) => {
        const end = args.indexOf('--entrypoint');
        return create([...args.slice(0, end), ...(setting[0] === '--entrypoint' ? [] : args.slice(end, end + 2)), ...setting, ...args.slice(end + 2)]);
      };
      return probe(product, 'idle', { runtime: other, limits: { wallMs: 5000 } }).then((r) => [`it ran: ${r.ending}`], (/** @type {unknown} */ error) => (error instanceof ConfinementRefused ? error.reasons : [`other error: ${String(error)}`]));
    };
    for (let i = 0; i < OTHER_SETTINGS.length; i += 6) {
      const group = OTHER_SETTINGS.slice(i, i + 6);
      const reasons = await Promise.all(group.map(altered));
      const left = (await runtime.list(CONFINED_LABEL)).length;
      // The engine may refuse the combination itself; either way nothing starts.
      group.forEach((setting, k) => { note(`refused: ${setting.join(' ')}`, left === 0 && reasons[k]?.every((r) => !/^(it ran|other error)/.test(r)) === true, reasons[k]); });
    }
  });

  // --- Isolation -----------------------------------------------------------------------------------------------
  await part('isolation', async () => {
    const value = randomBytes(16).toString('hex');
    let accepted = 0;
    const server = createServer((socket) => { accepted += 1; socket.end(); });
    await new Promise((resolve) => server.listen(0, () => { resolve(null); }));
    // A failure below must not keep this program waiting.
    server.unref();
    const address = server.address();
    if (address === null || typeof address === 'string') throw new Error('no listener');
    const { port } = address;
    const own = Object.values(networkInterfaces()).flatMap((list) => list ?? []).filter((i) => !i.internal && (i.family === 'IPv4' || i.scopeid === 0)).map((i) => i.address);
    /** @param {string} host */
    const answers = (host) => new Promise((resolve) => { const s = connect({ host, port, timeout: 3000 }); s.on('connect', () => { s.destroy(); resolve(true); }).on('error', () => { resolve(false); }).on('timeout', () => { s.destroy(); resolve(false); }); });
    /** @type {string[]} */
    const alive = [];
    for (const host of ['127.0.0.1', ...own]) if (await answers(host)) alive.push(host);
    const acceptedFromHere = accepted;
    process.env['AWS_SECRET_ACCESS_KEY'] = value;
    const run = await probe(product, 'isolation', { neighbour: value, argument: { value: value.slice(0, 16), targets: [...alive.map((host) => [host, port]), ['169.254.169.254', 80], ['1.1.1.1', 443], ['2606:4700:4700::1111', 443]] } });
    delete process.env['AWS_SECRET_ACCESS_KEY'];
    const seen = /** @type {{ network: Record<string, string>, links: string[], writes: Record<string, string>, workspaceWrite: string, program: string, search: { found: string[], files: number }, environment: string[], parentEnvironmentHasValue: boolean, status: Record<string, string>, sockets: string[], processes: number }} */ (/** @type {unknown} */ (parse(run.stdout)));
    note('the listener on this computer answers from this computer', alive.length > 1 && acceptedFromHere === alive.length, { loopback: 1, others: alive.length - 1 });
    // The addresses of this computer are not written to the report.
    const outside = Object.entries(seen.network).map(([target, result]) => [alive.some((a) => target === `tcp ${a}`) ? 'tcp this computer' : target, result]);
    note('no name, no address outside and no listener on this computer is reached', outside.every(([, result]) => result !== 'connected' && result !== 'resolved') && accepted === acceptedFromHere, Object.fromEntries(outside));
    server.close();
    note('only the loopback interface exists', JSON.stringify(seen.links) === '["lo"]', seen.links);
    note('root, application and inputs cannot be written', Object.values(seen.writes).every((r) => ['EROFS', 'EACCES'].includes(r)) && seen.writes['/in/file'] === 'EROFS' && seen.writes['/file'] === 'EROFS', seen.writes);
    note('the workspace can be written', seen.workspaceWrite === 'done', seen.workspaceWrite);
    note('a program written to /tmp does not run', seen.program === 'EACCES', seen.program);
    // The value is one of the arguments of the probe, so it is searched by its first half in files only.
    note('a label file beside the mounted directories is not found', seen.search.found.length === 0 && seen.search.files > 1000, seen.search);
    note('no variable of the caller arrives', !seen.parentEnvironmentHasValue && !seen.environment.some((e) => e.startsWith('AWS') || e.includes(value)), seen.environment.map((e) => e.split('=')[0]));
    const zero = ['CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'].every((name) => /^0+$/.test(seen.status[name] ?? ''));
    note('no capability, no new privileges, seccomp filter, not root', zero && seen.status['NoNewPrivs'] === '1' && seen.status['Seccomp'] === '2' && !/\b0\b/.test(seen.status['Uid'] ?? '0'), seen.status);
    note('no engine socket, no shared memory, no process of others', seen.sockets.length === 0 && seen.processes === 1, { sockets: seen.sockets, processes: seen.processes });
  });

  // --- Bounds --------------------------------------------------------------------------------------------------
  await part('bounds', async () => {
    const MiB = 1024 * 1024;
    /** @type {[string, string, Partial<Limits>, string][]} */
    const bounded = [
      ['memory without end', 'memory', {}, 'out-of-memory'],
      ['a loop without end', 'loop', { wallMs: 3000 }, 'timeout'],
      ['waiting without end', 'idle', { wallMs: 3000 }, 'timeout'],
      ['a loop, with nobody watching the time', 'loop', { cpuSeconds: 2, wallMs: 30_000 }, 'killed'],
      ['large files in the workspace', 'large-files', { outputBytes: 64 * MiB }, 'output-limit'],
      ['a deleted file that is still open and grows', 'deleted-file', { outputBytes: 64 * MiB }, 'disk-space'],
      ['many files in the workspace', 'many-files', { outputFiles: 1000 }, 'output-limit'],
      ['output without end', 'output', { streamBytes: MiB }, 'output-limit'],
    ];
    for (const [check, mode, limits, expected] of bounded) {
      const result = await probe(product, mode, { limits });
      note(`${check} ends as ${expected}`, result.ending === expected && result.removed, { ending: result.ending, exitCode: result.exitCode, wallMs: result.wallMs, ...(result.ending === expected ? {} : { changed: result.changed, output: (result.stdout + result.stderr).slice(0, 500) }) });
    }
    // More than the bound and its margin in all, but never at one time.
    const other = path.join(tmpdir(), `stratovigil-other-${String(process.pid)}`);
    const over = new globalThis.AbortController();
    const busy = (async () => {
      let files = 0;
      for (; !over.signal.aborted; files += 1) {
        await writeFile(other, new Uint8Array(100 * MiB));
        await sleep(300);
        await rm(other);
        await sleep(300);
      }
      return files;
    })();
    const beside = await probe(product, 'idle', { limits: { outputBytes: 64 * MiB, wallMs: 10_000 } }).finally(() => { over.abort(); });
    const files = await busy;
    note('temporary files of another program do not stop a run', beside.ending === 'timeout' && files > 4, { ending: beside.ending, wallMs: beside.wallMs, files });
    const single = await probe(product, 'large-file', { limits: { outputBytes: 64 * MiB } });
    note('a single file is refused at the bound', single.ending === 'exited' && single.exitCode === 0 && single.stdout.includes('"EFBIG"') && Number(parse(single.stdout)['written']) <= 64, { ending: single.ending, output: single.stdout.trim() });
    const interrupting = new globalThis.AbortController();
    const started = new product.DockerRuntime();
    const start = started.start.bind(started);
    // Counted from the start: what comes before it can take longer than this on some computers.
    started.start = (id, options) => { void sleep(1500).then(() => { interrupting.abort(); }); return start(id, options); };
    const stopped = await probe(product, 'idle', { runtime: started, signal: interrupting.signal });
    note('an interrupted wrapper ends the container', stopped.ending === 'interrupted' && stopped.removed, { ending: stopped.ending, wallMs: stopped.wallMs });
    const storm = await probe(product, 'processes');
    const { started: children, refused: why } = /** @type {{ started: number, refused: string }} */ (/** @type {unknown} */ (parse(storm.stdout)));
    note('processes are refused at the bound', storm.ending === 'exited' && why === 'EAGAIN' && children < DEFAULT_LIMITS.processes, { started: children, refused: why });
    const temporary = parse((await probe(product, 'temporary')).stdout);
    note('the temporary directory is bounded', temporary['end'] === 'ENOSPC' && Number(temporary['written']) <= DEFAULT_LIMITS.temporaryBytes / MiB, temporary);
    const heap = await probe(product, 'worker-heap');
    // Node.js ends the worker, or now and then the whole process: then there is no output to take for a result.
    const workerEnded = heap.ending === 'exited' && heap.exitCode === 0 && parse(heap.stdout)['worker'] === 'ERR_WORKER_OUT_OF_MEMORY';
    const processEnded = heap.ending === 'killed' && heap.stdout === '' && heap.stderr.includes('JavaScript heap out of memory');
    note('a worker past its heap ends, alone or with the process and without a result', workerEnded || processEnded, { ending: heap.ending, exitCode: heap.exitCode, output: heap.stdout.trim() });
  });

  // --- A wrapper that is killed -------------------------------------------------------------------------------
  await part('killed wrapper', async () => {
    const abandoned = mkdtempSync(path.join(tmpdir(), 'stratovigil-abandoned-'));
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url), 'hang', imageFile], { stdio: 'ignore', env: { ...process.env, TMPDIR: abandoned, TEMP: abandoned, TMP: abandoned } });
    /** @type {readonly string[]} */
    let orphans = [];
    for (let i = 0; i < 100 && orphans.length === 0; i += 1) {
      await sleep(100);
      orphans = await runtime.list(CONFINED_LABEL);
    }
    await sleep(1000);
    child.kill('SIGKILL');
    const next = await probe(product, 'temporary');
    note('the next run reports the container of a killed wrapper and does not use it', orphans.length === 1 && JSON.stringify(next.leftovers) === JSON.stringify(orphans) && next.ending === 'exited', { orphans: orphans.length, reported: next.leftovers.length });
    for (const id of orphans) await runtime.remove(id);
    rmSync(abandoned, { recursive: true, force: true, maxRetries: 5 });
  });

  // --- Product commands ---------------------------------------------------------------------------------------
  /** @type {unknown} */
  let measurements = null;
  await part('product commands', () => {
    const compared = compareNative(imageFile);
    measurements = compared.measurements;
    for (const [check, passed, observed] of compared.equal) note(check, passed, observed);
  });
  note('no container is left', (await runtime.list(CONFINED_LABEL)).length === 0, null);

  const report = {
    schema: 'stratovigil.confinement-proof/v0.1',
    at: new Date().toISOString(),
    passed: checks.every((c) => c.passed),
    image: parse(readFileSync(imageFile, 'utf8')),
    engine,
    host: { platform: platform(), release: release(), arch: arch(), cpu: cpus()[0]?.model, cpus: cpus().length, memoryBytes: totalmem(), node: process.version },
    checks,
    measurements,
  };
  writeFileSync(reportFile, withoutUser(`${JSON.stringify(report, null, 2)}\n`));
  process.stderr.write(`${String(checks.filter((c) => c.passed).length)} of ${String(checks.length)} checks passed\n`);
  if (!report.passed) process.exitCode = 1;
}

/** Takes the home directory and the name of the user out of a text. @param {string} text */
export function withoutUser(text) {
  const { username } = userInfo();
  return [homedir(), JSON.stringify(homedir()).slice(1, -1), ...(username.length > 2 && username !== 'root' ? [username] : [])].reduce((t, word) => t.replaceAll(word, '<user>'), text);
}

/**
 * The commands that read a workspace, natively and confined over the same one:
 * equal to the byte, and the workspace is left as it was.
 * @param {string} image @param {string} scratch @param {string} scenario
 * @param {{ workspace: string, runs: Record<'ingest' | 'validate' | 'verify', string> }} given
 * @returns {[string, boolean, unknown][]}
 */
function sameReading(image, scratch, scenario, { workspace, runs }) {
  const base = path.join(scratch, `reading-${scenario}`);
  const request = `${base}-request.json`;
  const account = '111111111111';
  const asks = {
    schema: 'stratovigil.request-spec/v0.1', requestId: 'req-1', principalArn: `arn:aws:iam::${account}:role/t1-caller`, action: 'sts:AssumeRole', resourceArn: `arn:aws:iam::${account}:role/t1-target`, resourceAccountId: account,
    sessionPolicy: { state: 'unknown' }, network: { state: 'not-via-vpc-endpoint', assumptionId: 'no-endpoint' }, declaredContext: [],
  };
  writeFileSync(request, JSON.stringify(asks));
  const declared = `${base}-path.json`;
  const [from, to] = [asks.principalArn, asks.resourceArn].map((arn) => ({ kind: 'principal', arn }));
  writeFileSync(declared, JSON.stringify({
    schema: 'stratovigil.path-spec/v0.1', historyId: 'h-1', start: asks.principalArn,
    candidate: {
      candidateId: 'declared-1', initialState: { foothold: from, capabilities: [], abstractState: [] }, goal: { kind: 'action-on-resource', action: asks.action, resource: to },
      transitions: [{ step: 1, family: 'assume-role', actor: from, target: to, parameters: [] }], controlledParameters: [], assumptions: [],
      domain: { accountIds: [account], regions: [], services: ['sts'] }, bounds: { maxSteps: 1, maxBranches: 1, maxEvaluations: 8 },
    },
    steps: [{ kind: 'assume-role', stepId: 's1', roleArn: asks.resourceArn, sessionName: 'session-s1', sourceIdentity: null, sessionTags: [], transitiveTagKeys: [], sessionPolicy: false }],
    requests: [{ stepId: 's1', spec: asks, domains: [] }],
  }));
  /** @param {string[]} name */
  const main = (...name) => path.join(root, 'dist', 'application', ...name, 'main.js');
  /** @param {string} form @param {string[]} args @param {string} [target] */
  const run = (form, args, target) => {
    const own = form === 'native' ? [main()] : [main('confinement'), '--image', image, '--records', `${base}-records`, ...(target === undefined ? [] : ['--new-workspace', target])];
    const { status, stdout, stderr } = spawnSync(process.execPath, [...own, ...args], { encoding: 'utf8', cwd: root });
    if (status !== 0) throw new Error(`${form} ${args.join(' ')} ended with ${String(status)}: ${stderr}`);
    return stdout;
  };
  const files = () => readdirSync(workspace, { recursive: true }).map(String).sort().join();
  const before = files();
  const viewed = ['--workspace', workspace, '--run', runs.validate, '--verification', runs.verify];
  const asked = ['--workspace', workspace, '--run', runs.ingest, '--request', request];
  const claim = `${base}-claim.json`;
  writeFileSync(claim, run('native', ['classify', ...asked, '--output', 'claim']));
  /** @type {[string, (form: string) => string][]} */
  const readings = [
    ...['json', 'html'].map((format) => /** @type {[string, (form: string) => string]} */ ([`report as ${format}`, (form) => {
      const file = `${base}-${form}.${format}`;
      return run(form, ['report', ...viewed, '--format', format, '--output', file]) + readFileSync(file, 'utf8');
    }])),
    ['baseline', (form) => {
      const file = `${base}-${form}-baseline.json`;
      return run(form, ['baseline', '--workspace', workspace, '--run', runs.ingest, '--path', declared, '--output', file]) + readFileSync(file, 'utf8');
    }],
    ['explain', (form) => run(form, ['explain', ...viewed])],
    ['classify', (form) => run(form, ['classify', ...asked, '--output', 'claim'])],
    ['verify-classification', (form) => run(form, ['verify-classification', ...asked, '--classification', claim])],
  ];
  /** @type {[string, boolean, unknown][]} */
  const found = readings.map(([name, read]) => [`${scenario}: same output of ${name}, native and confined`, read('native') === read('confined'), null]);
  const published = String(parse(run('confined', ['classify', ...asked, '--output', 'run'], `${base}-classified`))['semanticDigest']);
  found.push([`${scenario}: no command changed the workspace it was given`, files() === before, null]);
  const native = String(parse(run('native', ['classify', ...asked, '--output', 'run']))['semanticDigest']);
  found.push([`${scenario}: same semantic digest of a published classification`, published === native && /^[0-9a-f]{64}$/.test(native), { native, confined: published }]);
  return found;
}

/** Runs the frozen T1 scenarios natively and confined, three times, and compares what must be equal. @param {string} image its description */
function compareNative(image) {
  const scratch = realpathSync(mkdtempSync(path.join(tmpdir(), 'stratovigil-compare-')));
  /** @type {[string, boolean, unknown][]} */
  const equal = [];
  /** @type {Record<string, { native: number[], confined: number[], peakRssBytes: number[] }>} */
  const samples = {};
  let count = 0;
  /** @param {'native' | 'confined'} form @param {string[]} args */
  const execute = (form, args) => {
    const entry = path.join(root, 'dist', 'application', ...(form === 'native' ? ['main.js'] : ['confinement', 'main.js']));
    const began = performance.now();
    const { status, stdout, stderr } = spawnSync(process.execPath, [entry, ...args], { encoding: 'utf8', cwd: root });
    const ms = Math.round(performance.now() - began);
    if (status !== 0) throw new Error(`${form} ${args.join(' ')} ended with ${String(status)}: ${stderr}`);
    return { output: parse(stdout), ms };
  };
  /** @param {'native' | 'confined'} form @param {string} scenario */
  const chain = (form, scenario) => {
    const fixture = path.join(FIXTURES, 'm3', scenario);
    count += 1;
    const base = path.join(scratch, `${String(count)}-${form}`);
    let workspace = `${base}-0`;
    /** @type {Record<string, unknown>} */
    const digests = {};
    /** @param {string} command @param {string[]} args @param {boolean} publishes */
    const step = (command, args, publishes) => {
      const target = form === 'confined' && publishes ? `${base}-${command}` : workspace;
      const reads = command === 'ingest' && form === 'confined' ? [] : ['--workspace', workspace];
      const { output, ms } = execute(form, [...(form === 'confined' ? ['--image', image, '--records', `${base}-records`, ...(publishes ? ['--new-workspace', target] : [])] : []), command, ...reads, ...args]);
      workspace = target;
      const sample = (samples[command] ??= { native: [], confined: [], peakRssBytes: [] });
      sample[form].push(ms);
      if (publishes) {
        digests[command] = output['semanticDigest'];
        const manifest = parse(readFileSync(path.join(workspace, 'runs', `${String(output['runId'])}.json`), 'utf8'));
        if (form === 'confined') sample.peakRssBytes.push(Number(/** @type {Record<string, unknown>} */ (manifest['execution'])['peakRssBytes']));
      }
      return output;
    };
    const ingest = String(step('ingest', ['--fixture', fixture, '--config', path.join(fixture, 'ingest-config.json'), '--candidates', path.join(fixture, 'candidates.json')], true)['runId']);
    const validate = String(step('validate', ['--run', ingest, '--spec', path.join(fixture, 'validation-spec.json')], true)['runId']);
    const verify = String(step('verify', ['--run', validate], true)['runId']);
    // Run ids hash times as well, so they differ between any two runs.
    const inspected = Object.fromEntries(Object.entries(step('inspect', ['--run', validate, '--verification', verify], false)).filter(([name]) => !['validateRun', 'verifyRun'].includes(name)));
    return { digests, inspected, workspace, runs: { ingest, validate, verify } };
  };
  try {
    for (const scenario of readdirSync(path.join(FIXTURES, 'm3'), { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name).sort()) {
      const native = chain('native', scenario);
      const confined = chain('confined', scenario);
      equal.push([`${scenario}: same semantic digests and same exposed result, native and confined`, JSON.stringify([native.digests, native.inspected]) === JSON.stringify([confined.digests, confined.inspected]), { native: native.digests, confined: confined.digests }]);
      equal.push(...sameReading(image, scratch, scenario, native));
    }
    const review = ['access-review', '--fixture', path.join(FIXTURES, 'iam-group', 'review-a'), '--config', path.join(FIXTURES, 'iam-group', 'review-a.config.json')];
    equal.push(['access-review: same output, native and confined', JSON.stringify(execute('native', review).output) === JSON.stringify(execute('confined', ['--image', image, '--records', path.join(scratch, 'records'), ...review]).output), null]);
  } finally {
    rmSync(scratch, { recursive: true, force: true, maxRetries: 5 });
  }
  /** @param {number[]} values */
  const summary = (values) => {
    const ordered = [...values].sort((a, b) => a - b);
    return { runs: ordered.length, minimum: ordered[0], median: ordered[Math.floor((ordered.length - 1) / 2)], maximum: ordered[ordered.length - 1] };
  };
  const measurements = {
    note: 'wall time in ms of the whole command, one run for each T1 scenario; peak resident memory as the confined process reports it; small synthetic inputs only',
    commands: Object.fromEntries(Object.entries(samples).map(([command, s]) => [command, { native: summary(s.native), confined: summary(s.confined), ...(s.peakRssBytes.length === 0 ? {} : { peakRssBytes: summary(s.peakRssBytes) }) }])),
  };
  return { measurements, equal };
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [command, first, second] = process.argv.slice(2);
  try {
    if (command === 'hang' && first !== undefined) await probe(await open(first), 'idle');
    else if (command === 'run' && first !== undefined && second !== undefined) await prove(path.resolve(first), path.resolve(second));
    else if (command === 'all' && first !== undefined) {
      for (const args of [['pull'], ['build', path.join(first, 'image')]]) {
        const { status } = spawnSync(process.execPath, [path.join(here, 'build-image.mjs'), ...args], { stdio: 'inherit' });
        if (status !== 0) throw new Error(`build-image.mjs ${args[0] ?? ''} failed`);
      }
      await prove(path.resolve(first, 'image', 'image.json'), path.resolve(first, 'report.json'));
    } else {
      process.stderr.write('usage: node tools/confined/prove.mjs run <image.json> <report.json> | all <directory>\n');
      process.exitCode = 2;
    }
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}
