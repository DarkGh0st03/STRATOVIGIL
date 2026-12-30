// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Gives the confined commands inputs that are hostile, forged or large.
 *
 *   node tools/confined/campaign.mjs run <image.json> <report.json> [--quick]
 *   node tools/confined/campaign.mjs native <report.json>       without a container engine
 *
 * Every case runs natively and confined and must end as inputs.mjs says, in
 * the same way in both. Then runs are stopped at many moments and with little
 * memory: none may leave a result. The last part measures larger inputs, three
 * times each; `--quick` measures once. Synthetic inputs, only this image, no
 * network. A part that cannot run counts as a failed check; a case for a
 * command this build does not have is listed as not run. Exit code 0 only
 * when every check passed.
 */
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { arch, availableParallelism, cpus, platform, release, tmpdir, totalmem } from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { CANARY, FORGED, HOSTILE, LATER, NAMES, baseline, enlarge, forge, writeInput } from './inputs.mjs';
import { withoutUser } from './prove.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const DIST = path.join(root, 'dist', 'application');

/** @typedef {Record<string, unknown>} Json */
/** @typedef {{ code: number, text: string, printed: Json[], ms: number }} Ran */
/** @typedef {(args: readonly string[], target?: string) => Promise<Ran>} Execute what a command publishes goes to `target` */
/** @typedef {{ at: string, exit: number, stage: string | null, label: string | null, status: string | null, digests: string[], text: string, workspace: string, runs: Json, said: string | null, samples: { command: string, ms: number, peakRssBytes: number | null, cpuMs: number | null }[] }} Chain */

// --- Rules ---------------------------------------------------------------------------------------------------------

/** Characters that direct a terminal or hide text. */
const CONTROL = /(?!\n)[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

/**
 * Why a chain did not end as it had to. Empty when it did.
 * @param {{ end: import('./inputs.mjs').End, repeats?: boolean }} expected
 * @param {Pick<Chain, 'at' | 'exit' | 'stage' | 'label' | 'status' | 'text'>} seen
 * @param {boolean} confined
 */
export function problems({ end, repeats }, seen, confined) {
  const wanted = 'at' in end ? { at: end.at, exit: end.exit, stage: end.stage } : { at: 'end', exit: 0, label: end.label, status: end.status };
  const found = Object.entries(wanted).filter(([key, value]) => /** @type {Json} */ (seen)[key] !== value).map(([key, value]) => `${key} is ${String(/** @type {Json} */ (seen)[key])}, not ${String(value)}`);
  if (repeats !== true && seen.text.includes(CANARY)) found.push('the output repeats the hostile text');
  // The native command line prints JSON as it is; the confined one writes these characters as escapes.
  if (confined && CONTROL.test(seen.text)) found.push('the output has characters that direct a terminal');
  return found;
}

/**
 * Whether a command ended because the verification it completed has the status
 * FAILED. Later builds give this an exit code of its own.
 * @param {string} command @param {number} code @param {string | null} status
 */
export const failedVerification = (command, code, status) => command === 'verify' && code === 76 && status === 'FAILED';

/** The parts of a chain that may not depend on confinement. @param {Chain} chain */
export const outcome = ({ at, exit, stage, label, status, digests }) => JSON.stringify({ at, exit, stage, label, status, digests });

/**
 * Whether a run that was given little time or memory ended well: with its
 * whole result, or stopped and with none.
 * @param {{ code: number, published: boolean, label: unknown, printed: string }} seen @param {string} label
 */
export function whole({ code, published, label: given, printed }, label) {
  if (code === 0) return published && given === label;
  return !published && !/"(engineLabel|verificationStatus)"/.test(printed);
}

/**
 * The kinds of end that no run of a series had. The bound on a file is also the
 * kernel's: the command may fail at it before the wrapper sees the size.
 * @param {readonly string[]} endings as `bound: end`
 */
export function unreached(endings) {
  /** @type {[string, (ending: string) => boolean][]} */
  const kinds = [
    ['no run was stopped by the time', (e) => e.endsWith(' ms: timeout')],
    ['no run was stopped by the memory', (e) => e.endsWith(' MiB: out-of-memory')],
    ['no run was stopped by the number of files', (e) => e === '1 file: output-limit'],
    ['no run was stopped by the size of its files', (e) => e.startsWith('4 KiB: ') && !e.endsWith('whole result')],
    ['no run came to its end', (e) => e.endsWith('whole result')],
  ];
  return kinds.filter(([, is]) => !endings.some(is)).map(([problem]) => problem);
}

/** The arguments of a native command as the profile takes them: the base is the workspace, and the output is not named. @param {readonly string[]} args */
export const confinedForm = (args) => args.filter((a, i) => a !== '--into' && args[i - 1] !== '--into').map((a) => (a === '--base' ? '--workspace' : a));

/** @param {readonly number[]} values */
export function summary(values) {
  const ordered = [...values].sort((a, b) => a - b);
  return { runs: ordered.length, minimum: ordered[0], median: ordered[Math.floor((ordered.length - 1) / 2)], maximum: ordered[ordered.length - 1] };
}

/** The JSON documents in what a command printed, each ending with a `}` of its own line. @param {string} text @returns {Json[]} */
export function documents(text) {
  return text.split(/(?<=^\}\n)/m).flatMap((part) => {
    try {
      /** @type {unknown} */
      const value = JSON.parse(part);
      return typeof value === 'object' && value !== null ? [/** @type {Json} */ (value)] : [];
    } catch {
      return [];
    }
  });
}

/**
 * What a command said about an end that was not expected: the message or the
 * reasons of its last document, or else the end of what it printed.
 * @param {Pick<Ran, 'text' | 'printed'>} ran
 */
export function said({ text, printed }) {
  const last = printed.findLast((p) => typeof p['message'] === 'string' || Array.isArray(p['reasons']));
  if (last === undefined) return text.trim().slice(-1000);
  /** @type {unknown[]} */
  const parts = [last['message'], last['reasons']].flat();
  return parts.filter((s) => typeof s === 'string').join('; ').slice(0, 1000);
}

/** @param {string} text @returns {unknown} */
const parse = (text) => JSON.parse(text);

// --- Running a command --------------------------------------------------------------------------------------------

/** Makes a native command write its CPU time to the file named by a variable. */
const CPU_TIME = `data:text/javascript,${encodeURIComponent("import { writeFileSync } from 'node:fs'; process.on('exit', () => { const u = process.resourceUsage(); writeFileSync(process.env.CAMPAIGN_CPU, String(Math.round((u.userCPUTime + u.systemCPUTime) / 1000))); });")}`;

/** @param {readonly string[]} args @param {NodeJS.ProcessEnv} [env] @returns {Promise<Ran>} */
function node(args, env = {}) {
  return new Promise((resolve, reject) => {
    const began = performance.now();
    const child = spawn(process.execPath, args, { cwd: root, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.setEncoding('utf8').on('data', (/** @type {string} */ text) => { out += text; });
    child.stderr.setEncoding('utf8').on('data', (/** @type {string} */ text) => { err += text; });
    child.on('error', reject).on('close', (code) => { resolve({ code: code ?? -1, text: out + err, printed: [...documents(out), ...documents(err)], ms: Math.round(performance.now() - began) }); });
  });
}

/** @param {Json[]} printed @param {string} key @returns {string | null} */
const first = (printed, key) => {
  const value = printed.map((p) => p[key]).find((v) => typeof v === 'string');
  return typeof value === 'string' ? value : null;
};

/** @param {string | null} image its description; null for native runs @param {string} directory */
function forms(image, directory) {
  let count = 0;
  const cpuFile = () => { count += 1; return path.join(directory, `cpu-${String(count)}`); };
  /** @type {Execute} */
  const native = (args) => node([path.join(DIST, 'main.js'), ...args]);
  /** @type {Execute} */
  const confined = (args, target) => node([path.join(DIST, 'confinement', 'main.js'), '--image', image ?? '', '--records', path.join(directory, 'records'), ...(target === undefined ? [] : ['--new-workspace', target]), ...args]);
  /** @param {readonly string[]} args */
  const timed = async (args) => {
    const file = cpuFile();
    const ran = await node(['--import', CPU_TIME, path.join(DIST, 'main.js'), ...args], { CAMPAIGN_CPU: file });
    return { ran, cpuMs: Number(readFileSync(file, 'utf8')) };
  };
  return { native, confined, timed };
}
/** @typedef {ReturnType<typeof forms>} Forms */

/**
 * ingest, validate and verify over one input, up to the first that fails.
 * @param {Forms} forms @param {'native' | 'confined'} form @param {string} input @param {string} base
 * @param {{ alter?: (workspace: string, run: string) => string, last?: string }} [options] alter: changes the run of `validate` before it is verified
 * @returns {Promise<Chain>}
 */
async function chain({ native, confined, timed }, form, input, base, { alter, last } = {}) {
  /** @type {Chain} */
  const seen = { at: 'end', exit: 0, stage: null, label: null, status: null, digests: [], text: '', workspace: `${base}-0`, runs: {}, said: null, samples: [] };
  let run = '';
  for (const command of ['ingest', 'validate', 'verify']) {
    /** @type {Record<string, string[]>} */
    const args = {
      ingest: ['--fixture', input, '--config', path.join(input, NAMES.config), '--candidates', path.join(input, NAMES.candidates)],
      validate: ['--run', run, '--spec', path.join(input, NAMES.spec)],
      verify: ['--run', run],
    };
    const target = form === 'native' ? seen.workspace : `${base}-${command}`;
    const place = command === 'ingest' && form === 'confined' ? [] : ['--workspace', seen.workspace];
    const full = [command, ...place, ...(args[command] ?? [])];
    const { ran, cpuMs } = form === 'confined' ? { ran: await confined(full, target), cpuMs: null } : last === undefined ? { ran: await native(full), cpuMs: null } : await timed(full);
    seen.text += ran.text;
    if (ran.code !== 0 && !failedVerification(command, ran.code, first(ran.printed, 'verificationStatus'))) return { ...seen, at: command, exit: ran.code, stage: first(ran.printed, 'stage'), said: said(ran) };
    run = first(ran.printed, 'runId') ?? '';
    seen.runs[command] = run;
    seen.workspace = target;
    seen.digests.push(first(ran.printed, 'semanticDigest') ?? '');
    seen.label = first(ran.printed, 'engineLabel');
    seen.status = first(ran.printed, 'verificationStatus');
    const manifest = /** @type {{ execution: { peakRssBytes: number } }} */ (parse(readFileSync(path.join(target, 'runs', `${run}.json`), 'utf8')));
    seen.samples.push({ command, ms: ran.ms, peakRssBytes: manifest.execution.peakRssBytes, cpuMs });
    if (command === last) return seen;
    if (command === 'validate' && alter !== undefined) run = alter(seen.workspace, run);
  }
  return seen;
}

/** Runs `work` for every item, a few at a time. @template T @param {readonly T[]} items @param {(item: T, index: number) => Promise<void>} work */
async function several(items, work) {
  let next = 0;
  const width = Math.max(1, Math.min(4, availableParallelism()));
  await Promise.all(Array.from({ length: width }, async () => {
    for (let i = next++; i < items.length; i = next++) await work(/** @type {T} */ (items[i]), i);
  }));
}

// --- The campaign -------------------------------------------------------------------------------------------------

/** @param {string | null} image its description; null for native runs @param {string} reportFile @param {{ quick?: boolean, sizes?: boolean }} [options] sizes: false leaves the large inputs out */
export async function campaign(image, reportFile, { quick = false, sizes: measured = true } = {}) {
  if (existsSync(reportFile)) throw new Error(`${reportFile} exists`);
  const scratch = realpathSync(mkdtempSync(path.join(tmpdir(), 'stratovigil-campaign-')));
  // Every run gets this as its temporary directory, so that what one leaves behind is seen.
  const temporary = path.join(scratch, 'temporary');
  mkdirSync(temporary);
  const callers = ['TMPDIR', 'TEMP', 'TMP'].map((name) => /** @type {const} */ ([name, process.env[name]]));
  for (const [name] of callers) process.env[name] = temporary;
  const all = forms(image, scratch);
  /** @type {readonly ('native' | 'confined')[]} */
  const kinds = image === null ? ['native'] : ['native', 'confined'];
  /** @type {{ check: string, passed: boolean, observed: unknown }[]} */
  const checks = [];
  /** @type {{ case: string, form: string, reason: string }[]} */
  const notRun = [];
  /** @param {string} check @param {readonly string[]} found @param {unknown} observed @param {readonly (string | null)[]} [words] what the runs said, kept when something was found */
  const note = (check, found, observed, words = []) => {
    const kept = words.filter((w) => w !== null);
    checks.push({ check, passed: found.length === 0, observed: found.length === 0 ? observed : { problems: found, observed, ...(kept.length === 0 ? {} : { said: kept }) } });
    process.stderr.write(`${found.length === 0 ? 'pass' : 'FAIL'}  ${check}${found.length === 0 ? '' : `: ${found.join('; ')}`}\n`);
  };
  /** @param {string} name @param {() => Promise<void>} run */
  const part = async (name, run) => {
    await run().catch((/** @type {unknown} */ error) => { note(`the part "${name}" ran to its end`, [error instanceof Error ? error.message : String(error)], null); });
  };
  /** @param {string} name @param {import('./inputs.mjs').Files} files */
  const saved = (name, files) => {
    const directory = path.join(scratch, name);
    writeInput(directory, files);
    return directory;
  };
  /** @param {Chain} c */
  const brief = (c) => ('exit' in c && c.exit !== 0 ? { at: c.at, exit: c.exit, stage: c.stage } : { label: c.label, status: c.status });

  try {
    await part('hostile inputs', () => several(HOSTILE, async (item, i) => {
      const files = baseline();
      item.change(files);
      const input = saved(`hostile-${String(i)}`, files);
      const seen = [];
      for (const kind of kinds) seen.push(await chain(all, kind, input, `${input}-${kind}`));
      const found = seen.flatMap((c, k) => problems(item, c, kinds[k] === 'confined').map((p) => `${kinds[k] ?? ''}: ${p}`));
      if (new Set(seen.map(outcome)).size !== 1) found.push('native and confined differ');
      note(item.name, found, brief(/** @type {Chain} */ (seen[seen.length - 1])), seen.map((c) => c.said));
    }));

    await part('forged results', () => several(FORGED, async (item, i) => {
      const files = baseline();
      item.change?.(files);
      const input = saved(`forged-${String(i)}`, files);
      const seen = [];
      for (const kind of kinds) seen.push(await chain(all, kind, input, `${input}-${kind}`, { alter: (workspace, run) => forge(workspace, run, item.role, item.edit) }));
      note(item.name, seen.flatMap((c, k) => (c.at === 'end' && c.status === item.status ? [] : [`${kinds[k] ?? ''}: ended with ${JSON.stringify(brief(c))}`])), { status: item.status }, seen.map((c) => c.said));
    }));

    await part('commands of later builds', async () => {
      for (const [i, item] of LATER.entries()) {
        const files = baseline();
        item.change?.(files);
        const input = saved(`later-${String(i)}`, files);
        for (const kind of kinds) {
          // Confined, a given workspace is always a read-only base and the output is always apart.
          const needs = kind === 'confined' && item.needs === '--base' ? 'verify' : item.needs;
          const help = (await (kind === 'native' ? node([path.join(DIST, 'main.js'), '--help']) : node([path.join(DIST, 'confinement', 'main.js'), '--help']))).text;
          if (!help.split('\n').some((line) => line.startsWith(`  ${needs} `) || (needs.startsWith('--') && line.includes(`${needs} `)))) {
            notRun.push({ case: item.name, form: kind, reason: `this build has no ${needs}${kind === 'native' ? '' : ' in the confined profile'}` });
            continue;
          }
          const before = await chain(all, 'native', input, `${input}-for-${kind}`);
          const fresh = `${input}-${kind}-new`;
          const args = (kind === 'native' ? item.args : confinedForm(item.args)).map((a) => a.replace('@workspace', before.workspace).replace('@input', input).replace('@new', fresh).replace(/^@(ingest|validate|verify)$/, (_, command) => String(before.runs[String(command)])));
          const kept = readdirSync(path.join(before.workspace, 'runs')).length;
          const ran = await (kind === 'native' ? all.native(args) : all.confined(args, item.publishes === true ? fresh : undefined));
          const text = item.writes === true && existsSync(fresh) ? readFileSync(fresh, 'utf8') : ran.text;
          note(`${item.name}, ${kind}`, [
            ...(before.at === 'end' ? [] : ['the chain before it failed']),
            ...(ran.code === item.exit ? [] : [`exit code ${String(ran.code)}, not ${String(item.exit)}`]),
            ...(item.exit === 0 && CONTROL.test(text) ? ['characters that direct a terminal'] : []),
            ...(item.forbidden?.test(text) === true ? ['markup that is not text'] : []),
            ...((item.exit !== 0 || item.needs === '--base' || kind === 'confined') && readdirSync(path.join(before.workspace, 'runs')).length !== kept ? ['the given workspace changed'] : []),
            ...(kind === 'confined' && item.exit !== 0 && existsSync(fresh) ? ['a command that failed left a result'] : []),
          ], { exit: ran.code }, [before.said, ran.code === 0 ? null : said(ran)]);
        }
      }
    });

    if (image !== null) await part('stopped runs', () => stopped(image, scratch, all, note, saved));

    /** @type {Json[]} */
    const measurements = [];
    if (measured) await part('large inputs', async () => {
      /** Roles added to T1a, documents, and the last command that has room for it. @type {[string, number, number, string, number][]} */
      const sizes = [['small', 0, 0, 'verify', 3], ['medium', 100, 100, 'verify', 3], ['large', 750, 750, 'verify', 3], ['largest for ingest', 1200, 1200, 'ingest', 3]];
      for (const [name, roles, count, last, runs] of sizes) {
        const input = saved(`size-${String(roles)}`, enlarge(roles, { documents: Math.max(1, count) }));
        /** @type {Record<string, Record<string, number[]>>} */
        const samples = {};
        /** @type {Set<string>} */
        const outcomes = new Set();
        let workspaceBytes = 0;
        for (let i = 0; i < (quick ? 1 : runs); i += 1) {
          for (const kind of kinds) {
            const base = `${input}-${kind}-${String(i)}`;
            const seen = await chain(all, kind, input, base, { last });
            outcomes.add(outcome(seen));
            if (seen.exit !== 0) throw new Error(`${name}, ${kind}: ${JSON.stringify(brief(seen))}: ${seen.said ?? ''}`);
            for (const s of seen.samples) {
              const row = (samples[`${s.command} ${kind}`] ??= { ms: [], peakRssBytes: [], cpuMs: [] });
              row['ms']?.push(s.ms);
              if (s.peakRssBytes !== null) row['peakRssBytes']?.push(s.peakRssBytes);
              if (s.cpuMs !== null) row['cpuMs']?.push(s.cpuMs);
            }
            workspaceBytes = sizeOf(seen.workspace);
            for (const command of ['0', 'ingest', 'validate', 'verify']) rmSync(`${base}-${command}`, { recursive: true, force: true, maxRetries: 5 });
          }
        }
        const label = last === 'verify' ? { label: 'VALIDATED', status: 'VERIFIED' } : null;
        note(`large inputs: ${name}`, [
          ...(outcomes.size === 1 ? [] : ['the runs differ']),
          ...(label === null || [...outcomes].every((o) => o.includes('"label":"VALIDATED","status":"VERIFIED"')) ? [] : ['the answer changed']),
        ], { roles });
        measurements.push({
          size: name, addedRoles: roles, inputBytes: sizeOf(input), workspaceBytes,
          commands: Object.fromEntries(Object.entries(samples).map(([key, row]) => [key, Object.fromEntries(Object.entries(row).filter(([, values]) => values.length > 0).map(([k, values]) => [k, summary(values)]))])),
        });
      }
      // More than a bound of the product allows: the right answer or an error of the command, never the end of the container.
      await several([850, 5000], async (roles) => {
        const input = saved(`over-${String(roles)}`, enlarge(roles, { documents: Math.min(roles, 1000) }));
        const seen = await chain(all, image === null ? 'native' : 'confined', input, `${input}-run`);
        note(`large inputs: ${String(roles)} more roles`, seen.exit === 74 || (seen.label === 'VALIDATED' && seen.status === 'VERIFIED') ? [] : ['neither the answer nor an error of the command'], brief(seen), [seen.said]);
      });
    });

    const left = leftBehind(scratch, temporary);
    note('no run left a temporary directory or a part of a result', left, null);

    /** @type {Json | null} */
    let engine = null;
    if (image !== null) {
      const { runtime, label } = await docker();
      engine = /** @type {Json} */ (/** @type {unknown} */ (await runtime.describe()));
      const left = (await runtime.list(label)).length;
      note('no container is left', left === 0 ? [] : [`${String(left)} left`], null);
    }
    const report = {
      schema: 'stratovigil.confinement-campaign/v0.1',
      at: new Date().toISOString(),
      passed: checks.every((c) => c.passed),
      form: image === null ? 'native only' : 'native and confined',
      image: image === null ? null : parse(readFileSync(image, 'utf8')),
      engine,
      host: { platform: platform(), release: release(), arch: arch(), cpu: cpus()[0]?.model, cpus: cpus().length, memoryBytes: totalmem(), node: process.version },
      checks: checks.sort((a, b) => (a.check < b.check ? -1 : 1)),
      notRun,
      measurements: { note: 'wall time in ms of the whole command, its CPU time in ms (native only), peak resident memory as the process reports it; synthetic inputs', sizes: measurements },
    };
    writeFileSync(reportFile, withoutUser(`${JSON.stringify(report, null, 2)}\n`));
    process.stderr.write(`${String(checks.filter((c) => c.passed).length)} of ${String(checks.length)} checks passed, ${String(notRun.length)} not run\n`);
    if (!report.passed) process.exitCode = 1;
  } finally {
    for (const [name, value] of callers) {
      if (value === undefined) Reflect.deleteProperty(process.env, name);
      else process.env[name] = value;
    }
    rmSync(scratch, { recursive: true, force: true, maxRetries: 5 });
  }
}

/** What the wrapper makes for a run and has to remove. @param {string} results @param {string} temporary */
export const leftBehind = (results, temporary) => [
  ...readdirSync(temporary).filter((name) => name.startsWith('stratovigil-confined-')),
  ...readdirSync(results).filter((name) => name.includes('.incomplete-')),
];

/** @param {string} directory @returns {number} */
function sizeOf(directory) {
  return readdirSync(directory, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).reduce((sum, e) => sum + statSync(path.join(e.parentPath, e.name)).size, 0);
}

/** @param {string} name @returns {Promise<unknown>} */
const compiled = (name) => import(pathToFileURL(path.join(root, 'dist', ...name.split('/'))).href);

async function docker() {
  const { DockerRuntime } = /** @type {typeof import('../../src/adapters/docker-runtime.js')} */ (await compiled('adapters/docker-runtime.js'));
  const { CONFINED_LABEL, DEFAULT_LIMITS } = /** @type {typeof import('../../src/application/confinement/profile.js')} */ (await compiled('application/confinement/profile.js'));
  const { runConfined } = /** @type {typeof import('../../src/application/confinement/command.js')} */ (await compiled('application/confinement/command.js'));
  return { runtime: new DockerRuntime(), label: CONFINED_LABEL, limits: DEFAULT_LIMITS, runConfined };
}

/**
 * validate and verify with too little time or memory. A run ends with its
 * whole result or without any.
 * @param {string} image @param {string} scratch @param {Forms} all
 * @param {(check: string, found: readonly string[], observed: unknown) => void} note
 * @param {(name: string, files: import('./inputs.mjs').Files) => string} saved
 */
async function stopped(image, scratch, all, note, saved) {
  const { runtime, limits, runConfined } = await docker();
  const input = saved('stopped', baseline());
  // Each command gets the workspace as it is before it: a result that is there already would not be written again.
  const before = {
    validate: await chain(all, 'native', input, `${input}-ingested`, { last: 'ingest' }),
    verify: await chain(all, 'native', input, `${input}-validated`, { last: 'validate' }),
  };
  const MiB = 1024 * 1024;
  /** @type {[string, Partial<typeof limits>][]} */
  const bounds = [
    ...Array.from({ length: 12 }, (_, i) => /** @type {[string, Partial<typeof limits>]} */ ([`${String(150 + i * 120)} ms`, { wallMs: 150 + i * 120 }])),
    ...[16, 32, 48, 64, 96, 128, 192].map((size) => /** @type {[string, Partial<typeof limits>]} */ ([`${String(size)} MiB`, { memoryBytes: size * MiB }])),
    ['1 file', { outputFiles: 1 }],
    ['4 KiB', { outputBytes: 4096 }],
  ];
  /** @type {Record<string, string[]>} */
  const endings = { validate: [], verify: [] };
  /** @type {Record<string, string[]>} */
  const wrong = { validate: [], verify: [] };
  const cases = /** @type {const} */ (['validate', 'verify']).flatMap((command) => bounds.map(([name, limit]) => ({ command, name, limit })));
  await several(cases, async ({ command, name, limit }, i) => {
    const target = path.join(scratch, `stopped-${String(i)}`);
    let printed = '';
    const args = command === 'validate' ? ['--run', String(before.validate.runs['ingest']), '--spec', path.join(input, NAMES.spec)] : ['--run', String(before.verify.runs['validate'])];
    const code = await runConfined(['--image', image, '--records', path.join(scratch, 'records'), '--new-workspace', target, command, '--workspace', before[command].workspace, ...args],
      { runtime, limits: { ...limits, ...limit }, io: { out: (t) => { printed += t; }, error: (t) => { printed += t; } } });
    const json = documents(printed);
    endings[command]?.push(`${name}: ${code === 0 ? 'whole result' : (first(json, 'ending') ?? `exit ${String(code)}, ${said({ text: printed, printed: json })}`)}`);
    if (!whole({ code, published: existsSync(target), label: first(json, 'engineLabel'), printed }, 'VALIDATED')) wrong[command]?.push(`${name}: exit ${String(code)} with ${existsSync(target) ? 'a workspace' : 'no workspace'}`);
  });
  for (const command of ['validate', 'verify']) {
    const seen = (endings[command] ?? []).sort((a, b) => parseInt(a, 10) - parseInt(b, 10));
    note(`stopped runs: ${command} leaves its whole result or none`, wrong[command] ?? [], seen);
    // Otherwise the bounds were too wide or too narrow to show anything.
    note(`stopped runs: ${command} was stopped by every kind of bound, and ended in other runs`, unreached(seen), null);
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [command, ...rest] = process.argv.slice(2);
  const quick = rest.includes('--quick');
  const files = rest.filter((a) => a !== '--quick');
  try {
    if (command === 'native' && files.length === 1) await campaign(null, path.resolve(files[0] ?? ''), { quick });
    else if (command === 'run' && files.length === 2) {
      await campaign(path.resolve(files[0] ?? ''), path.resolve(files[1] ?? ''), { quick });
    } else {
      process.stderr.write('usage: node tools/confined/campaign.mjs run <image.json> <report.json> [--quick] | native <report.json> [--quick]\n');
      process.exitCode = 2;
    }
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}
