// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The whole check of the confined profile on one computer, with one command.
 *
 *   node tools/confined/acceptance.mjs <directory>
 *
 * Looks first whether this computer can do it, then downloads the base image,
 * builds, runs the proof and the campaign, and writes <directory>/report.json
 * with both reports in it. <directory> must not exist. A step that fails does
 * not hide the others: the report is written whenever the steps could begin.
 * Exit code 0 only when everything passed, 2 when this computer is not ready
 * and nothing was done.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, statfsSync, writeFileSync } from 'node:fs';
import { freemem } from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { withoutUser } from './prove.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..', '..');
const GiB = 1024 ** 3;

/** @param {string} command @param {readonly string[]} args */
function ask(command, args) {
  const { status, stdout } = spawnSync(command, args, { cwd: root, encoding: 'utf8' });
  return status === 0 ? stdout.trim() : null;
}

/**
 * What is seen of a computer. `engine` and `commit` are null when the program
 * did not answer.
 * @typedef {{ node: string, wantedNode: string, packages: boolean, engine: string | null, commit: string | null, changed: boolean, freeDiskBytes: number, freeMemoryBytes: number, free: boolean }} Seen
 */

/** Why this computer cannot do the check yet. Empty when it can. @param {Seen} seen */
export function obstacles(seen) {
  return [
    ...(seen.free ? [] : ['the directory exists already: name a new one']),
    ...(seen.node === seen.wantedNode ? [] : [`Node.js is ${seen.node}, and ${seen.wantedNode} is needed`]),
    ...(seen.packages ? [] : ['the packages are not installed: run "npm ci --ignore-scripts"']),
    ...(seen.engine === null ? ['Docker does not answer: start Docker Desktop and wait until it runs'] : seen.engine === 'linux' ? [] : [`Docker runs ${seen.engine} containers: switch it to Linux containers`]),
    ...(seen.commit === null ? ['this is not a clone of the repository, so the report could not name its commit'] : seen.changed ? ['files of the repository were changed: use a fresh clone'] : []),
    ...(seen.freeDiskBytes >= 5 * GiB ? [] : ['less than 5 GB of disk is free']),
    ...(seen.freeMemoryBytes >= 2 * GiB ? [] : ['less than 2 GB of memory is free: close other programs']),
  ];
}

/** @param {string} directory @returns {Seen} */
function look(directory) {
  const disk = statfsSync(root);
  return {
    node: process.version,
    wantedNode: `v${readFileSync(path.join(root, '.nvmrc'), 'utf8').trim()}`,
    packages: existsSync(path.join(root, 'node_modules', 'typescript')),
    engine: ask('docker', ['version', '--format', '{{.Server.Os}}']),
    commit: ask('git', ['rev-parse', 'HEAD']),
    changed: ask('git', ['status', '--porcelain', '--untracked-files=no']) !== '',
    freeDiskBytes: disk.bavail * disk.bsize,
    freeMemoryBytes: freemem(),
    free: !existsSync(directory),
  };
}

/** @typedef {{ name: string, needs: readonly string[], script: string, args: readonly string[], report?: string }} Step */
/** @param {string} directory @returns {readonly Step[]} */
export function steps(directory) {
  const image = path.join(directory, 'image', 'image.json');
  return [
    { name: 'download', needs: [], script: 'build-image.mjs', args: ['pull'] },
    { name: 'image', needs: ['download'], script: 'build-image.mjs', args: ['build', path.join(directory, 'image')], report: image },
    { name: 'proof', needs: ['image'], script: 'prove.mjs', args: ['run', image, path.join(directory, 'proof.json')], report: path.join(directory, 'proof.json') },
    // Also after a failed proof: what fails there may explain what fails here.
    { name: 'campaign', needs: ['image'], script: 'campaign.mjs', args: ['run', image, path.join(directory, 'campaign.json')], report: path.join(directory, 'campaign.json') },
  ];
}

/** @typedef {{ name: string, state: 'passed' | 'failed' | 'not run', seconds: number, sha256: string | null, report: unknown }} Result */

/**
 * Runs the steps in order. A step runs only when those it needs have passed.
 * @param {readonly Step[]} list @param {(step: Step) => number | null} execute gives the exit code
 * @returns {Result[]}
 */
export function follow(list, execute) {
  /** @type {Result[]} */
  const results = [];
  for (const step of list) {
    const ready = step.needs.every((name) => results.some((r) => r.name === name && r.state === 'passed'));
    const began = performance.now();
    const passed = ready && execute(step) === 0;
    const text = ready && step.report !== undefined && existsSync(step.report) ? readFileSync(step.report, 'utf8') : null;
    /** @type {unknown} */
    const report = text === null ? null : JSON.parse(text);
    results.push({
      name: step.name,
      // A step that should have left a report and did not has not passed, whatever it says.
      state: !ready ? 'not run' : passed && (step.report === undefined || text !== null) ? 'passed' : 'failed',
      seconds: Math.round((performance.now() - began) / 1000),
      sha256: text === null ? null : createHash('sha256').update(text).digest('hex'),
      report,
    });
  }
  return results;
}

/** @param {string} directory */
function accept(directory) {
  const seen = look(directory);
  const found = obstacles(seen);
  if (found.length > 0) {
    process.stderr.write(`This computer is not ready. Nothing was done.\n${found.map((f) => `- ${f}\n`).join('')}`);
    return 2;
  }
  mkdirSync(directory, { recursive: true });
  const results = follow(steps(directory), (step) => {
    process.stderr.write(`\n== ${step.name}\n`);
    return spawnSync(process.execPath, [path.join(here, step.script), ...step.args], { cwd: root, stdio: ['ignore', 'ignore', 'inherit'] }).status;
  });
  const passed = results.every((r) => r.state === 'passed');
  const file = path.join(directory, 'report.json');
  writeFileSync(file, withoutUser(`${JSON.stringify({ schema: 'stratovigil.confinement-acceptance/v0.1', at: new Date().toISOString(), passed, commit: seen.commit, node: seen.node, steps: results }, null, 2)}\n`));
  process.stderr.write(`\n${results.map((r) => `${r.state.padEnd(8)} ${r.name} (${String(r.seconds)} s)\n`).join('')}\n${passed ? 'Everything passed.' : 'Not everything passed. Change nothing and do not repeat it.'} The report is ${file}\n`);
  return passed ? 0 : 1;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [directory, ...more] = process.argv.slice(2);
  if (directory === undefined || more.length > 0) {
    process.stderr.write('usage: node tools/confined/acceptance.mjs <directory>\n');
    process.exitCode = 2;
  } else process.exitCode = accept(path.resolve(directory));
}
