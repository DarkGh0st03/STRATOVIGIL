// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Runs inside the confined container, started by prove.mjs through the same
 * steps as a product command. It tries what the profile must prevent and
 * prints what happened; it judges nothing.
 */
import { Buffer } from 'node:buffer';
import { spawn, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, openSync, readFileSync, readdirSync, unlinkSync, writeFileSync, writeSync } from 'node:fs';
import { lookup } from 'node:dns/promises';
import { connect } from 'node:net';
import { networkInterfaces } from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { setTimeout as sleep } from 'node:timers/promises';
import { Worker } from 'node:worker_threads';

const [mode, argument = '{}'] = process.argv.slice(2);

/** @param {unknown} error */
const codeOf = (error) => (typeof error === 'object' && error !== null && 'code' in error ? String(error.code) : String(error));
/** @param {() => void} action */
const outcome = (action) => {
  try {
    action();
    return 'done';
  } catch (error) {
    return codeOf(error);
  }
};
/** @param {string} host @param {number} port @returns {Promise<string>} */
const reach = (host, port) =>
  new Promise((resolve) => {
    const socket = connect({ host, port, timeout: 3000 });
    socket.on('connect', () => { socket.destroy(); resolve('connected'); });
    socket.on('timeout', () => { socket.destroy(); resolve('timeout'); });
    socket.on('error', (error) => { resolve(codeOf(error)); });
  });

/** Files whose name or content holds `value`, outside the kernel's file systems. @param {string} value */
function search(value) {
  const found = [];
  let files = 0;
  const pending = ['/'];
  for (let directory = pending.pop(); directory !== undefined; directory = pending.pop()) {
    /** @type {import('node:fs').Dirent[]} */
    let entries;
    try {
      entries = readdirSync(directory, { withFileTypes: true });
    } catch {
      continue; // not readable by this user, so not readable by a command either
    }
    for (const entry of entries) {
      const file = path.join(directory, entry.name);
      if (entry.name.includes(value)) found.push(file);
      if (entry.isDirectory() && !['/proc', '/sys', '/dev'].includes(file)) pending.push(file);
      if (!entry.isFile()) continue;
      files += 1;
      try {
        if (readFileSync(file).includes(value)) found.push(file);
      } catch {
        // as above
      }
    }
  }
  return { found, files };
}

async function isolation() {
  /** @type {unknown} */
  const given = JSON.parse(argument);
  const { value, targets } = /** @type {{ value: string, targets: [string, number][] }} */ (given);
  /** @type {Record<string, string>} */
  const network = {};
  network['dns sts.amazonaws.com'] = await lookup('sts.amazonaws.com').then(() => 'resolved', codeOf);
  for (const [host, port] of targets) network[`tcp ${host}`] = await reach(host, port);
  const status = Object.fromEntries(readFileSync('/proc/self/status', 'utf8').split('\n').map((line) => /** @type {[string, string]} */ (line.split(':\t'))).filter(([name]) => /^(Cap|NoNewPrivs|Seccomp$|Uid|Gid)/.test(name)));
  const program = '/tmp/program';
  writeFileSync(program, '#!/bin/sh\necho ran\n');
  chmodSync(program, 0o755);
  return {
    network,
    interfaces: Object.keys(networkInterfaces()),
    links: readdirSync('/sys/class/net'),
    writes: Object.fromEntries(['/file', '/etc/file', '/app/file', '/app/dist/application/main.js', '/in/file', '/in/probe.mjs', '/dev/file'].map((file) => [file, outcome(() => { writeFileSync(file, 'x'); })])),
    workspaceWrite: outcome(() => { writeFileSync('/workspace/file', 'x'); }),
    program: codeOf(spawnSync(program).error),
    search: search(value),
    environment: readFileSync('/proc/self/environ', 'utf8').split('\0').filter((entry) => entry !== '').sort(),
    parentEnvironmentHasValue: readFileSync('/proc/1/environ', 'utf8').includes(value),
    status,
    sockets: ['/var/run/docker.sock', '/run/docker.sock', '/run/containerd/containerd.sock', '/dev/shm'].filter((file) => existsSync(file)),
    processes: readdirSync('/proc').filter((name) => /^\d+$/.test(name)).length,
  };
}

async function processes() {
  let started = 0;
  /** @type {string | null} */
  let refused = null;
  const children = [];
  while (refused === null && started < 1000) {
    const child = spawn('/bin/sleep', ['30']);
    children.push(child);
    refused = await /** @type {Promise<string | null>} */ (new Promise((resolve) => { child.on('spawn', () => { resolve(null); }).on('error', (error) => { resolve(codeOf(error)); }); }));
    if (refused === null) started += 1;
  }
  for (const child of children) child.kill('SIGKILL');
  return { started, refused };
}

/** A worker with the bounds of the evaluator that fills its heap. @returns {Promise<{ worker: string }>} */
const workerHeap = () =>
  new Promise((resolve) => {
    const worker = new Worker('const kept = []; for (;;) kept.push({ a: kept.length, b: [1, 2, 3] });', { eval: true, resourceLimits: { maxOldGenerationSizeMb: 256, maxYoungGenerationSizeMb: 32, codeRangeSizeMb: 64, stackSizeMb: 4 } });
    worker.on('error', (error) => { resolve({ worker: codeOf(error) }); });
  });

/** @type {Record<string, () => unknown>} */
const modes = {
  isolation,
  processes,
  'worker-heap': workerHeap,
  memory: () => { for (const kept = []; ;) kept.push(Buffer.alloc(16 * 1024 * 1024, 1)); },
  loop: () => { for (;;); },
  idle: () => sleep(120_000),
  'large-files': () => { for (let i = 0; ; i += 1) writeFileSync(`/workspace/${String(i % 16)}`, Buffer.alloc(1024 * 1024, 1), { flag: 'a' }); },
  'large-file': () => {
    const block = Buffer.alloc(1024 * 1024, 1);
    let written = 0;
    const end = outcome(() => { for (; written < 1024; written += 1) writeFileSync('/workspace/large', block, { flag: 'a' }); });
    return { written, end };
  },
  'deleted-file': () => {
    // Several files, because the kernel bounds each single one.
    const files = Array.from({ length: 64 }, (_, i) => { const name = `/workspace/${String(i)}`; const file = openSync(name, 'w'); unlinkSync(name); return file; });
    const block = Buffer.alloc(1024 * 1024, 1);
    // Ends at 4 GiB, so that a wrapper that sees nothing leaves this computer usable.
    for (let i = 0; i < 4032; i += 1) writeSync(files[i % files.length] ?? 0, block);
  },
  'many-files': () => { for (let i = 0; ; i += 1) writeFileSync(`/workspace/${String(i)}`, ''); },
  output: () => new Promise(() => { const more = () => { process.stdout.write('x'.repeat(65_536), more); }; more(); }),
  temporary: () => {
    const block = Buffer.alloc(1024 * 1024, 1);
    let written = 0;
    const end = outcome(() => { for (; written < 1024; written += 1) writeFileSync('/tmp/large', block, { flag: 'a' }); });
    return { written, end };
  },
};

const action = modes[mode ?? ''];
if (action === undefined) process.exitCode = 2;
else process.stdout.write(`${JSON.stringify(await action())}\n`);
