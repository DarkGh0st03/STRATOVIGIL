// SPDX-License-Identifier: AGPL-3.0-or-later
/** Process entry point of the confined profile: node dist/application/confinement/main.js --help */
import process from 'node:process';
import { DockerRuntime } from '../../adapters/docker-runtime.js';
import { runConfined } from './command.js';
import { visible } from './text.js';

const interrupted = new AbortController();
for (const signal of ['SIGINT', 'SIGTERM'] as const) process.on(signal, () => { interrupted.abort(); });

process.exitCode = await runConfined(process.argv.slice(2), {
  runtime: new DockerRuntime(),
  signal: interrupted.signal,
  io: {
    out: (text) => { process.stdout.write(visible(text)); },
    error: (text) => { process.stderr.write(visible(text)); },
  },
});
