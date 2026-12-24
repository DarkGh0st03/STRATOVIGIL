// SPDX-License-Identifier: AGPL-3.0-or-later
/** Process entry point of a benchmark on the host: node dist/application/benchmark/main.js --help */
import process from 'node:process';
import { DockerRuntime } from '../../adapters/docker-runtime.js';
import { runBenchmark } from './host.js';

const interrupted = new AbortController();
for (const signal of ['SIGINT', 'SIGTERM'] as const) process.on(signal, () => { interrupted.abort(); });

process.exitCode = await runBenchmark(
  process.argv.slice(2),
  { out: (text) => { process.stdout.write(text); }, error: (text) => { process.stderr.write(text); } },
  { runtime: new DockerRuntime(), signal: interrupted.signal },
);
