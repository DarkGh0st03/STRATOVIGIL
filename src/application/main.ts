// SPDX-License-Identifier: AGPL-3.0-or-later
/** Process entry point: node dist/application/main.js <command> */
import process from 'node:process';
import { runCli } from './cli.js';
import { resourcesLine } from './resources.js';

process.exitCode = await runCli(process.argv.slice(2), {
  out: (line) => {
    process.stdout.write(`${line}\n`);
  },
  error: (line) => {
    process.stderr.write(`${line}\n`);
  },
});

const used = resourcesLine(process.env, process.resourceUsage());
if (used !== null) process.stderr.write(used);
