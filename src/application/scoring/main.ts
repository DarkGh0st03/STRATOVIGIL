// SPDX-License-Identifier: AGPL-3.0-or-later
/** Process entry point of the custodian of a benchmark: node dist/application/scoring/main.js --help */
import process from 'node:process';
import { runScoring } from './host.js';

process.exitCode = await runScoring(process.argv.slice(2), { out: (text) => { process.stdout.write(text); }, error: (text) => { process.stderr.write(text); } });
