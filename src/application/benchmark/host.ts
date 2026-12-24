// SPDX-License-Identifier: AGPL-3.0-or-later
/** The commands of a benchmark on the host: `check`, `protocol` and `bench`. The rest runs confined, as commands of the product. */
import { visibleJson } from '../../foundation/index.js';
import type { CommandOutcome } from '../validate.js';
import { bench, check, protocol, type BenchDependencies } from './bench.js';
import { flagsOf } from './flags.js';

const EXIT_USAGE = 64;
export const HOST_USAGE = [
  'Usage: node dist/application/benchmark/main.js <command> <arguments>',
  '',
  'Runs a benchmark on synthetic scenarios as a sequence of confined commands.',
  '',
  '  check --scenarios <dir>',
  '              whether the scenario set can be used, and its digest',
  '  protocol --image <file> --scenario-set <digest> --id <id> --repetitions <n>',
  '           --output <new file>',
  '              the protocol of the image and the build that are here. It takes the',
  '              digest of the scenario set, which may still be closed.',
  '  bench --image <file> --protocol <file> --scenarios <dir> --results <new dir>',
  '           --sealed <new file> --records <dir>',
  '              every scenario and repetition of the protocol, and the seal over all',
  '              they left. Refused when anything is not as the protocol says. Reads',
  '              no result and no label. `gate`, confined, then judges the run.',
  '',
  'Exit codes: 0 completed, whatever the results; 64 wrong arguments; 65 input',
  'refused; 74 stopped, and nothing was sealed.',
];

export interface HostIo {
  readonly out: (text: string) => void;
  readonly error: (text: string) => void;
}

function report(outcome: CommandOutcome, io: HostIo): number {
  const text = (value: unknown): string => `${visibleJson(JSON.stringify(value, null, 2))}\n`;
  if (outcome.kind === 'published') {
    io.out(text(outcome.summary));
    return 0;
  }
  io.error(text({ result: outcome.kind, stage: outcome.stage, issues: outcome.issues }));
  return outcome.kind === 'input-error' ? 65 : 74;
}

export async function runBenchmark(args: readonly string[], io: HostIo, dependencies: Omit<BenchDependencies, 'progress'>): Promise<number> {
  const [command, ...rest] = args;
  if (command === '--help' && rest.length === 0) {
    io.out(`${HOST_USAGE.join('\n')}\n`);
    return 0;
  }
  if (command === 'check') {
    const at = flagsOf(rest, ['--scenarios']);
    if (at !== null) return report(await check({ scenarios: at('--scenarios') }), io);
  }
  if (command === 'protocol') {
    const at = flagsOf(rest, ['--image', '--scenario-set', '--id', '--repetitions', '--output']);
    const repetitions = at?.('--repetitions') ?? '';
    if (at !== null && /^[1-9][0-9]?$/u.test(repetitions)) return report(await protocol({ image: at('--image'), scenarioSetDigest: at('--scenario-set'), id: at('--id'), repetitions: Number(repetitions), output: at('--output') }), io);
  }
  if (command === 'bench') {
    const at = flagsOf(rest, ['--image', '--protocol', '--scenarios', '--results', '--sealed', '--records']);
    if (at !== null) {
      const options = { image: at('--image'), protocol: at('--protocol'), scenarios: at('--scenarios'), results: at('--results'), sealed: at('--sealed'), records: at('--records') };
      return report(await bench(options, { ...dependencies, progress: (line) => { io.error(`${line}\n`); } }), io);
    }
  }
  io.error('stratovigil benchmark: unsupported command or arguments; --help lists them\n');
  return EXIT_USAGE;
}
