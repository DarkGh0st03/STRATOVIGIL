// SPDX-License-Identifier: AGPL-3.0-or-later
/** The commands of the custodian of a benchmark, in a program of their own: no other program of the product reads labels. */
import { visibleJson } from '../../foundation/index.js';
import { renderScore } from '../../reporting/index.js';
import type { HostIo } from '../benchmark/host.js';
import { flagsOf } from '../benchmark/flags.js';
import type { CommandOutcome } from '../validate.js';
import { checkLabels, postRun, preRun, score } from './score.js';

const EXIT_USAGE = 64;
export const SCORING_USAGE = [
  'Usage: node dist/application/scoring/main.js <command> <arguments>',
  '',
  'Fixes the labels of a benchmark before a run, and scores the run after it.',
  '',
  '  check-labels --labels <file> --scenarios <dir>',
  '              whether the labels can score the scenario set, and their digest',
  '  pre-run --protocol <file> --label-set <digest> --output <new file>',
  '              the ledger entry to commit before the run, while the labels are closed',
  '  post-run --pre-run-commit <id> --sealed <file> --gate <file> --output <new file>',
  '              the ledger entry to commit after it, for an invalid run too',
  '  score --protocol <file> --sealed <file> --gate <file> --labels <file>',
  '           (--anchor <file> | --development) --output <new file>',
  '              the report of a valid run, as JSON in the file and as text here.',
  '              --development is for labels written in the project only, and every',
  '              part of the report then says UNANCHORED, DEVELOPMENT.',
  '',
  'Exit codes: 0 completed, whatever the results; 64 wrong arguments; 65 input',
  'refused, and nothing was scored; 74 the output could not be written.',
];

export async function runScoring(args: readonly string[], io: HostIo): Promise<number> {
  const json = (value: unknown): string => `${visibleJson(JSON.stringify(value, null, 2))}\n`;
  const told = (outcome: CommandOutcome, text: string | null = null): number => {
    if (outcome.kind === 'published') {
      io.out(text ?? json(outcome.summary));
      return 0;
    }
    io.error(json({ result: outcome.kind, stage: outcome.stage, issues: outcome.issues }));
    return outcome.kind === 'input-error' ? 65 : 74;
  };
  const [command, ...rest] = args;
  if (command === '--help' && rest.length === 0) {
    io.out(`${SCORING_USAGE.join('\n')}\n`);
    return 0;
  }
  if (command === 'check-labels') {
    const at = flagsOf(rest, ['--labels', '--scenarios']);
    if (at !== null) return told(await checkLabels({ labels: at('--labels'), scenarios: at('--scenarios') }));
  }
  if (command === 'pre-run') {
    const at = flagsOf(rest, ['--protocol', '--label-set', '--output']);
    if (at !== null) return told(await preRun({ protocol: at('--protocol'), labelSetDigest: at('--label-set'), output: at('--output') }));
  }
  if (command === 'post-run') {
    const at = flagsOf(rest, ['--pre-run-commit', '--sealed', '--gate', '--output']);
    if (at !== null) return told(await postRun({ preRunCommit: at('--pre-run-commit'), sealed: at('--sealed'), gate: at('--gate'), output: at('--output') }));
  }
  if (command === 'score') {
    const pairs = rest.filter((arg) => arg !== '--development');
    const development = rest.length - pairs.length;
    const at = flagsOf(pairs, ['--protocol', '--sealed', '--gate', '--labels', '--output', ...(development === 1 ? [] : ['--anchor'])]);
    if (at !== null && development <= 1) {
      const { outcome, report } = await score({ protocol: at('--protocol'), sealed: at('--sealed'), gate: at('--gate'), labels: at('--labels'), anchor: development === 1 ? null : at('--anchor'), output: at('--output') });
      return told(outcome, report === null ? null : renderScore(report));
    }
  }
  io.error('stratovigil scoring: unsupported command or arguments; --help lists them\n');
  return EXIT_USAGE;
}
