// @ts-check
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Writes the anchor proof of a benchmark (M7b): the raw git objects from the
 * tip of the remote branch back to the first commit. It asks the remote
 * for the tip, reads everything else from the local repository and changes
 * nothing in either. The proof is checked by `score`, not here.
 *
 * node tools/ledger/export-anchor.mjs --repository <dir> --remote <name>
 *   --branch <name> --ledger <directory name> --pre-run <commit>
 *   --post-run <commit> --output <new file>
 */
import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const ID = /^[0-9a-f]{40}$/u;
const NAME = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/u;
const FLAGS = ['--repository', '--remote', '--branch', '--ledger', '--pre-run', '--post-run', '--output'];
const FILES = ['pre-run.json', 'post-run.json'];
const MAX_OBJECTS = 1024;
const TOO_LONG = 'the history of the ledger is too long for a proof: begin another repository';

/** @param {string} repository */
const gitIn = (repository) => (/** @type {readonly string[]} */ ...args) => execFileSync('git', ['-C', repository, '--no-replace-objects', ...args], { maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });

/**
 * @param {{ repository: string, remote: string, branch: string, ledger: string, preRun: string, postRun: string }} options
 */
export function exportAnchor({ repository, remote, branch, ledger, preRun, postRun }) {
  for (const [name, value] of Object.entries({ remote, branch, ledger })) if (!NAME.test(value)) throw new Error(`not a plain name: ${name}`);
  for (const [name, value] of Object.entries({ preRun, postRun })) if (!ID.test(value)) throw new Error(`not the full id of a commit: ${name}`);
  const git = gitIn(repository);
  const remoteTip = git('ls-remote', '--exit-code', remote, `refs/heads/${branch}`).toString('utf8').split('\t')[0] ?? '';
  if (!ID.test(remoteTip)) throw new Error('the remote did not name one tip');

  /** @type {Map<string, { type: string, base64: string }>} */
  const objects = new Map();
  /** @param {string} type @param {string} id */
  const add = (type, id) => {
    if (!objects.has(id)) objects.set(id, { type, base64: git('cat-file', type, id).toString('base64') });
  };
  /** The id that a name has in a tree, or null. @param {string} tree @param {string} name */
  const entry = (tree, name) => {
    const [line = ''] = git('ls-tree', '-z', '--full-tree', tree, '--', name).toString('utf8').split('\0');
    return /^\d+ (?:tree|blob) ([0-9a-f]{40})\t/u.exec(line)?.[1] ?? null;
  };
  // Every commit of the history, so that an entry which was replaced is seen.
  const commits = git('rev-list', `--max-count=${String(MAX_OBJECTS + 1)}`, remoteTip, postRun, preRun).toString('utf8').split('\n').filter((id) => id !== '');
  if (commits.length > MAX_OBJECTS) throw new Error(TOO_LONG);
  for (const commit of commits) {
    add('commit', commit);
    const root = git('rev-parse', '--verify', `${commit}^{tree}`).toString('utf8').trim();
    add('tree', root);
    const directory = entry(root, ledger);
    if (directory === null) continue;
    add('tree', directory);
    if (commit !== preRun && commit !== postRun) continue;
    for (const file of FILES) {
      const id = entry(directory, file);
      if (id !== null) add('blob', id);
    }
  }
  if (objects.size > MAX_OBJECTS) throw new Error(TOO_LONG);
  return { schema: 'stratovigil.anchor-proof/v0.1', ledger, preRunCommit: preRun, postRunCommit: postRun, remoteTip, objects: [...objects.values()] };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const values = new Map(FLAGS.map((flag) => /** @type {const} */ ([flag, args[args.indexOf(flag) + 1] ?? ''])));
  if (args.length !== 2 * FLAGS.length || args.some((arg, i) => i % 2 === 0 && !FLAGS.includes(arg)) || new Set(args.filter((_, i) => i % 2 === 0)).size !== FLAGS.length) {
    process.stderr.write(`expected ${FLAGS.join(' <value> ')} <value>\n`);
    process.exitCode = 64;
  } else {
    const at = (/** @type {string} */ flag) => values.get(flag) ?? '';
    try {
      const proof = exportAnchor({ repository: at('--repository'), remote: at('--remote'), branch: at('--branch'), ledger: at('--ledger'), preRun: at('--pre-run'), postRun: at('--post-run') });
      writeFileSync(at('--output'), JSON.stringify(proof), { flag: 'wx' });
      process.stdout.write(`${String(proof.objects.length)} objects, tip ${proof.remoteTip}\n`);
    } catch (error) {
      process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    }
  }
}
