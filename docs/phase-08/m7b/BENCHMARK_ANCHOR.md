# The anchor of a benchmark

**Status:** implemented (`src/scoring/anchor.ts`, `tools/ledger/export-anchor.mjs`,
contracts in `src/domain/benchmark-anchor.ts`). Tried only with invented
documents. No real run has been anchored.

A seal and a gate record are files, and files can be written again. The anchor
fixes their digests somewhere else: a git repository with a remote, kept by a
custodian.

## Two commits

| commit | file | content |
| --- | --- | --- |
| before the run | `pre-run.json` | digests of the protocol, the scenario set and the label set |
| after the run, before the labels are opened | `post-run.json` | the id of the first commit, digests of the sealed run and of the gate record |

Both files are in one directory of the repository, and each run has a directory
of its own. An invalid run is recorded like any other. All digests are SHA-256
over the canonical form of a document. The label set has a random value in it,
so its digest gives nothing away.

Whoever wrote the labels runs `node dist/application/scoring/main.js
check-labels` before closing them, and tells the custodian the digest. `pre-run`
needs nothing else of the labels. It and `post-run` write the two files. The custodian commits and pushes them.

## The proof

`tools/ledger/export-anchor.mjs` asks the remote for the tip of the branch and
writes `anchor-proof/v0.1`: the raw commits and trees from that tip back to the
first commit of the repository, and both files.
It writes no ids of objects. Whoever reads the proof computes them.

`score` checks the proof without git and without a network:

1. The id of every object is computed from its bytes.
2. Each file is reached from its commit through its trees, as a regular file.
3. The commit after the run is another one, descends from the one before it and
   names it.
4. The commit before the run does not have `post-run.json`.
5. The tip is the commit after the run or descends from it.
6. In the whole history, down to commits without a parent and on every merged
   branch, `pre-run.json` is only in the commit before the run and in those that
   descend from it, and `post-run.json` likewise. Wherever a file is, it is the
   same. An entry that replaces another one is refused.
7. All five digests are those of the documents that are presented.

The first check that fails refuses the score with a code of its own, and there
is no number. The report names everything else that ever was at the top of the
repository or in the directory of the entry: an earlier run in another
directory, or an entry kept there under another name, shows there. Nothing of
it is read, and what is deeper in another directory is not listed.

A proof has at most 1,024 objects of at most 256 KiB. Each commit needs
two or three, so a ledger holds some hundred commits, and then another
repository begins.

## What it does not show

- When the run was made. The times in commits are what their author wrote.
- That there was no other run. A run that nobody recorded leaves no trace. Nor
  does one that was recorded in a history that the remote no longer has.
- That the custodian is honest. The tip is the one the custodian says to have
  read from the remote.
- More than SHA-1 can. The ids of git objects are SHA-1, so the order of the
  commits is as strong as that. The documents are named by SHA-256.
