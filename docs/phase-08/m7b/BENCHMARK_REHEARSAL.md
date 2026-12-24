# Rehearsal of the staged opening

**Status:** implemented (`tools/ledger/rehearsal.mjs`). It uses invented
scenarios, random labels and passphrases that are thrown away. Its scores say
nothing about the product.

`node tools/ledger/rehearsal.mjs <image.json> <new directory>` does the whole
order once, with real containers and a real git remote on the same computer. It
needs Docker, git, tar and openssl, and an image of the
[confined profile](../m6/CONFINED_PROFILE.md) built from the same commit.

| step | what is open | what is done |
| --- | --- | --- |
| preparation | both | the author checks scenarios and labels, tells their digests and closes each in an archive with a passphrase of its own |
| 1, 2 | nothing | the protocol is fixed; the entry before the run is committed and pushed |
| 3, 4, 5 | scenarios | the confined run, its seal and the confined gate |
| 6 | scenarios | the entry after the run is committed and pushed, the proof is exported |
| 7, 8 | both | the confined score, compared with the native one |
| 9 | nothing | the plain copies are deleted |

On the way these mistakes are made on purpose, and each has to be refused: a
scenario added after the entry, a protocol of another build, a result changed
after the seal, a score before the entry after the run, an entry that was not
pushed, labels changed after the entry (native and confined), labels declared
independent without an anchor, and labels under another name given to the
confined gate. The gate also runs twice and has to give the same bytes.

`report.json` has every check, the digests, the commit and what each command
took.

## What it does not show

- Custody. One program plays the author, the custodian and the operator.
- Secrecy. Deleting a file does not erase it from a disk, and the program opens
  the labels early to try the mistakes.
- Independence, of labels or of anything else.
