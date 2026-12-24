# Separate inputs and outputs

**Status:** implemented (`src/adapters/fs-artifact-store.ts`,
`src/adapters/fs-operation-log.ts`, `src/application/workspace.ts`,
`src/application/operation-record.ts`).

A command can read its inputs from places that it never writes. This is what
lets every input be mounted read-only, and what keeps an earlier result as it
was.

## Commands

```
stratovigil classify --base <W> --into <A> --run <ingest-run-id> --request <file> --output run
stratovigil verify   --base <W> --base <A> --into <B> --run <classify-run-id>
stratovigil report   --base <W> --base <A> --base <B> --run <classify-run-id> --verification <verify-run-id> --format json --output <new file>
```

`--base` names an existing workspace that is only read; 1 to 8 of them, in the
order in which they are searched. `--into` names the directory to write in. It
is for `validate`, `verify`, `classify-path`, `import-exposure` and
`classify --output run`; without it they end with exit code 74 before any
evaluation. `--workspace` is one directory for both, as before. The two forms
exclude each other. `ingest` has no run to read and takes `--workspace` only.

The form does not change a result: the digests of what was concluded are equal.

## What a store over others does

- It looks in its own directory first and then in the bases. A digest that does
  not match ends the search with an error, also when a later base has the
  object intact.
- A run is asked of every directory. One that has it damaged is an error.
- It writes in its own directory only. A base is opened without creating,
  renaming or deleting anything in it.
- What a base has is not copied. A run published this way is complete only
  together with its bases, and the command says so. Keep them, or name one
  workspace instead.
- The output and a base may not hold one another, also through a link. The
  check is made on names before the command starts. A program that changes the
  directories at the same moment is outside it.
- One command writes at most 100 000 files and 2 GiB. Past that it ends with an
  error and publishes no run. The manifest is still the last file written.

## Records of operations

`ingest`, `validate`, `verify`, `classify-path`, `import-exposure` and
`classify --output run` leave two new files in `operations/` of the directory
they write in: `started` before any work, and `ended` afterwards, also when
nothing was published.

| Field | Content |
| --- | --- |
| `command`, `startedAt`, `finishedAt` | the name and the times, not the arguments |
| `run`, `files` | the run it was given, and the digest of each file it was given by name. For `ingest` these are the configuration, the bundle and the candidates; the snapshot of the run has the digest of each policy document |
| `ending`, `stage`, `codes` | how and where it ended; codes only, no message |
| `published` | the id of the new run, or null |
| `build` | the product and the digest of its built modules |
| `declaredConfinement` | see below |

- A start without an end is a command that was stopped.
- A command whose start cannot be recorded does not run, and leaves no part of
  a record. When only the end cannot be, it says so on standard error and the
  run stands.
- The digests are of the files as they were at the start. The command reads
  them again; what it used is in the run.
- Arguments that are not understood, an output that is refused and commands that
  only read leave no record.
- A directory takes at most 8192 of these files. Then a new one is needed;
  nothing is deleted.
- A record is not an input of anything, and nothing shows that it was not
  changed. Whoever can write in the directory can change it.

The confined profile takes these records from a run into the new workspace,
after it checked that each follows its contract. The records of earlier
commands are not given to a run and stay where they were written.

## Declared confinement

`STRATOVIGIL_PROFILE` and `STRATOVIGIL_IMAGE` name the profile and the image a
command was started in. Both or neither; anything else is refused. They go into
the records and into a classification run as declared. They prove nothing:
whoever starts the program sets them.
