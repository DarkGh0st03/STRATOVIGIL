# The score of a benchmark

**Status:** implemented (`src/scoring/score.ts`, `src/application/scoring/`,
`src/reporting/score.ts`, contract in `src/domain/score-report.ts`). Tried only
with invented labels. No result exists.

`node dist/application/scoring/main.js score` reads the protocol, the seal, the
gate record, the label set and the [proof of the anchor](BENCHMARK_ANCHOR.md). It
writes one report as JSON in a new file and the same report as text.

It is a program of its own. No other program of the product reaches the code
that reads labels, and a test holds this for the whole import graph. It
runs on the host or [confined](#confined).

## Refusals

A refusal has a code and no number:

- the anchor is missing or does not hold;
- the gate found the run invalid;
- the seal, the gate record or the labels are of another protocol, run or
  scenario set;
- the metrics or the build are not those of the protocol;
- a scenario has no label, a label has no scenario, or one is there twice.
  This also holds for a scenario that is not evaluable.

A refused file is not quoted, because it may have labels in it.

`--development` stands in place of the anchor. It is only for labels that were
written in the project, and it lifts no other check.

## Confined

`node dist/application/confinement/main.js --image <file> --records <dir> score`
takes the same files and gives the same bytes, in the
[confined profile](../m6/CONFINED_PROFILE.md). `--development` is not there: an
anchor is always needed. Before a container starts, the wrapper

- reads the digest of the labels from the entry before the run, in the proof;
- takes the labels only from a regular file whose whole path has no link, reads
  it once, compares that digest and gives the run those bytes;
- refuses labels that are another input too, and every name of the holdout;
- wants `labels.json`, or a name that ends with `.labels.json`, for the labels
  and for the result, because no other confined command takes such a file;
- refuses a place for the result in or below the results of a run, a scenario or
  a workspace, and in a directory that has scenarios in it.

The command checks the whole proof and the labels again, from what it was given.
The other confined commands also refuse a file with the schema of labels or of a
score in its text, whatever its name.

What this does not stop: labels of a holdout with a harmless name, when their
digest is in the entry of the proof that is given; a schema that is written with
JSON escapes; and whoever may read the files on the host.

## Standing

Every group of the report and every section of the text repeats two things:

| | values |
| --- | --- |
| the run | `ANCHORED`; `UNANCHORED, DEVELOPMENT` |
| the labels | `declared independent, not proven`; `development data, not independent` |

A report in which one group says something else does not satisfy the contract.
An anchor does not make labels independent.

## Content

The report has the [metrics](BENCHMARK_METRICS.md), the scenarios in which the
product and the baseline differ, and every scenario with its label and both
outcomes. A scenario that is not evaluable has its reasons instead of outcomes, and the
commands that gave no result with the way each ended, so that a crash of one arm
is not read as a time limit.
If no scenario is counted, or every exposed or counted outcome of the product is
`UNKNOWN`, the text says so first.

It also has what the run took: for each scenario the wall time, processor time,
peak memory and output of the shared ingestion, of the product and of the
baseline, one value for each repetition. A value that is missing is `not
measured`, also when it is missing for one command only. The computers and
engines that the records name are listed, and more than one is pointed out.

Rates are written as "1 of 4" with the scenarios behind them. There is no
percentage, no single score, no average and no word that ranks the two arms.
The assumptions, sources and reasons of the labels are not in the report.

## Limits

- The gate record is taken as it is. It says which run it judged. Whoever doubts
  it runs `gate` again on the sealed run and compares the bytes.
- Who wrote the labels is a declaration.
- The scenarios are few and synthetic. Nothing is inferred about others.
