# The score of a benchmark

**Status:** implemented (`src/scoring/score.ts`, `src/application/scoring/`,
`src/reporting/score.ts`, contract in `src/domain/score-report.ts`). Tried only
with invented labels. No result exists.

`node dist/application/scoring/main.js score` reads the protocol, the seal, the
gate record, the label set and the [proof of the anchor](BENCHMARK_ANCHOR.md). It
writes one report as JSON in a new file and the same report as text.

It is a program of its own. No other program of the product reaches the code
that reads labels, and a test holds this for the whole import graph. It does not
run confined yet: the confined profile refuses label files by name.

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
outcomes. A scenario that is not evaluable has its reasons instead of outcomes.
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
