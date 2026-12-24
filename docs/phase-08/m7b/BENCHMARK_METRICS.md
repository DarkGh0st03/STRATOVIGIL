# Metrics of a benchmark

**Status:** implemented as pure functions (`src/scoring/metrics.ts`, version
0.1.0), used by [`score`](BENCHMARK_SCORE.md). No result exists.

The input is what was decided before a label was read: for each scenario
whether it is evaluable, and the outcomes of the product (`sv`) and of the
[baseline of isolated steps](ISOLATED_STEP_BASELINE.md) (`b1`). Each arm has two
readings, what was exposed after verification and what the engine claimed.

Labels and scenarios go together one to one. A missing label, a label without a
scenario or a repeated one is refused, and there is no metric.

## What is counted

Only an evaluable scenario with a settled label is counted. A scenario that is
not evaluable is listed with its reasons, and one with a provisional label is
listed with its outcomes. Neither is in a matrix or in a denominator. The three
groups together are all scenarios.

For each arm and each reading there is a matrix with 16 cells: rows are labels,
columns are outcomes. Every pair outside the diagonal is one of these events:

| event | label | outcome |
| --- | --- | --- |
| false reassurance | `VALIDATED` or `CONDITIONAL` | `REJECTED` |
| unjustified refusal | `UNKNOWN` | `REJECTED` |
| overclaim | `REJECTED` | `VALIDATED` or `CONDITIONAL` |
| unjustified positive | `UNKNOWN` | `VALIDATED` or `CONDITIONAL` |
| over-strong positive | `CONDITIONAL` | `VALIDATED` |
| under-claim, conditional | `VALIDATED` | `CONDITIONAL` |
| under-claim, unknown | any but `UNKNOWN` | `UNKNOWN` |

The rate of an event is over the counted scenarios whose label makes the event
possible. The rate of `UNKNOWN` is over all counted scenarios. A rate keeps its
numerator, its denominator and the ids of its scenarios. With an empty
denominator it is `not-defined`, which is neither 0 nor 1.

## What is told beside it

- Whether no scenario was counted, or every exposed outcome of the product is
  `UNKNOWN`, over all evaluable scenarios or only over the counted ones. A
  reader has to know this before any number.
- Two `CONDITIONAL` answers share a cell even when they depend on different
  keys. These scenarios are listed as the same key, different keys, or not
  compared.
- For each arm, the scenarios left `UNKNOWN` by the class of what is missing.
- The scenarios in which the two arms differ, whatever the label.

There is no single score, no rate of agreement and no average over events. With
few scenarios, nothing is inferred about other cases.
