# Uncertainty of a classification

Contract: `stratovigil.uncertainty-report/v0.1`. Built by
`requestUncertainty` and `historyUncertainty` from an exposed classification
and the snapshot it is about.

## What it is

A report lists everything that kept a supplied request or a supplied history
from a stronger outcome. It explains an outcome and never gives or changes
one.

Each entry has a class, the code of the stage that found it, its subject, its
source, and in a history the step it is about. `bearing` says what it means:

- `blocks`: the outcome is `UNKNOWN`, and this is one of the reasons;
- `recorded`: the outcome stands without what the entry is about. An explicit
  denial, for example, does not need the statement that was not read.

## Classes

| Class | Examples |
| --- | --- |
| `constraint-failure` | a persistent source identity or tag key is violated |
| `incomplete-evidence` | a listing is not complete, a document is missing or was written but not supplied |
| `unsupported-semantics` | an operator outside the fragment, an operation without a registry entry, a list tested as a single value, a permission beside the action, a role that Amazon EC2 is not known to be able to assume, a `NotPrincipal` that may deny, a unique id that may name the caller, an ARN with the name of the caller and another path |
| `contradictory-observations` | conflicting evidence, a declaration against the evidence |
| `unverifiable-state-change` | the history is not established, or its state cannot be projected |
| `context-gap` | an unknown key decides, or two positions depend on context |
| `budget-exhausted` | the bound on cells or policies was reached |
| `evaluator-failure` | the evaluator gave no usable answer |
| `verification-failure` | the verifier refuted a claim or could not rebuild it |
| `input-mismatch` | a missing or malformed request, or one that is not the act of its step |
| `unclassified` | a code the table does not know |

An unknown code does not disappear and is not guessed: it is `unclassified`
and counts like every other one. A test reads the source of the engine and
fails when it writes a code the table does not have.

Conflicting evidence and missing evidence have the same code in the engine.
The report tells them apart by the unresolved conflicts the snapshot records
for a policy slot, by the state `conflict` the resolver gives for an identity,
and by the conflict a reason names for a listing, a managed policy or the
groups of a user. This changes the class only, never the outcome. Two cases
are not told apart:

- Values of an organisation that disagree are `incomplete-evidence`, because
  the reason does not name them.
- In a history, a slot whose evidence was in conflict keeps that class after a
  step wrote a document to it that was not supplied.

## Bounds

`cells` gives the cells used, the bound, and whether any bound left something
out. The bound of a history is one total for all its positions.

- After a bound was reached nothing is `VALIDATED` or `CONDITIONAL`.
- `REJECTED` is still possible, when a denial was established and verified on
  its own.
- Lowering a bound can only turn a conclusion into `UNKNOWN`. The tests lower
  the bound of an allowed and of a denied history to every smaller value.

There is no search, so nothing is truncated but the positions and cells of the
supplied input. `openSteps` lists the steps without a verified outcome of
their own, also when the history is `REJECTED`.
