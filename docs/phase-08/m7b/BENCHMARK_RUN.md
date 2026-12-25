# A benchmark run: protocol, seal and gate

**Status:** implemented (`src/application/benchmark/`, `src/benchmark/plan.ts`,
`src/benchmark/run-gate.ts`, contracts in `src/domain/benchmark-run.ts`). Tried
only on invented scenarios. No scenario set, label set or benchmark result
exists.

| command | where | what it does |
| --- | --- | --- |
| `check` | host | says whether a scenario set can be used, and gives its digest |
| `protocol` | host | writes the protocol of the image and the build that are there, for the digest of a scenario set |
| `bench` | host | runs the plan of a protocol, one confined command after another, and has the results sealed |
| `seal` | confined | lists every file of the results with its size and SHA-256 |
| `gate` | confined | says whether a sealed run can be used and which scenarios can be evaluated |

The three commands of the host are in a program of their own,
`node dist/application/benchmark/main.js`, because they start containers. None of
the five reads a label. A valid run is then [scored](BENCHMARK_SCORE.md).

## Scenario directory

`set.json` and, for each scenario, a directory with its id as name:
`scenario.json`, `evidence-profile.json`, the evidence bundle below `evidence/`,
the group evidence below `groups/`, and the configurations and paths beside
them. Every file has to be the one its scenario names. A file that nobody names,
a field named like a label, or a name with a word for a result, refuses the set.

`check` also gives `notices`, which refuse nothing. A
`contradicted-source-identity` names a request that declares another source
identity than the one its caller has from the steps before it, or from the
session that the path begins in. The requests for what a call needs beside its
action are read too. Such a request can never be made. The product answers
`UNKNOWN` and the [baseline](ISOLATED_STEP_BASELINE.md) may answer `REJECTED`,
so the difference would come from the declaration and not from composition.
`contradicted-credentials` is the same for a key that only credentials of
another origin carry, such as `aws:FederatedProvider`, where the caller is a
user, a session that a role assumption opened, or an instance. It also names what
the credentials of an instance cannot have: the ARN of another instance, or any
when a step launches it, as nobody knows it before.
The same code names a second factor in a request of a role, `false` for it in
one of a user with long-term credentials, `aws:SourceArn` and
its companions, which only a service that calls for a resource has, and in a role
assumption the keys of a call that a service makes. Two requests of one session
that give its credentials two issue times, or say of a second factor `false` in
one and absent in the other, have it too. So has a request that says `none` of a
session policy where the session was opened with one, or declares one where it
was not: the notice then names `sessionPolicy`.
`contradicted-time` names a time that is before one of an earlier step, an issue
time that does not lie between the step that gives the credentials and their
first use, a time at which the credentials have ended, and a text that is not
read as a time. Of the times of one request it names the first that is wrong.
`contradicted-region` names an `aws:RequestedRegion` that is not among the
regions of the candidate: the product does not bind such a path to it.
Unless it is there on purpose, what a notice names has to be corrected before
the set is closed. A value that no request has, whatever the path, such as
`false` for `aws:SecureTransport` in a role assumption, may have no notice: the
product and the baseline are then both `UNKNOWN`.

## Protocol

It fixes the digest of the scenario set, the image, the build that confines and
the build that verifies, the semantic profile, all versions, the confinement
profile of each command with its limits, the arms, the number of repetitions (at
least 3), how provisional labels are treated and what is measured.

It is made from the digest of the set alone. So it can be fixed while the set is
still closed, and whoever wrote the set runs `check` before closing it.

A protocol is not trusted for what it says about a build. `bench` and `gate` make
the same document again from what is there, and refuse with the name of every
field that differs.

## Plan

The order is a function of the scenario set and the repetitions. All scenarios
run once before any runs again. For each scenario: `ingest`, then for each path
`classify-path` and `verify` (the product, `sv`) and `baseline` (`b1`). The arm
that goes first changes with every repetition.

A command runs when the one it needs gave a result. A failure is part of the
results and does not stop the others. When a command cannot be confined, or is
interrupted, `bench` stops, and there is no journal and nothing to seal.

## Results

`journal.json` says which confinement record belongs to which step of the plan.
`records/` has the records, and `passes/` what each step left: whole workspaces,
so that every step can be compared with the one before it.

## Gate

Results that are not the sealed ones are refused, and no record is written.
Otherwise the gate writes one record. The run is `INVALID` for any of these
reasons, and then no scenario is decided:

| reason | what was found |
| --- | --- |
| `other-protocol` | the journal or the seal is of another protocol |
| `other-plan` | a pass or step is missing, repeated, added or out of order, or a file or record belongs to no step |
| `no-record` | a command without its confinement record |
| `other-profile` | a record of another command or of other limits |
| `other-image`, `other-build` | not the image or the build of the protocol |
| `other-input` | the command was given something else than the scenario and the output of the step before it |
| `other-output` | the record does not describe what is in the results |
| `verification-not-bound` | a verification or a baseline that is not one of this classification, this ingest run and this build |
| `repetitions-differ` | two repetitions of a scenario conclude something different |

That a record exists says nothing. The gate computes the digest of what a step
had to be given and of what is there now, and compares both with the record.

In a valid run a scenario is not evaluable when a command refused a frozen input
(`protocol-defect`), when a command was stopped (`aborted`), or for a reason of
its [evidence](EVIDENCE_RELEVANCE.md). `UNKNOWN` is a result and no reason.

The record repeats the outcomes and never changes them. The one of the product
is what the view of the stored run exposes, the one of the baseline is that of
its file. For several paths the rule of the
[contracts](BENCHMARK_CONTRACTS.md) applies.

The semantic digest is over the decisions and over what each path concluded. It
leaves out times and run ids. It also leaves out the digests of a stored path:
below them is the id of the ingest run, which hashes times.

## Limits

- Confinement records are not signed. Whoever can write the results, the records
  and the seal can make a run that never happened. The digest of the seal has to
  be fixed somewhere else, by someone else, right after the run: see the
  [anchor](BENCHMARK_ANCHOR.md).
- A run says nothing about runs before it. A repeated or abandoned run leaves no
  trace here.
- Wall time is that of the wrapper around the command, with the start of the
  container. Processor time and peak memory are what the measured process says
  about itself. They cannot be checked, and both arms report them the same way.
- The confined profile gives a command at most 100,000 files and 1 GiB for each
  directory. A set that needs more has to be divided.
- The confined profile refuses the holdout by name, and labels by name and by
  schema. Only the confined [score](BENCHMARK_SCORE.md#confined) takes labels.
