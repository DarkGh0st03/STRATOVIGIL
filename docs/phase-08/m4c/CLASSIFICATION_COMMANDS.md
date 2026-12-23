# The classification commands (M4c)

Two commands bring the classification of one supplied request to the command
line. [REQUEST_CLASSIFICATION_MODEL.md](REQUEST_CLASSIFICATION_MODEL.md) says
what an outcome means. This page says what the commands read, print and do
not do.

```text
stratovigil classify --workspace <dir> --run <ingest-run-id> --request <file>
    [--domains <file>] [--group-fixture <dir> --group-config <file>]
    [--output summary|claim|run]
stratovigil verify-classification --workspace <dir> --run <ingest-run-id>
    --request <file> --classification <file>
    [--domains <file>] [--group-fixture <dir> --group-config <file>]
```

## What they read

| Input | Content |
| --- | --- |
| `--workspace`, `--run` | an ingest run; its artefacts are checked as `validate` checks them |
| `--request` | one complete request, `stratovigil.request-spec/v0.1` |
| `--domains` | a list of declared key domains; without it no value of a key is excluded |
| `--group-fixture`, `--group-config` | the inputs of `access-review`, for a request by an IAM user ([GROUP_POLICIES_MODEL.md](GROUP_POLICIES_MODEL.md)); they must be for the analysis time and scope of the run |
| `--classification` | a claim printed by `classify --output claim` |

## What they print

`classify` runs the engine and then the independent verifier. The summary has
the exposed outcome with its meaning in words, the assumptions, the status of
the verification and the checks that did not pass, the
[uncertainty report](UNCERTAINTY_MODEL.md) and, for a `CONDITIONAL` outcome,
its [statement](CONDITIONAL_STATEMENT_MODEL.md). It does not print the states
the context was split into. `--output claim` prints the claim of the engine,
which has them because the verifier replays them. A claim is not an outcome.
`--output run` publishes the classification and everything it rests on as a
run of the workspace, for `verify`
([ANALYSIS_RUN_MODEL.md](../m5/ANALYSIS_RUN_MODEL.md)).

`verify-classification` takes a claim as untrusted input. It verifies it over
the inputs it is given and prints the summary of what it obtained. A claim
about another request, another snapshot or other evidence gives `UNKNOWN`
with a failed verification. No module of the engine is reachable from this
command; a test follows its imports.

A claim that is already `unknown` concludes nothing, so there is nothing to
rebuild: the request, the snapshot and the rules it names are checked, and it
is repeated. `verificationStatus` is then `VERIFIED` beside the outcome
`UNKNOWN`, and its reasons and assumptions are the words of whoever wrote the
claim. For every other claim they are rebuilt and compared.

The exit code is 0 for every outcome, 64 for wrong arguments, 65 for refused
input, 70 for an internal failure and 74 for a workspace that cannot be read or
written, a run identifier that names no run included. A damaged object of the
workspace gives 65 or 74, by the check that finds it. `verify-classification`
ends with 76 when the verification was completed and its status is `FAILED`. No
code says anything about the outcome.

## What they do not do

- They look for no request. There is no option for a set, a pattern or a goal,
  and an incomplete request is refused, not completed.
- They write nothing, except with `--output run`. The workspace is opened for
  reading, is not created when it is missing, and no run is published.
- They contact no AWS account.
- They classify no history: that is available as a library only
  ([HISTORY_CLASSIFICATION_MODEL.md](HISTORY_CLASSIFICATION_MODEL.md)).

## Limits

- An outcome is about the model over the supplied evidence. It is neither an
  authorization nor a statement that a call would succeed.
- A session policy given by reference is read from the workspace only. One that
  is not there makes the outcome `UNKNOWN`.
- The printed summary is not stored evidence. A published run is, and is
  verified again before use
  ([STORED_CLASSIFICATION_MODEL.md](STORED_CLASSIFICATION_MODEL.md)).
