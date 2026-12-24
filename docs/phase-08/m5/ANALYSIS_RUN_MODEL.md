# Classifications as published runs

**Status:** implemented (`src/domain/analysis-run.ts`,
`src/application/analysis-run.ts`, `src/application/verify-classification-run.ts`,
`src/application/verify-run.ts`). For one supplied request, and for one
declared path of several steps ([PATH_COMMAND.md](PATH_COMMAND.md)).

```text
stratovigil classify --workspace <dir> --run <ingest-run-id> --request <file> --output run
stratovigil verify   --workspace <dir> --run <classify-run-id>
```

## The run manifest

`analysis-run/v0.1` is an envelope. It names what a run used and produced; it
does not repeat what an output says.

| part | content |
| --- | --- |
| `semantic.inputs` | by role and digest: the snapshot, the request, the declared domains; for a user's request the group evidence, the adapter output and the manifest that links them to their source; for a declared path the candidate, with its history and requests |
| `semantic.dependsOn` | the runs it rests on, by semantic digest |
| `semantic.configuration` | the complete configuration: the digest of the ingest configuration, the semantic profile with every limit, the evaluator deadline and the versions |
| `semantic.profile` | the profile under which conditions were read, or `not-used` with a reason; never left out |
| `semantic.outputs`, `outcome` | the classification, and the outcome it claims; for a declared path also its binding and the verification of the binding, and the outcome of the path |
| `semanticDigest` | the digest of `semantic` alone: equal inputs, configuration and versions give an equal digest |
| `execution`, `provenance` | times, platform and run ids, outside that digest |

`execution.declaredConfinement` is null in this version. It is a place for
what the process was told about its confinement, and it would not show that a
confinement held.

Runs of earlier schemas stay readable under their own.

## What `verify` does

The kind of run comes from the stored manifest, not from the caller. For a
classify run everything is read from the store and checked:

| check | question |
| --- | --- |
| `ingest-run` | does the ingest run hold, with everything it names, and is the snapshot the one of that run? |
| `envelope` | does the run say what its classification says? |
| `group-evidence` | was the group evidence made from its own source and from this ingest run? |
| `classification` | does the independent verifier obtain the claim, over the stored inputs, now? |
| `verification-record`, `uncertainty-report`, `outcome` | are the stored ones those obtained now? |
| `path` | is the declared path bound to its history as the run says, and does it have the outcome that the run says? Passes when there is none |

One failed check makes the status `FAILED`; otherwise one inconclusive check
makes it `INCONCLUSIVE`. Only `VERIFIED` exposes an outcome other than
`UNKNOWN`. When the verifier could not conclude, for example because the
evaluator did not answer, a stored record that differs is inconclusive too: it
shows no alteration.

A run of another build, semantic profile or configuration, or one that names
other versions than this build has, is refused with `other-build`,
`other-profile`, `other-configuration` or `other-versions`. Nothing was checked,
so it is not called `FAILED`, and no run is published. Classify the request
again with the present build.

The result is published as a run of its own, with a `classification-check/v0.2`
record. That record is a claim as well: whoever can write the workspace can
write one. It shows integrity and context, not who made it.

The engine is not reachable from any module of `verify`.

## Exit codes

| code | meaning |
| --- | --- |
| 0 | the command completed; `UNKNOWN`, `REJECTED` and `INCONCLUSIVE` are completed commands |
| 64 | wrong arguments |
| 65 | the input is refused |
| 70 | internal failure; nothing is concluded from it |
| 74 | the store failed, or could not be written |
| 76 | a verification was completed and its status is `FAILED` |

Before this version `verify` ended with 0 for a `FAILED` status. No exit code
says anything about risk. Messages about wrong arguments and internal failures
do not repeat an argument or the text of an exception.

## Limits

- The workspace is trusted for nothing but its own bytes. A digest does not
  authenticate a writer.
- The semantic digest is stable over one ingest run. The same evidence ingested
  a second time gives another one wherever group evidence or a declared path
  takes part: the group evidence manifest and the origin of the states of a path
  name the ingest run they rest on by its run id, which covers times, and both
  are inputs of the classification. The outcome does not depend on it. To
  compare two ingest runs, compare the results without the digests of their
  provenance.
- The build identity covers the compiled verification code, the lockfile and
  the evaluator's integrity. It does not cover the Node runtime.
- `authorization` stays `not-established`: an outcome is about the supplied
  evidence and the model.
