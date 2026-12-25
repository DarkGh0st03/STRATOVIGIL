# How to get a report and how to read it

An example from evidence to a page, with the synthetic fixtures of this
repository. Nothing in it contacts AWS. The commands are for a clone of the
repository, with the versions of Node.js and npm that
[GETTING_STARTED.md](../../GETTING_STARTED.md) names.

```sh
npm ci --ignore-scripts && npm run build
F=test/fixtures/m3/t1a
W=/tmp/stratovigil-example
node dist/application/main.js ingest --fixture $F --config $F/ingest-config.json --candidates $F/candidates.json --workspace $W
node dist/application/main.js validate --workspace $W --run <ingest-run-id> --spec $F/validation-spec.json
node dist/application/main.js verify --workspace $W --run <validate-run-id>
node dist/application/main.js report --workspace $W --run <validate-run-id> --verification <verify-run-id> --format html --output /tmp/report.html
```

Each command prints the id of the run that the next one needs. The file of a
report must not exist: a report never replaces one. `explain` with
the same ids prints the report as text. For a supplied request, `classify
--output run` takes the place of `validate`.

## The first line

| Outcome | It says | It does not say |
| --- | --- | --- |
| `VALIDATED` | in the model the step reaches its goal, or the request is granted, in every state considered | that it works in a real account, or that anybody may do it |
| `REJECTED` | in the model this candidate is refuted | that there is no other way to the same goal |
| `CONDITIONAL` | the decision changes with one named key of the request context | which values change it, or that they can occur |
| `UNKNOWN` | there is no conclusion, and the reasons are listed | that it works, or that it does not |
| `INPUT_ERROR` | the input was refused | anything about the candidate |

`(provisional)` means that only the engine says so. Name a verification record
with `--verification` to have its status counted. If the report still says
`PENDING`, the line below names the reason. The usual one is a record made by
another build: run `verify` again.

## From the outcome back to the evidence

1. **Step by step** names the actor, the action and the resource of each step.
2. **What the conclusion rests on** names each deciding statement: the policy,
   the SHA-256 of its document and the place of the statement in it, from 0.
   The document is the file with that name below `objects/` in the workspace.
   The rules name the page of the AWS documentation that states them.
3. **What is assumed** has what was declared and not shown. When one of these
   is false, the outcome is about another situation.
4. **What is missing or not known** has the gaps, and which of them prevent a
   conclusion. A table has, for each request, the declared network path and what
   is known of each network key, without its value.
5. **Where it comes from** has the digests of every input and output.

## The same again

The same input, configuration and build give an equal report except for the
three run ids, which depend on the times of the runs. This holds for `validate`.
With group evidence or a declared path, a second ingest of the same evidence
also changes the digests in the provenance and the digest of the run. Compare
such reports without their provenance: everything else is equal. Of one run the
report is equal byte for byte. A copy of the workspace is enough to run
`verify`, `report` and `explain` elsewhere, without a network.

## Before you pass a report on

A report shows account ids, ARNs, IAM unique ids, session names, the names of
policies, of statements (`Sid`) and of context keys, and the words of the
assumptions. When the way of a request from a subnet, or the policy of its
endpoint, was not established, the reason can name ids of a network, an address
block or a DNS name. Such an id can be equal to a value of a condition or of the
request context. Apart from that a report holds no policy document, no value of
a condition and no value of the request context. The workspace holds the
documents: treat it as the evidence itself.
