# Internet exposure imported from another tool

**Status:** implemented (`src/domain/exposure-evidence.ts`,
`src/evidence/exposure.ts`, `src/application/import-exposure.ts`,
`src/application/exposure-view.ts`).

STRATOVIGIL has no reachability analysis. It can store what another tool
reported about the internet exposure of resources, with the source and the
time, and repeat it next to a result. **It does not validate it, and no
outcome depends on it.** Nothing is scanned, resolved or contacted.

## The file

`stratovigil.exposure-evidence/v0.1`, at most 8 MiB and 10,000 claims:

```json
{
  "schema": "stratovigil.exposure-evidence/v0.1",
  "evidenceId": "exposure-1",
  "origin": "synthetic",
  "source": { "tool": "some-scanner", "toolVersion": "4.2", "method": "configuration-analysis" },
  "claims": [
    { "claimId": "c-1", "resourceArn": "arn:aws:s3:::example-bucket", "claim": "exposed", "observedAt": "2026-12-01T00:00:00Z" }
  ]
}
```

- `method` is what the source says of itself: `configuration-analysis`,
  `active-probe`, `manual` or `unknown`.
- `claim` is `exposed`, `not-exposed` or `undetermined`. `observedAt` may be
  `unknown`.
- `resourceArn` is one exact ARN. A `*` or a `?` in it is refused.
- `tool` and `toolVersion` have at most 64 letters, digits, spaces, `.`, `_`,
  `+` and `-`. The name of this product is refused there and in `evidenceId`.

There is no place for an address, a port or a remark. An unknown member, a
member given twice and a claim id used twice refuse the file.

## The command

```
stratovigil import-exposure --workspace <dir> --run <ingest-run-id> --exposure <file>
```

The bytes are stored before they are read. The command then publishes a run
of its own kind (`stratovigil.exposure-run/v0.1`), bound to the ingest run,
with one `exposure-record/v0.1`. Its `validation` is always
`not-validated-by-stratovigil`.

For each resource the record has the claims, each with its freshness, and one
state. Freshness is the one of the ingest configuration for the evidence class
`resource`. The first row that fits gives the state:

| Fresh claims | Other claims | State |
| --- | --- | --- |
| at least one `exposed` and one `not-exposed` | any | `conflicting` |
| none, or at least one `undetermined` | any | `unknown` |
| only `exposed` | at least one `not-exposed` | `unknown` |
| only `not-exposed` | at least one `exposed` | `unknown` |
| only `exposed` | the others | `reported-exposed` |
| only `not-exposed` | the others | `reported-not-exposed` |

The other claims are too old, without a time or later than the analysis time.
They never decide a state, and they never disappear behind one.

`inSnapshot` says whether the snapshot has what the ARN names, a resource or an
IAM entity, and no evidence says that it is gone. A claim about any other ARN is kept.

`coverage` counts the resources of the snapshot with and without a claim, and
lists up to 256 of those without. **A resource without a claim is not reported
as unexposed.** Nobody said anything about it.

## In a report

`report` and `explain` take `--exposure <import-run-id>`. The import has to be
for the ingest run of the result, and the whole run has to say what its stored
bytes give again with this build. Otherwise the command refuses.

The section comes after what is missing. It starts by saying that STRATOVIGIL
did not validate this, and names the source. It lists the resources of the result
first and then the others, up to 256. For each there is the state and
the number of claims of each kind, fresh and not, so that no state hides a
claim. What the source calls itself is between quotation marks. `not-supplied` is a resource of the result without a
claim. IAM entities and sessions are listed only when there is a claim about
them.

Without the option a report has the same bytes as before the import.

## Why no outcome depends on it

- The commands that give an outcome have no option for it. They refuse the run
  by its kind, as `verify` and `inspect` do.
- No module of the engine, the verifier, the transitions, the graph, the
  benchmark or the score names its contract. A test holds this.
- A test runs `classify`, `classify-path`, `verify`, `verify-classification`
  and `baseline` with and without an import in the same store, for claims that
  agree and that exclude each other. The results are equal.

## Limits

- It is as good as its source. A digest shows that the bytes did not change,
  not who wrote them.
- A report is not checked against the claims. A person who reads one and writes
  an assumption from it makes a declaration, and it is listed as one.
- ARNs are compared as they are written. A bucket and an object in it are two
  resources.
- Two fresh claims that exclude each other stay a conflict, also when one is
  later.
