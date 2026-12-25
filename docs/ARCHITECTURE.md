# Architecture

How the parts of STRATOVIGIL fit together, and why they are apart. The linked
documents have the contracts. What the product does not do is in
[LIMITATIONS.md](LIMITATIONS.md); what can go wrong is in
[THREAT_MODEL.md](THREAT_MODEL.md).

## The idea

A tool that finds attack paths gives candidates. A candidate says that a path
may exist, not that the policies allow it. STRATOVIGIL takes one candidate and
the evidence about the configuration, and answers one question: does this
evidence support the path, refute it, or not suffice?

Four rules shape the design:

1. **Missing evidence is never a decision.** Where a policy that was not read
   could change the decision, the outcome is `UNKNOWN`, with what is missing. A
   denial stands when what is missing could only limit further.
2. **An outcome is a claim until it is verified.** A second implementation has
   to obtain it again from the stored evidence.
3. **Nothing is searched for or executed.** Paths, requests and assumptions come
   from the caller.
4. **Everything is a file with a digest.** A result names the inputs, the
   configuration and the versions it was made with.

## From evidence to a report

```text
 synthetic bundle, configuration, candidates
        |
        v
     ingest ............ snapshot, coverage, graph, candidate records
        |
        v
 validate | classify | classify-path      <--  supplied request or path
        |                claim of the engine
        v
     verify ............ verification record, made without the engine
        |
        v
 report | explain | inspect               outcome with its verification status
```

| Stage | What it does | Details |
| --- | --- | --- |
| `ingest` | reads a bundle within fixed bounds, normalises it, and records for each class of evidence whether it is complete, fresh and free of contradictions | [INFORMATION_MODEL.md](phase-08/m1/INFORMATION_MODEL.md) |
| `validate` | decides a candidate of one role assumption | [VERIFIER_SUPPORT_MATRIX.md](phase-08/m3/VERIFIER_SUPPORT_MATRIX.md) |
| `classify` | decides one request over every state its context may have | [REQUEST_CLASSIFICATION_MODEL.md](phase-08/m4c/REQUEST_CLASSIFICATION_MODEL.md) |
| `classify-path` | decides a declared path of several steps, each in the state the steps before it leave | [PATH_COMMAND.md](phase-08/m5/PATH_COMMAND.md) |
| `verify` | reads a stored run and obtains its claim again | [ANALYSIS_RUN_MODEL.md](phase-08/m5/ANALYSIS_RUN_MODEL.md) |
| `import-exposure` | stores the internet exposure that another tool reported; it validates nothing and no outcome depends on it | [IMPORTED_EXPOSURE_MODEL.md](phase-08/network/IMPORTED_EXPOSURE_MODEL.md) |
| `report`, `explain` | show one stored run; they decide nothing | [RESULT_VIEW_MODEL.md](phase-08/m5/RESULT_VIEW_MODEL.md) |

## Engine and verifier

The engine finds which policies take part, builds the request context, splits
each context key into regions on which every condition has one truth value, and
asks the evaluator for a decision in each combination. All combinations allow,
all deny, or the decision depends on the context.

A request to read an object can declare the subnet that it comes from. The
engine then derives from the evidence whether a gateway endpoint takes part, and
with which policy ([OBJECT_ACCESS_MODEL.md](phase-08/m4d/OBJECT_ACCESS_MODEL.md#from-a-subnet)).
It reads one subnet, its route table, and the DNS settings and endpoints of its
VPC, and follows no path through a network.

The verifier reads the stored claim as input that it does not trust. It builds
the policy set, the way from a subnet, the context and the regions again with
code of its own, and compares. Only what it obtains again is exposed as
`VALIDATED`, `REJECTED` or `CONDITIONAL`.

| Verification status | Shown for a classification |
| --- | --- |
| `VERIFIED` | the outcome |
| `FAILED`, `INCONCLUSIVE`, or no record that counts | `UNKNOWN` |

For a run of `validate`, a `VALIDATED` that was not verified is shown as
provisional, and a `REJECTED` that was not verified as `UNKNOWN`.

The two are separate in reasoning and not in everything. They share the
contracts, the decoder and the digests, the normalised evidence, the catalog of
transitions, the registry of policy sources and the external evaluator. **An
error in a shared part can pass both.**

## Modules

Each directory of `src/` is a module. `npm run check:boundaries` refuses an
import that this table does not allow; the source of the rules is
`tools/architecture/module-rules.mjs`.

| Module | Role | May import |
| --- | --- | --- |
| `foundation` | bounded JSON decoding, canonical form, digests, schema names | nothing |
| `domain` | contracts of every artefact | `foundation` |
| `ports` | interfaces to the store, the inputs, the evaluator and the container engine | `foundation`, `domain` |
| `evidence` | snapshot, coverage, freshness, conflicts, hypothetical states | the above |
| `graph` | structure of the snapshot; it decides nothing | `foundation`, `domain`, `evidence` |
| `transitions` | catalog of transitions, registry of policy sources | `foundation`, `domain` |
| `validation` | the engine | the above |
| `verification` | the verifier | as the engine, **without `validation` and `graph`** |
| `reporting` | JSON, text and HTML from a view | `foundation`, `domain` |
| `benchmark` | baseline, evidence check and run gate of the benchmark | as the engine, with the engine, **without `scoring`** |
| `scoring` | the only module that reads labels | `foundation`, `domain` |
| `adapters` | file system, evaluator worker, container engine | `foundation`, `domain`, `ports` |
| `application` | commands; puts the parts together | all |

Only `adapters` and `application` may use files, processes or other input and
output. The external evaluator can be imported by `adapters` only, and the
schema library by `domain` only.

## Storage

A workspace holds objects named by their SHA-256 digest and one manifest for
each run. Objects are created and never changed. The manifest is written last,
so a stopped command leaves no run. Every read checks the digest again. A
command can take earlier workspaces as bases that it only reads
([STORE_LAYERS.md](phase-08/m6/STORE_LAYERS.md)).

A manifest keeps what decides a result apart from what does not. Times,
platform and run ids are outside the semantic digest. A verification record
counts only for the exact run, configuration and build it names.

The same evidence ingested twice gives two runs with different ids. The
conclusion, its basis, its assumptions and its uncertainty are then equal, and
the digests in the provenance need not be. So two results are compared without
their provenance, and `test/acceptance/alone.test.ts` checks repeatability in
that way.

## Where it runs

- **Native:** the program runs on the host. The evaluator is in a worker with
  bounds on time and memory, which is not a sandbox. For controlled synthetic
  input only.
- **Confined:** a wrapper on the host starts one container for one command,
  without network, credentials or a writable input, and refuses to start when
  the container engine would apply other settings
  ([CONFINED_PROFILE.md](phase-08/m6/CONFINED_PROFILE.md)).

A stopped or failed run gives no outcome in either of them.

## Beside the product

- **Prowler harness** (`tools/harness/`): replays stored AWS answers to an
  unmodified Prowler and says whether the run can be used
  ([HARNESS_VALIDITY.md](phase-08/m7a/HARNESS_VALIDITY.md)). The product reads
  no output of Prowler.
- **Benchmark harness:** a protocol fixed before the run, a confined run, a
  gate that does not see the labels, and a score that needs an anchor
  ([BENCHMARK_RUN.md](phase-08/m7b/BENCHMARK_RUN.md)). The product is compared
  with a baseline that asks each step alone, in the initial snapshot
  ([ISOLATED_STEP_BASELINE.md](phase-08/m7b/ISOLATED_STEP_BASELINE.md)). No
  benchmark was run.
