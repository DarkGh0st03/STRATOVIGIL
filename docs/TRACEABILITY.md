# Public traceability and evidence

Files:

- [traceability/public-requirements.json](../traceability/public-requirements.json):
  the public requirement catalogue (schema `stratovigil.public-requirements/v0.1`).
- [traceability/rtm.json](../traceability/rtm.json): requirement → test →
  commit → evidence → status (schema `stratovigil.public-traceability/v0.1`).
- `evidence/<commit>/`: public evidence of one source commit of this
  repository (see *Committed evidence* below).
- `tools/traceability/public-rtm.mjs`: the validator. `tools/evidence/public-evidence.mjs`:
  the generator. `test/traceability/public-rtm.test.ts`: the repository check
  and the validator's own regression tests (`npm run check:traceability`).

## Statuses

| Status | Requires |
| --- | --- |
| `NOT_RUN` | nothing: no commit, no evidence. The initial state of every entry. |
| `NOT_APPLICABLE` | no commit, no evidence, and a justification in `notes`. |
| `PASS`, `PARTIAL`, `FAIL` | a full source commit SHA, at least one test, evidence artefacts of that commit, a statement of the tested scope in `notes`, and valid **promotion** evidence of that commit, bound to the commit with `--git` (see below), in which every cited test file passed and every cited `npm run` check exited 0 (for `FAIL`, recorded). |

A status is never set by hand without evidence, and an expected outcome is
never changed to match an observed result.

## Evidence

`node tools/evidence/public-evidence.mjs` runs on a clean clone at the commit to
record, after `npm ci --ignore-scripts`. It refuses a dirty working tree and an
existing evidence directory, and never overwrites a file. It writes exactly
four files to `evidence/<commit>/`:

| File | Content |
| --- | --- |
| `manifest.json` | source commit, generator and version, Node.js and npm versions with the pinned versions, platform, evidence class, and every required check (`check:toolchain`, `lint`, `typecheck`, `build`, `check:boundaries`, `check:licences`, `test:conformance`, `test:mutation-corpus`, `test`) with its exit code, once each, in this order |
| `test-report.json` | per test file: repository-relative path, status, and test counts; totals |
| `build-identity.json` | product, verifier version, lockfile digest, evaluator integrity and distribution digest of the build |
| `SHA256SUMS` | SHA-256 of the three files above, sorted, one line each |

No absolute path, host name, user name or environment value is written.

### Committed evidence

A directory is evidence of exactly the commit it names, and of nothing else:
its manifest and test report carry that commit, and `--git` binds them to it.
It says nothing about any later commit, even one that changes only comments
or tests. When a branch gets evidence for an intermediate source commit and
then further source commits, the earlier directory stays, unchanged, as
evidence of its own commit only, and is **superseded** for the branch: the
branch's evidence is the directory of its last source commit, committed in a
separate commit after it.

| Directory | Source commit | Role |
| --- | --- | --- |
| `evidence/49d8e0866a89e106f00dff6cd7c030d4d1bdeafa/` | final source commit of the state-overlay change | evidence of that change |
| `evidence/e3914163d5b6b86ae3e6874235bdb8cab03ed937/` | intermediate source commit of the M1 overlay adapter | superseded; evidence of that commit only |
| `evidence/d27d1da671be0d24a0d501f30d3c4972b1bd90f5/` | intermediate source commit of the M1 overlay adapter | superseded; evidence of that commit only |
| `evidence/eda7a312f813f86cfdefb0f4775f10bdb520e7a3/` | final source commit of the M1 overlay adapter | evidence of that change |
| `evidence/362f2ed550eac50e8d75e31109b91eb023e6d817/` | intermediate source commit of the adapter lineage verifier | superseded; evidence of that commit only |
| `evidence/e67812ffdb511f8bdc766f47171c50c5b377b810/` | final source commit of the adapter lineage verifier | evidence of that change |
| `evidence/8e1e2b148cd8690339f80447f922fd7db1682665/` | intermediate source commit of the IAM group overlay adapter | superseded; evidence of that commit only |
| `evidence/06eaa5b7e91744d5ab6b56fb266738d066ab28e0/` | final source commit of the IAM group overlay adapter and its lineage | evidence of that change |
| `evidence/191284b370dda81d09c1213ac12c46d580e31e59/` | intermediate source commit of the overlay ancestry verifier | superseded; evidence of that commit only |
| `evidence/7d5ad1698391f4fe1488b2e9c4a430cb820a6dca/` | final source commit of the overlay ancestry verifier | evidence of that change |
| `evidence/74a2e6e5579796d0492c0cf71454d9a0ba43bc63/` | final source commit of the state freshness rules | evidence of that change |
| `evidence/f3dda6f7a78251aaa478ecb93d8f0713fecca7c5/` | final source commit of the exhaustive membership comparison | evidence of that change |
| `evidence/ca483c36277a58bab9e53b594dc28f39d9d8c897/` | source commit of the declaration rule for membership listings and of the class views, before the membership query was added | evidence of that commit |
| `evidence/e6cf2989dfc7fe84dd1dae579f3d62815f5ef156/` | final source commit of the declaration rule for membership listings, the class views and the identity views of memberships | evidence of that change |
| `evidence/b167bf8320c87b3925bee44f1cc46ef498eaa55d/` | final source commit of the time-bound membership view, which keeps a listing absence only for parties described no later than the listing | evidence of that change |
| `evidence/f90488a1f1b298b19748bc54834b64a479f27765/` | final source commit of abstract variable environments: classes, persistent choices, scopes, domains and validation by replay | evidence of that change |
| `evidence/6e3f2be25412d46886f46c62aa839ac5dcf4b864/` | final source commit of the derivation manifest and verifier of variable environments, and of the summary of what stays unresolved | evidence of that change |
| `evidence/6440d44e1831a296cb6b015eeb261e777e7e9379/` | final source commit of the checker of supplied abstract transitions | evidence of that change |
| `evidence/70bc4da6d5c5859a42895ae5523eed3c09d58cad/` | final source commit of the read-only assessment of stored transitions | evidence of that change |
| `evidence/ca4320ffdef74552e9e5d03a9a992f0ef5b2e0b2/` | final source commit of the operation catalog and the checker of operation claims | evidence of that change |
| `evidence/e4b926691d050b83761879f21424d96eae52b42e/` | final source commit of the checker of supplied transition histories | evidence of that change |
| `evidence/fcedde180183a985cbc614d4d4a0182b39e77094/` | final source commit of the group policy applicability assessment | evidence of that change |
| `evidence/0b92b9428b9392092217b342b1f2044dea619656/` | final source commit of the engine record and the independent verifier of transition histories | evidence of that change |
| `evidence/fb99a0e45598248925f481301d13e627486a952d/` | final source commit of condition atoms, the fragment algebra and partitions over one request | evidence of that change |
| `evidence/d29a4e2d9f267efb390adfbc1db9ebde37c32c1a/` | final source commit of the tests of a recreated identity and of a group policy absent at the analysis time | evidence of that change |
| `evidence/6ce6b7c3e344cea35ee95d3ab899c4f1f4ec05ed/` | final source commit of the binding of the evidence state and starting overlay of a history | evidence of that change |
| `evidence/4edc2d896769cf9bb2adcf0ec138ec0dd34239f1/` | final source commit of wildcard and set conditions, residuals, environment partitions and condition runs | evidence of that change |
| `evidence/dcc8686ffb4d432223e40b4cbe7462e3fc60a985/` | final source commit of the review corrections for group applicability, histories and residuals | evidence of that change |
| `evidence/aa461ee16d2613f5383116e25837c55d859601a7/` | final source commit of the refusal of comparisons the pinned evaluator decides otherwise than IAM | evidence of that change |
| `evidence/e916c19ffc38b06e3dd3abf9c93fce4b2734ebd8/` | final source commit of stored supplied histories and their verification records | evidence of that change |
| `evidence/57a3a5f84e4fd16c8972a2476d65317b7c4d7b21/` | final source commit of the independent verification of condition partitions | evidence of that change |
| `evidence/d5ce0be5ae4f64144ec6551bf3f71c65f0a8abc7/` | final source commit of the classification of one supplied request | evidence of that change |
| `evidence/23d292b7cfa85e64ecaef821fb07fb2c8745d5e9/` | final source commit of the classification of the requests of a supplied history | evidence of that change |
| `evidence/c7abf14b7af88022b4413241f52cef0a0e5cb386/` | final source commit of the uncertainty reports of classifications | evidence of that change |
| `evidence/2f0f25051341588bfdb786bf51b37a7ba0c56491/` | first source commit of stored classifications and the corpus of altered claims | evidence of that change; one reproduction differed because a test failed intermittently, corrected in the next commit |
| `evidence/2ffc08dfc9d6aeb65fb4accf6bf44a701746b390/` | final source commit of stored classifications and the corpus of altered claims | evidence of that change |
| `evidence/9674d2bb11324810d3e1cbb7b255119973336637/` | final source commit of the classification of conditional statements | evidence of that change |
| `evidence/64bba415ab39a1f02c4962c659e5cb2b4f71d23b/` | final source commit of the first corrections after the review of the classifications | evidence of that change |
| `evidence/8db8b9e5c3945bb42cd38405057d34e3b5479571/` | final source commit of the second corrections after that review | evidence of that change |
| `evidence/03d20eaa23128fab1becf854842862670997b513/` | final source commit of the experiment harness: validity gate, comparison, fixture format and refusals of the runner | evidence of that change; the real runs and the test inside the image are outside it |
| `evidence/2a48afe82dcde753a1650eafeed92d740627cc79/` | final source commit of the policies of a user's groups in both classifications | evidence of that change |
| `evidence/a776fecdf0b764059618bc6734aba577a8befde7/` | final source commit of the corrections of the experiment harness: expected results of a run, calls for each operation, comparison of valid runs only | evidence of that change; the real runs are outside it |
| `evidence/30949642d2a7167d6ea0f2560c3a963ed9e9f3b3/` | final source commit of the confined profile: comparison of the effective settings, endings, handling of files and image definition with an engine that starts nothing | evidence of that change; the proof on a real engine is outside it |
| `evidence/a28d15d8d5d31321f8e744eb2625d3c19afe0af3/` | final source commit of the managed policies and the permissions boundary of the caller in the verifier | evidence of that change |
| `evidence/d0fe77ff31bf2ceb02b211fb1972cc34117c2eb3/` | final source commit of the stricter confined run | evidence of that change |
| `evidence/3cc609500728f38755c633c64fafdb89e347e95c/` | final source commit of principals named by a unique id | evidence of that change |
| `evidence/460a93b057d7c88a4962daf2c8d1686c147a37fd/` | final source commit of the campaign of hostile and large inputs on the confined profile | evidence of that change; the runs on a real engine are outside it |
| `evidence/ae3b891c8251db646c5ff46f72e44fe74d42f830/` | final source commit of principals named without their ARN | evidence of that change |
| `evidence/333e53052f304828e1c9317e4f540b018549eb28/` | final source commit of the refusal of holdout names and of the watch on the disk in the confined profile | evidence of that change; the runs on a real engine are outside it |
| `evidence/a1a543ea7bd479308662d73fac20b6f53c9ea40d/` | final source commit of the commands that classify one supplied request, and of the verification of stored classifications without the engine | evidence of that change |
| `evidence/bb71aa37aa3beb0c87ee9ad199fffd42c792a169/` | final source commit of the binding of a declared path to a supplied history | evidence of that change |
| `evidence/18ab09c2ab0d07e0a900f081ad5e15b35a41f288/` | final source commit of the runs of a classification and of the view of a stored run | evidence of that change |
| `evidence/fcee7a6515e2fbd108e1cdfe2080866c5f455c78/` | final source commit of two corrections of the verification and of the reports of a stored run | evidence of that change |
| `evidence/03f346b0f99e9f3d40f7ff953e73728379c22884/` | final source commit of the comparison of what a view shows, of the acceptance of the reports and of the layers of a store | evidence of that change |
| `evidence/eb9577d96a517dc765cbf40e14140418ab561735/` | final source commit of the command that classifies a declared path, of the reading of large snapshots and of the printing of visible JSON | evidence of that change |
| `evidence/7d8a815fc19bc77ccbc1f7a37bdd872a289f70a6/` | final source commit of the refusal of impossible context declarations, the demonstration with its guide, and the records of operations | evidence of that change |
| `evidence/8f8c5874c34aa6242479f0ff004ef6940f8a5f33/` | final source commit of the baseline that asks each step of a path on its own, and of the metrics apart from labels | evidence of that change |
| `evidence/be34e98e592b76ea3590ad97e2acccbdd572949b/` | final source commit of the confined profile over a read-only base | evidence of that change |
| `evidence/fc3353d6e50a70b54c46686f63fda162096ef4a7/` | final source commit of the refusal of states that cannot occur, and of tests of runs and their view | evidence of that change |
| `evidence/dab820c2cac2115e18feb8e1354c1802d4e90714/` | final source commit of the benchmark run from a fixed protocol, its gate without labels and its score kept apart | evidence of that change |
| `evidence/87041742abb1fd1426c6db5a048480c13349a61c/` | final source commit of the rule that no outcome depends on a value of another form | evidence of that change |
| `evidence/a870cb9bca7f6e88ba1cefae43d15e8e9848a397/` | final source commit of the score in the confined profile, of the proof over the whole history of the ledger, and of a handed-on source identity in the baseline | evidence of that change; the runs on a real engine are outside it |
| `evidence/72b882b0f2b1344edf9d90fc6e6f70645e06007d/` | final source commit of the notices about a declared source identity in a scenario | evidence of that change |
| `evidence/c6d6d2566d6387d12f413d35e5369302c37b5272/` | final source commit of the refusal of a request that says one thing in two ways | evidence of that change |
| `evidence/ec87c1e42e642b98f315d5f782f8b9a12a5f7ab0/` | final source commit of the refusal of a key that needs another one where the other is not true | evidence of that change |
| `evidence/aa700b1c97c68fb1cd3db874849f35af2d7e5562/` | final source commit of the imported internet exposure, of the tests that the product stands alone, and of the pages on architecture and threats | evidence of that change |
| `evidence/e1669d48e34f3278ec9d8cc40dcc77907c1d9c3b/` | final source commit of the refusal of times and second factors that the steps of a history rule out | evidence of that change |
| `evidence/770da06603cfeff7de65082ce59bf0f9bdceac3e/` | final source commit of the refusal of declared values that no such request has | evidence of that change |
| `evidence/4c16c1131c3d2e35d28f95d9b3b3fd611bbf9d83/` | final source commit of the steps that change policies, launch an instance, read an object and use a key | evidence of that change |
| `evidence/7963ccf4e9aa9db009acfed1e090fc71d82a8b1f/` | final source commit of the way of a request to Amazon S3 derived from evidence, of the network of each request in views, and of the benchmark for these steps | evidence of that change |

The evidence of a branch's last source commit is identified in the commit that
adds it and in the change request of the branch; a directory added after this
table is listed here with the next documentation change. No requirement cites
any of these directories: every public requirement is `NOT_RUN`.

### Promotion and diagnostic evidence

Evidence is **promotion** evidence only when the recorded Node.js and npm
versions, and the pinned versions the evidence records, all equal the
**authoritative** pinned toolchain, and `npm run check:toolchain` exited 0.
The pins recorded inside the evidence are never trusted on their own: an
internally consistent record of the wrong versions is rejected. Otherwise the
evidence is **diagnostic**:

- the generator refuses to write it into the repository; with
  `--diagnostic --out <directory outside the repository>` it writes it
  elsewhere, marked `"class": "diagnostic"`;
- the validator rejects any committed evidence directory that is not
  promotion evidence, whether or not an entry cites it, and recomputes the
  class from the recorded versions instead of trusting the declared one.

Diagnostic evidence can support an investigation; it never supports `PASS`,
`PARTIAL` or `FAIL`.

### Binding to the source commit (`--git`)

With `--git` (`node tools/traceability/public-rtm.mjs --git`; the repository
test uses it whenever the checkout has Git history), the validator binds
**every** committed evidence directory, cited or not, to its source commit in
the local Git history:

- the commit must exist and be an ancestor of the checked-out `HEAD`;
- the authoritative pinned toolchain is the one recorded **in that commit**
  (`git show <commit>:.nvmrc` and `<commit>:package.json`), not the one of the
  checked-out tree.

Without `--git`, evidence is checked against the pins of the checked-out tree
and is not bound: it cannot back `PASS`, `PARTIAL` or `FAIL`. A full clone is
needed (CI checks out with `fetch-depth: 0`).

## What the checks establish, and what they do not

| Level | Established by | Automatic? |
| --- | --- | --- |
| **Internal consistency**: the artefacts have the expected schemas and fields, name the same commit, list every required check once, and their counts, totals, statuses and exit codes agree with each other | validator (`npm run check:traceability`) | yes |
| **Content integrity**: the committed artefacts are the ones listed in `SHA256SUMS`, with nothing missing or added | validator | yes |
| **Source-commit provenance and toolchain binding**: the commit of every evidence directory exists in this repository's history, is an ancestor of the checked-out `HEAD`, and the evidence matches the pinned toolchain of that commit | validator with `--git` (`node tools/traceability/public-rtm.mjs --git`; CI; the repository test when Git history is present) | yes |
| **Independent reproduction**: a second run at the same commit produces the same reproducible fields (manifest without platform, test report, build identity) | `node tools/evidence/public-evidence.mjs --compare evidence/<commit>` on a separate clean clone, by a reviewer | no: a reviewer runs it and reports the result |
| **Requirement-level acceptance**: the cited tests actually exercise the requirement, the stated scope is honest, and the status is justified | review of the tests and of the scope statement | no: human review |

Checksummed evidence produced by the project's own tooling shows that the
recorded files are internally consistent and unchanged since they were
written. It is **not** independent proof that the tests were executed, that
they ran on the recorded toolchain, or that they test what the requirement
says. Those claims rest on reproduction and on review.

## Relation to the internal matrix

The maintainers keep a separate, more detailed internal matrix. Before a
public status changes, their own tooling checks that the public status does
not exceed the internal status of the same requirement
(`NOT_RUN` < `PARTIAL` < `PASS`) and that public text carries no confidential
marker. That check is not part of this repository.
