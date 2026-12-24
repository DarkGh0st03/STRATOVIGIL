# Module `application`

**Commands:** `cli.ts` reads the arguments of every command of `main.js`; `main.js --help` lists them, with the exit codes. Each command has a file of its own (`ingest.ts`, `validate.ts`, `verify.ts`, `inspect.ts`, `report.ts`, `classify.ts`, `classify-path.ts`, `verify-classification.ts`, `access-review.ts`; `baseline`, `seal` and `gate` are in `benchmark/`). Three programs are apart: `confinement/main.ts` (the confined profile), `benchmark/main.ts` (a benchmark run) and `scoring/main.ts` (its labels and its score). `operation-record.ts` writes the records of the start and the end of a command.

**Responsibility:** Composition root and CLI. The only module that may depend on every other module.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.

**IAM group evidence extension (v0.2):** `access-review.ts`, command `access-review --fixture <dir> --config <file> [--output summary|evidence]`: read-only normalisation of a synthetic group evidence bundle and its access review summary; writes nothing and publishes no run. See `docs/phase-08/iam-group/IAM_GROUP_EVIDENCE_MODEL.md`.

**M1 overlay adapter lineage (v0.1.0):** `adapter-lineage.ts`, `verifyM1AdapterLineage`: read-only verification that an M1 overlay adapter output is the output this build derives from a published ingest run named by its id; `verifyIngestRunAnchor`: the same check of the run alone, for evidence linked to a run. No CLI command. See `docs/phase-08/m4a/M1_ADAPTER_LINEAGE.md`.

**Group-evidence manifest and group adapter lineage (v0.3.0):** `group-lineage.ts`, `publishGroupEvidence` (stores group evidence linked to a verified ingest run, with a canonical group-evidence manifest) and `verifyGroupAdapterLineage` (read-only verification of a v0.2 adapter output against that manifest, reusing the v0.1 lineage for the M1 part). No CLI command. See `docs/phase-08/m4a/M1_GROUP_ADAPTER_MODEL.md`.

**Overlay ancestry (v0.3.0):** `overlay-ancestry.ts`, `verifyOverlayAncestry` (read-only verification that an overlay is what the write sets of an ancestry manifest give, from the seed overlay of an adapter output verified by its own lineage verifier) and `publishOverlayAncestry` (stores a verified history and its manifest). No CLI command. See `docs/phase-08/m4a/OVERLAY_ANCESTRY_MODEL.md`.

**Condition runs (manifest v0.1):** `condition-run.ts`, `runConditions` (partitions and residuals of stored policies at one request of a verified environment, published as a run whose manifest names the semantic profile) and `checkConditionRun` (reads such a run back and computes it again, or reports it `intact-not-current`). No command uses it. See `docs/phase-08/m4b/CONDITION_RESIDUAL_MODEL.md`.

**Variable environment derivation (v0.1.0):** `environment-derivation.ts`, `verifyEnvironmentDerivation` (read-only verification, from a derivation manifest, that a stored variable environment is what its log gives over a verified overlay history and an assessment computed from a named freshness policy, and that it extends the parent the manifest names). Reports structure, reproduced derivation and verified lineage apart; semantics is never established. No publication function and no CLI command. See `docs/phase-08/m4a/ENVIRONMENT_DERIVATION_MODEL.md`. `verifyEnvironmentWithSupport` also returns the environment and the support rebuilt from the store, for read-only use in this layer.

**Stored transition assessment (v0.1.0):** `transition-integration.ts`, `assessStoredTransition` (read-only: verifies the derivation of an environment, reads a stored transition and checks it against the support rebuilt from the store, and reports the outcome with every unknown kept). Its conclusion speaks of a modelled change only. Not used by the engine or the verifier. See `docs/phase-08/m4a/TRANSITION_ASSESSMENT_MODEL.md`.

**Verified adapter freshness:** `adapter-freshness.ts`, `assessVerifiedAdapterFreshness` (read-only: the freshness assessment of an adapter output whose lineage the existing verifiers confirm against a supplied anchor). No CLI command. See `docs/phase-08/m4a/STATE_FRESHNESS_MODEL.md`.

**Verified transition histories (v0.1.0):** `history-verification.ts`, `assessVerifiedHistory` (records a supplied history with the engine and verifies the record independently; exposed as `modelled` only for a consistent record that is VERIFIED, otherwise `not-established`). No CLI command. See `docs/phase-08/m4a/HISTORY_VERIFICATION_MODEL.md`.

**Conditions after a verified history:** `verified-post-state.ts`, `partitionVerifiedPostState` (partitions and residuals at the post-state of a supplied history, only when the independent verifier confirms its `consistent` record; the result is bound to that record). No CLI command. See `docs/phase-08/m4b/CONDITION_RESIDUAL_MODEL.md`.

**Stored supplied histories:** `supplied-history.ts`, `publishSuppliedHistory`, `openSuppliedHistory`, `verifySuppliedHistory` and `requireVerifiedHistory` (a supplied history stored with the exact context it is about, the stored record of its independent verification, and the gate a consumer uses: a record is accepted only for its own history, context, profile and build, and only when the verifier gives it again). No CLI command. See `docs/phase-08/m4c/STORED_HISTORY_MODEL.md`.

**Classification of a supplied request:** `request-classification.ts`, `classifySuppliedRequest`, and `request-exposure.ts`, `exposeClassification` (the claim of the engine, its independent verification, and the outcome, which is UNKNOWN unless the claim is VERIFIED for the present inputs). Commands: `classify.ts` and `verify-classification.ts`, read-only, with their inputs in `classification-inputs.ts` and `group-input.ts` and what they print in `classification-summary.ts`; the second does not reach the engine. See `docs/phase-08/m4c/REQUEST_CLASSIFICATION_MODEL.md` and `CLASSIFICATION_COMMANDS.md`.

**Classification of a supplied history:** `history-classification.ts`, `classifySuppliedHistory`, and `history-exposure.ts`, `exposeHistoryClassification` (one supplied request for each step of a stored history whose verification is required again; the outcome is UNKNOWN unless the claim is VERIFIED). See `docs/phase-08/m4c/HISTORY_CLASSIFICATION_MODEL.md`.

**Candidate paths of several steps (M4d):** `path-classification.ts`, `classifySuppliedPath`, and `path-exposure.ts`, `exposePath` (the caller supplies the candidate, the stored history and its requests; the outcome is the one of the verified history when a verified binding says that they are about the same path, and `UNKNOWN` otherwise). The exposure does not import the engine. See `docs/phase-08/m4d/PATH_BINDING_MODEL.md`. `classify-path.ts` is the command for one declared path in a file: `path-history.ts` stores its history with the states, the environment and the claims of its operations, and the result is published as a classify run that also names the candidate and its binding. See `docs/phase-08/m5/PATH_COMMAND.md`.

**Classifications as runs (M5):** `analysis-run.ts` (the envelope `analysis-run/v0.1`: built, published and read), `classify.ts` with `--output run`, `verify-run.ts` (`verify` over a validate or a classify run; the kind comes from the stored manifest) and `verify-classification-run.ts` (the ingest run, the envelope, the lineage of the group evidence and the classification, all checked again from the store). The verification does not reach the engine. See `docs/phase-08/m5/ANALYSIS_RUN_MODEL.md`.

**Uncertainty reports:** `uncertainty.ts`, `requestUncertainty` and `historyUncertainty` (every reason of an exposed classification with its class, source and step, and the bounds that were reached). See `docs/phase-08/m4c/UNCERTAINTY_MODEL.md`.

**Stored classifications:** `classification-run.ts`, `publishRequestClassification` and `publishHistoryClassification`, and `classification-use.ts`, `requireClassification` (a classification stored with every input, the record and the report; it is used only for the consumer's own inputs, profile and build, and after it was verified again). The modules that expose or use a classification do not reach the engine. No CLI command. See `docs/phase-08/m4c/STORED_CLASSIFICATION_MODEL.md`.

**Conditional statements:** `conditional-statement.ts`, `conditionalStatement` (the key and the assumptions of a verified CONDITIONAL outcome of one request, without any value). See `docs/phase-08/m4c/CONDITIONAL_STATEMENT_MODEL.md`.

**View of a stored run (M5):** `result-view.ts`, `resultView` (one bounded document from a validate or classify run and, when it counts for that run and this build, the record of its verification), with `path-record-binding.ts`, `classification-record-binding.ts` and `network-coverage.ts` (what is known of the network at each request). Reads only; neither the engine nor an evaluator is reachable. See `docs/phase-08/m5/RESULT_VIEW_MODEL.md`.

**Reports (M5):** `report.ts`, `report` (one new file outside the workspace) and `explain` (text), both from that view and with the store open for reading only. See `docs/phase-08/m5/REPORT_FORMATS.md`.

**Imported internet exposure:** `import-exposure.ts`, `importExposure` (what another tool reported, stored as a run of its own kind bound to an ingest run), and `exposure-view.ts` (its section of a view, only when the reader names it). Nothing is validated and no outcome depends on it. See `docs/phase-08/network/IMPORTED_EXPOSURE_MODEL.md`.

**Separate inputs and outputs (M6):** `workspace.ts`, `openWorkspace` (one workspace, or bases with an output), `operation-record.ts`, `recorded` (the start and the end of a command that publishes), `declared-confinement.ts`. See `docs/phase-08/m6/STORE_LAYERS.md`.

**Baseline of isolated steps (M7b):** `benchmark/baseline.ts`, `baseline` (the requests of a path file, each asked and verified on its own on the initial snapshot, in one new file; the workspace is only read). See `docs/phase-08/m7b/ISOLATED_STEP_BASELINE.md`.

**Benchmark run (M7b):** `benchmark/scenarios.ts` (reads a frozen scenario set), `benchmark/protocol.ts` (the protocol of what is there), `benchmark/bench.ts` with `benchmark/host.ts` and `benchmark/main.ts` (`protocol` and `bench`, on the host), `benchmark/results.ts` (`seal`) and `benchmark/gate.ts` (`gate`). None reads a label. See `docs/phase-08/m7b/BENCHMARK_RUN.md`.

**Score of a benchmark (M7b):** `scoring/score.ts` with `scoring/host.ts` and `scoring/main.ts` (`pre-run`, `post-run` and `score`), a program of its own and the only directory here that reads labels. See `docs/phase-08/m7b/BENCHMARK_ANCHOR.md` and `BENCHMARK_SCORE.md`.
