# Module `domain`

**Contents:** from M1, strict Zod schemas (zod 4.6.7) for the fixture bundle, SourceObservation, EvidenceAssertion, PolicySlot, ListingCoverage, CoverageEntry, Snapshot, SnapshotManifest, GraphModel, CandidatePath, RunManifest and IngestConfig; input bounds (`input-bounds.ts`). M2b adds the versioned evaluation contracts (`evaluation.ts`, contract 0.1.0): request specification, request facts, request context with D/A/V/U classification and justification, policy entries and source coverage, resolved request, evaluator call, evaluator observation (raw decision, attributions, validation issues, operational errors), obligation records and the evidence-aware request conclusion with provenance. Path contracts, results and verification records are in `path.ts` and `path-spec.ts` (M3); classifications, runs, views and reports in the files with those names (M4 to M6); the contracts of the benchmark in `benchmark-*.ts`, `label-set.ts` and `score-report.ts` (M7b). See `docs/phase-08/m1/INFORMATION_MODEL.md`.

**Responsibility:** Typed information model of architecture 5.2: SourceObservation, EvidenceAssertion, PolicySlot/CoverageEntry, SnapshotManifest, CandidatePath, PathState, EvaluationRecord, PathResult, RunManifest, VerificationRecord. Pure types and schemas, no I/O.

Allowed internal dependencies are declared in `tools/architecture/module-rules.mjs` and enforced by `npm run check:boundaries`. See `docs/phase-08/m0/MODULES.md`.

**IAM group evidence extension (v0.2):** `group-evidence.ts` defines the versioned group evidence bundle, configuration, normalised `GroupEvidence` artefact and `AccessReviewSummary` (schemas `stratovigil.group-evidence-bundle/v0.1`, `stratovigil.group-evidence-config/v0.1`, `stratovigil.group-evidence/v0.2`, `stratovigil.access-review-summary/v0.2`; the output schemas were raised from v0.1 by the corrections IAM-G-R1 and IAM-G-R2). The M1 schemas are unchanged. See `docs/phase-08/iam-group/IAM_GROUP_EVIDENCE_MODEL.md`.

**M4a state foundation (contract 0.1.1):** `evidence-state.ts` defines the generic evidence-state contracts (schemas `stratovigil.evidence-state/v0.1`, `stratovigil.evidence-state-seed/v0.1`, `stratovigil.evidence-state-update/v0.1`): abstract keys, observed records with provenance and original evidence references, hypothetical review annotations, scope, derived conflicts and digests, issues, read views and bounds (`EVIDENCE_STATE_LIMITS`). Strings and numbers are restricted to what the foundation canonicalizes and decodes (M4A-S-R1). No authorization or IAM semantics. See `docs/phase-08/m4a/EVIDENCE_STATE_MODEL.md`.

**M4a state overlays (contract 0.1.0):** `state-overlay.ts` defines the generic overlay contracts (schemas `stratovigil.state-overlay/v0.1`, `stratovigil.state-overlay-seed/v0.1`, `stratovigil.state-write-set/v0.1`): slots with declared singleton or multi classes, bindings to evidence-state keys, listing declarations with observed basis, hypothetical write sets, slot, class and listing views, issues and bounds (`STATE_OVERLAY_LIMITS`). No authorization or IAM semantics. See `docs/phase-08/m4a/STATE_OVERLAY_MODEL.md`.

**M4a IAM group overlay adapter (contract 0.4.0):** `group-overlay-adapter.ts` defines the adapter output contract `stratovigil.m1-group-overlay-adapter/v0.2` (embedded v0.1 output, combined state and overlay, group subjects, slots, listings and records, document selections of both sources, `GROUP_ADAPTER_LIMITS`) the membership query and its views, and the group-evidence manifest `stratovigil.group-evidence-manifest/v0.1`. Informational only. See `docs/phase-08/m4a/M1_GROUP_ADAPTER_MODEL.md`.

**M4a overlay ancestry (contract v0.1):** `overlay-ancestry.ts` defines the ancestry manifest `stratovigil.overlay-ancestry/v0.1`: the seed (adapter contract, output and lineage anchor), the evidence state, the ordered write sets with the overlay before and after each, and the final overlay. The overlay and write-set contracts are unchanged. See `docs/phase-08/m4a/OVERLAY_ANCESTRY_MODEL.md`.

**M4a state freshness (contract 0.1.0):** `state-freshness.ts` defines the freshness policy `stratovigil.state-freshness-policy/v0.1` and the assessment `stratovigil.state-freshness-assessment/v0.1` of one evidence state under one policy, the time-aware key, slot, class and listing views, issues and bounds (`STATE_FRESHNESS_LIMITS`). The evidence-state and overlay contracts are unchanged. See `docs/phase-08/m4a/STATE_FRESHNESS_MODEL.md`.

**M4a variable environments (contract 0.1.0):** `variable-environment.ts` defines the artifact `stratovigil.variable-environment/v0.1` (root bound to an evidence state and an overlay, steps with requests, declarations of class D, A, V or U, choices and conditions), the domains (finite, open, unsupported, entities with a correspondence), the scopes and evolution orders, the views of a variable and of a subject at a request, issues and bounds (`VARIABLE_ENVIRONMENT_LIMITS`). No existing contract changes. See `docs/phase-08/m4a/VARIABLE_ENVIRONMENT_MODEL.md`.

**M4a environment derivation:** `environment-derivation.ts` defines the manifest `stratovigil.variable-environment-derivation/v0.1` (the environment, its parent, the overlay ancestry and final overlay, the freshness policy) and its bounds (`ENVIRONMENT_DERIVATION_LIMITS`). See `docs/phase-08/m4a/ENVIRONMENT_DERIVATION_MODEL.md`.

**M4a abstract transitions:** `abstract-transition.ts` defines `stratovigil.abstract-transition/v0.1` (pre-state, effects `set`, `remove` and `unidentified`, the write set and the post-state), its issues and bounds (`ABSTRACT_TRANSITION_LIMITS`). See `docs/phase-08/m4a/ABSTRACT_TRANSITION_MODEL.md`.

**M4b semantic profile (contract v0.2):** `fragment-profile.ts` defines the profile document `stratovigil.fragment-profile/v0.2` (0.1 stays readable) and the result binding `stratovigil.condition-result-binding/v0.1`; the profile is that of condition atoms, fragments and partitions (versions, budgets, interval domains, numeric scale, assumptions). The profile and its digest are computed in `validation/fragment-profile.ts`. `condition-run.ts` defines the manifest of a condition run, `stratovigil.condition-run-manifest/v0.1`, which names the profile, with its configuration and result; the manifests of ingest and path runs are unchanged. See `docs/phase-08/m4b/FRAGMENT_ALGEBRA_MODEL.md`. `condition-semantics.ts` holds the versions, budgets, domains and assumptions it names, as data the engine and the verifier both read.

**M4c request classification (contracts v0.1):** `condition-region-proof.ts` (the regions of condition keys) and `request-classification.ts` (declared key domains, the classification, its verification record and the exposed outcomes). Authorization is `not-established` in all of them. See `docs/phase-08/m4c/REQUEST_CLASSIFICATION_MODEL.md`.

**M4c history classification (contracts v0.1):** `history-classification.ts` (positional requests, written documents, the classification, its verification record, and the form of a projected slot and session). See `docs/phase-08/m4c/HISTORY_CLASSIFICATION_MODEL.md`.

**M4d path binding (contracts v0.1):** `path-binding.ts` (the binding of a declared candidate path to a supplied history and its requests, its issues and its verification record). See `docs/phase-08/m4d/PATH_BINDING_MODEL.md`.

**M5 analysis runs (contracts v0.1):** `analysis-run.ts` (the run manifest of a classification and of its verification, and the record of that verification). See `docs/phase-08/m5/ANALYSIS_RUN_MODEL.md`.

**M4c uncertainty (contract v0.1):** `uncertainty.ts` (the classes, the table of codes and the report). See `docs/phase-08/m4c/UNCERTAINTY_MODEL.md`.

**M4c stored classifications (contract v0.1):** `classification-run.ts` (the manifest and its inputs). See `docs/phase-08/m4c/STORED_CLASSIFICATION_MODEL.md`.

**M4c conditional statements (contract v0.1):** `conditional-statement.ts`. See `docs/phase-08/m4c/CONDITIONAL_STATEMENT_MODEL.md`.

**Network keys of a request:** `network-context.ts` (the condition keys about the network, and the status a view gives each of them). See `docs/phase-08/m5/RESULT_VIEW_MODEL.md`.

**Imported internet exposure (contracts v0.1):** `exposure-evidence.ts` (the file a caller supplies, the record made from it and the run that stores both). See `docs/phase-08/network/IMPORTED_EXPOSURE_MODEL.md`.
