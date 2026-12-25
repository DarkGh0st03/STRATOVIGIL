# Documentation

Technical documents of STRATOVIGIL, grouped by the milestone that introduced
them. They describe the code in this repository; results they mention from the
development history are not public evidence (see [PROVENANCE.md](PROVENANCE.md)).

## Repository-wide

- [GETTING_STARTED.md](GETTING_STARTED.md): installation, a demonstration of
  every outcome and the exit codes.
- [ARCHITECTURE.md](ARCHITECTURE.md): the parts of the product, what each may
  use, and how evidence becomes a verified outcome.
- [THREAT_MODEL.md](THREAT_MODEL.md): what is protected, against whom, with
  which control, and what is left.
- [LIMITATIONS.md](LIMITATIONS.md): the known limitations of this pre-release.
- [TRACEABILITY.md](TRACEABILITY.md): public requirements, traceability matrix,
  evidence contracts and what they establish.
- [PROVENANCE.md](PROVENANCE.md): relation to the development history, labels
  used in the documents, frozen data.

## Foundation (M0)

- [MODULES.md](phase-08/m0/MODULES.md): module layout and import boundaries.
- [SUPPLY_CHAIN.md](phase-08/m0/SUPPLY_CHAIN.md): licences, dependency policy,
  SBOM, audit, signatures and secret scanning.

## Evidence model and ingestion (M1)

- [INFORMATION_MODEL.md](phase-08/m1/INFORMATION_MODEL.md): snapshot, coverage,
  graph and candidate schemas.
- [INPUT_BOUNDS.md](phase-08/m1/INPUT_BOUNDS.md): input limits and AWS policy
  quotas.

## IAM evaluator (M2a, M2b)

- [IDENTITY_AND_LICENCE_GATE.md](phase-08/m2a/IDENTITY_AND_LICENCE_GATE.md):
  identity, provenance and licence of the evaluator.
- [CONFORMANCE_VECTORS.md](phase-08/m2a/CONFORMANCE_VECTORS.md) and
  [CAPABILITY_MATRIX.md](phase-08/m2a/CAPABILITY_MATRIX.md): frozen conformance
  vectors and the evaluator's capability matrix.
- [NORMATIVE_SUITE.md](phase-08/m2b/NORMATIVE_SUITE.md),
  [NORMATIVE_SUITE_V0.2.1.md](phase-08/m2b/NORMATIVE_SUITE_V0.2.1.md) and
  [SUPPORT_MATRIX.md](phase-08/m2b/SUPPORT_MATRIX.md): normative adapter suite
  and the supported scope of the production adapter.
- [EVALUATOR_CONDITION_LIMITS.md](phase-08/m2b/EVALUATOR_CONDITION_LIMITS.md):
  conditions the pinned evaluator compares otherwise than IAM, reported as
  unsupported.

## Single-step path validation and verifier (M3)

- [T1_FIXTURE_FREEZE.md](phase-08/m3/T1_FIXTURE_FREEZE.md) and
  [T1_CONSISTENCY_CHECK.md](phase-08/m3/T1_CONSISTENCY_CHECK.md): synthetic
  fixtures and their frozen expected outcomes.
- [VERIFIER_SUPPORT_MATRIX.md](phase-08/m3/VERIFIER_SUPPORT_MATRIX.md): the
  independent verifier, its support matrix and limitations.

## IAM group evidence

- [IAM_GROUP_EVIDENCE_MODEL.md](phase-08/iam-group/IAM_GROUP_EVIDENCE_MODEL.md):
  read-only group evidence review (`access-review`).

## Evidence state foundation and state overlays (M4a increments)

`classify`, `classify-path` and the library functions for histories rest on
these. `validate`, for one candidate of one step, does not use them.

- [EVIDENCE_STATE_MODEL.md](phase-08/m4a/EVIDENCE_STATE_MODEL.md): versioned
  evidence-state contracts.
- [STATE_OVERLAY_MODEL.md](phase-08/m4a/STATE_OVERLAY_MODEL.md): immutable
  hypothetical overlays over an evidence state: generic slots, write sets,
  singleton positions and bounded listings.
- [M1_OVERLAY_ADAPTER_MODEL.md](phase-08/m4a/M1_OVERLAY_ADAPTER_MODEL.md):
  evidence-bound translation of M1 policy slots and listings into an evidence
  state and a seed overlay, with verifiable correspondence tables.
- [M1_ADAPTER_LINEAGE.md](phase-08/m4a/M1_ADAPTER_LINEAGE.md): lineage of an
  adapter output to the published ingest run it translates: configuration
  digest derived from the raw configuration, documents reproduced from their
  bytes, output reproduced byte for byte.
- [M1_GROUP_ADAPTER_MODEL.md](phase-08/m4a/M1_GROUP_ADAPTER_MODEL.md): adapter
  contract v0.2 for informational IAM group evidence (memberships in both
  directions, group policy slots, listing completeness), with the recorded
  document selection; the group-evidence manifest linked to a verified ingest
  run; and the lineage of a v0.2 output to that manifest. No permission or
  authorization effect is derived.
- [GROUP_APPLICABILITY_MODEL.md](phase-08/m4a/GROUP_APPLICABILITY_MODEL.md):
  group policy applicability for one user: membership, applicability and
  authorization kept apart; incomplete, contradictory, stale or unidentified
  memberships are never read as negatives; authorization is not evaluated.
- [OVERLAY_ANCESTRY_MODEL.md](phase-08/m4a/OVERLAY_ANCESTRY_MODEL.md): ancestry
  of a state overlay: a manifest that binds an ordered history of write sets to
  a verified seed, and the replay that reproduces the final overlay. A history
  of hypothetical changes, not of executed ones.
- [STATE_FRESHNESS_MODEL.md](phase-08/m4a/STATE_FRESHNESS_MODEL.md): freshness
  of an evidence state at an explicit analysis time: a versioned policy, a
  recomputable assessment, and key, slot and listing views in which only fresh
  records support a proposition. The state and its conflicts are not changed.
- [VARIABLE_ENVIRONMENT_MODEL.md](phase-08/m4a/VARIABLE_ENVIRONMENT_MODEL.md):
  abstract variable environments: a log of which facts of each modelled request
  are determined, chosen, environmental or unknown, with persistent choices,
  explicit scopes, entity domains whose coverage is checked against the
  overlay, and validation by replay. Nothing is declared true and no effect is
  assigned to any operation.
- [ENVIRONMENT_DERIVATION_MODEL.md](phase-08/m4a/ENVIRONMENT_DERIVATION_MODEL.md):
  derivation of a variable environment: a manifest that ties a stored
  environment to a verified overlay history, a named freshness policy and its
  parent, verified by replay. Structure, derivation and lineage are reported
  apart; semantics is never established.
- [ABSTRACT_TRANSITION_MODEL.md](phase-08/m4a/ABSTRACT_TRANSITION_MODEL.md):
  checking a supplied abstract transition: effects on slots at one request of
  a variable environment, values from variables in force, an exact write set
  and the post-state. Unidentified and unsupported effects stop with an
  explicit outcome; nothing is inferred.
- [TRANSITION_ASSESSMENT_MODEL.md](phase-08/m4a/TRANSITION_ASSESSMENT_MODEL.md):
  read-only assessment of a stored transition against an environment whose
  derivation is verified from the store; every unknown is kept, and the
  conclusion speaks of a modelled change only.
- [OPERATIONAL_TRANSITION_MODEL.md](phase-08/m4a/OPERATIONAL_TRANSITION_MODEL.md):
  operation catalog 0.1.0 (twelve documented IAM operations on M1 policy
  slots) and the checker of supplied operation claims; unsupported operations,
  unestablished targets and unidentified effects stay unknown or unsupported.
- [TRANSITION_HISTORY_MODEL.md](phase-08/m4a/TRANSITION_HISTORY_MODEL.md):
  checker of supplied transition histories of operation claims and role
  assumptions: bindings, principal and session, source identity and
  transitive tags as persistent constraints; undocumented cases stay unknown.
- [HISTORY_VERIFICATION_MODEL.md](phase-08/m4a/HISTORY_VERIFICATION_MODEL.md):
  engine record of a checked history, its independent reconstruction by the
  verifier (no engine code imported), and exposure only of a consistent record
  that is VERIFIED.

## Condition fragments (M4b)

- [FRAGMENT_ALGEBRA_MODEL.md](phase-08/m4b/FRAGMENT_ALGEBRA_MODEL.md):
  M4b, one request only: condition atoms, the fragment algebra with wildcard patterns,
  partitions of request keys with tripartite completeness, budgets and the
  semantic profile digest. No policy is evaluated and no request decided.
- [CONDITION_RESIDUAL_MODEL.md](phase-08/m4b/CONDITION_RESIDUAL_MODEL.md):
  what the conditions of a statement leave open, missing information, the
  context a verified environment declares and its post-states, and the binding
  of results to environment and profile.

## Requests and histories (M4c)

- [STORED_HISTORY_MODEL.md](phase-08/m4c/STORED_HISTORY_MODEL.md): stored
  supplied histories, bound to their context, with the record of their
  independent verification.
- [INDEPENDENT_PARTITION_MODEL.md](phase-08/m4c/INDEPENDENT_PARTITION_MODEL.md):
  how the verifier rebuilds the regions of condition keys without engine code.
- [REQUEST_CLASSIFICATION_MODEL.md](phase-08/m4c/REQUEST_CLASSIFICATION_MODEL.md):
  classification of one supplied request over the possible states of its
  context, and what is exposed after verification.
- [HISTORY_CLASSIFICATION_MODEL.md](phase-08/m4c/HISTORY_CLASSIFICATION_MODEL.md):
  classification of the supplied requests of a supplied history, each in the
  state before its own step.
- [GROUP_POLICIES_MODEL.md](phase-08/m4c/GROUP_POLICIES_MODEL.md):
  when the policies of the groups of an IAM user take part, and what is
  concluded when the evidence about them is not complete.
- [CALLER_POLICIES_MODEL.md](phase-08/m4c/CALLER_POLICIES_MODEL.md):
  how the managed policies and the permissions boundary of the caller take
  part, and what a boundary does not limit.
- [UNCERTAINTY_MODEL.md](phase-08/m4c/UNCERTAINTY_MODEL.md):
  why a classification has no stronger outcome, and what bounds leave out.
- [STORED_CLASSIFICATION_MODEL.md](phase-08/m4c/STORED_CLASSIFICATION_MODEL.md):
  classifications stored with everything they rest on, and verified again
  before use.
- [CONDITIONAL_STATEMENT_MODEL.md](phase-08/m4c/CONDITIONAL_STATEMENT_MODEL.md):
  what a reader is told of an outcome that depends on one key of the context.
- [CLASSIFICATION_COMMANDS.md](phase-08/m4c/CLASSIFICATION_COMMANDS.md):
  the commands `classify` and `verify-classification`.

## Declared paths (M4d)

- [PATH_BINDING_MODEL.md](phase-08/m4d/PATH_BINDING_MODEL.md):
  when a declared path of several steps is the path of a supplied history and
  of its requests, and what outcome it then has.
- [IDENTITY_CHANGE_MODEL.md](phase-08/m4d/IDENTITY_CHANGE_MODEL.md):
  who decides the request of a call that changes the policies or the boundary
  of a role or a user.
- [LAUNCH_PERMISSIONS_MODEL.md](phase-08/m4d/LAUNCH_PERMISSIONS_MODEL.md):
  the requests of a launch: `iam:PassRole` and `ec2:RunInstances` on one
  resource.
- [OBJECT_ACCESS_MODEL.md](phase-08/m4d/OBJECT_ACCESS_MODEL.md):
  who decides a request to read an object of Amazon S3, what the request has to
  declare about its owner and its network, and when a VPC endpoint is derived.
- [KEY_USE_MODEL.md](phase-08/m4d/KEY_USE_MODEL.md):
  who decides a request to decrypt with a key of AWS KMS, by the caller or by
  Amazon S3 for the caller.

## Reports (M5)

- [ANALYSIS_RUN_MODEL.md](phase-08/m5/ANALYSIS_RUN_MODEL.md): classifications
  as published runs, what `verify` checks of them, and the exit codes.
- [PATH_COMMAND.md](phase-08/m5/PATH_COMMAND.md): the command for one declared
  path of several steps, its file, and what it refuses.
- [RESULT_VIEW_MODEL.md](phase-08/m5/RESULT_VIEW_MODEL.md): what a reader is
  shown of a run, when a verification record counts, and what is left out.
- [REPORT_FORMATS.md](phase-08/m5/REPORT_FORMATS.md): the JSON, text and
  HTML forms of a report, the commands that make them, and how imported text is
  shown.
- [READING_REPORTS.md](phase-08/m5/READING_REPORTS.md): an example from
  evidence to a page, and what each part says and does not say.

## Imported network evidence

- [IMPORTED_EXPOSURE_MODEL.md](phase-08/network/IMPORTED_EXPOSURE_MODEL.md):
  internet exposure that another tool reported: its file, its command, how a
  report repeats it, and why no outcome depends on it.

## Confined profile and separate inputs and outputs (M6)

- [STORE_LAYERS.md](phase-08/m6/STORE_LAYERS.md): workspaces that a command
  only reads, the one that it writes, and the records of its start and its end.
- [CONFINED_PROFILE.md](phase-08/m6/CONFINED_PROFILE.md): how a command runs in
  a container without network, credentials or a writable input directory, what
  stops a run before it starts, and what the profile does not guarantee.

## Experiment harness (M7a)

- [HARNESS_VALIDITY.md](phase-08/m7a/HARNESS_VALIDITY.md): when a replay run of
  the unmodified Prowler App may be used, and what a valid run does not show.

## Benchmark harness (M7b)

- [ISOLATED_STEP_BASELINE.md](phase-08/m7b/ISOLATED_STEP_BASELINE.md): the
  baseline that asks each step of a path on its own, and what a comparison with
  it does not show.
- [BENCHMARK_CONTRACTS.md](phase-08/m7b/BENCHMARK_CONTRACTS.md): scenarios
  without a place for a label, and the label set apart from them.
- [BENCHMARK_METRICS.md](phase-08/m7b/BENCHMARK_METRICS.md): what is counted,
  over what, and what is never summed up.
- [EVIDENCE_RELEVANCE.md](phase-08/m7b/EVIDENCE_RELEVANCE.md): which evidence a
  path may need, and when a scenario can be evaluated on what was found.
- [BENCHMARK_RUN.md](phase-08/m7b/BENCHMARK_RUN.md): the protocol of a run, its
  plan, the seal over what it left, and the gate that judges it.
- [BENCHMARK_ANCHOR.md](phase-08/m7b/BENCHMARK_ANCHOR.md): the two commits that
  fix a run and its labels, how they are checked, and what they do not show.
- [BENCHMARK_SCORE.md](phase-08/m7b/BENCHMARK_SCORE.md): when a run is scored,
  when it is refused, and what the report says.
- [BENCHMARK_REHEARSAL.md](phase-08/m7b/BENCHMARK_REHEARSAL.md): the whole order
  from closed archives to a score, tried on invented scenarios and random labels.
