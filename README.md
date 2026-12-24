# STRATOVIGIL

Offline, evidence-aware semantic validation of AWS attack-path candidates.

STRATOVIGIL takes a **candidate** attack path (for example "principal A can
assume role B") together with a synthetic snapshot of IAM configuration, and
decides whether the evidence supports it, refutes it, or is not enough to say.
It is a defensive analysis tool: it reads evidence, it never executes the
actions it models, and it never contacts AWS.

**Status: pre-release (version 0.0.0), under construction.** The current
scope is narrow and deliberately conservative. Read it and the
[known limitations](docs/LIMITATIONS.md) before relying on any output.

## Current scope

- **Input:** synthetic fixtures in the project's own format only
  (`test/fixtures/`). There is no AWS acquisition, no credential handling and
  no import of third-party tool output.
- **Evidence model:** snapshot, coverage, provenance, freshness and conflicts
  ([INFORMATION_MODEL.md](docs/phase-08/m1/INFORMATION_MODEL.md)); IAM group
  evidence ([IAM_GROUP_EVIDENCE_MODEL.md](docs/phase-08/iam-group/IAM_GROUP_EVIDENCE_MODEL.md));
  an evidence-state foundation
  ([EVIDENCE_STATE_MODEL.md](docs/phase-08/m4a/EVIDENCE_STATE_MODEL.md)) and
  hypothetical state overlays over it
  ([STATE_OVERLAY_MODEL.md](docs/phase-08/m4a/STATE_OVERLAY_MODEL.md)), with a
  defensive adapter from M1 policy-slot and listing evidence
  ([M1_OVERLAY_ADAPTER_MODEL.md](docs/phase-08/m4a/M1_OVERLAY_ADAPTER_MODEL.md))
  and a verifier of its lineage to the ingest run it translates
  ([M1_ADAPTER_LINEAGE.md](docs/phase-08/m4a/M1_ADAPTER_LINEAGE.md)), and an
  informational adapter of IAM group evidence (memberships and group policy
  slots, no permission derived) with a group-evidence manifest and its lineage
  ([M1_GROUP_ADAPTER_MODEL.md](docs/phase-08/m4a/M1_GROUP_ADAPTER_MODEL.md)),
  and which group policies apply to one user, with membership, applicability
  and authorization kept apart and every gap reported
  ([GROUP_APPLICABILITY_MODEL.md](docs/phase-08/m4a/GROUP_APPLICABILITY_MODEL.md)),
  and a verifier that replays the write sets of an overlay from a verified seed
  ([OVERLAY_ANCESTRY_MODEL.md](docs/phase-08/m4a/OVERLAY_ANCESTRY_MODEL.md)),
  and abstract variable environments that record which facts of a modelled
  request are determined, chosen, environmental or unknown
  ([VARIABLE_ENVIRONMENT_MODEL.md](docs/phase-08/m4a/VARIABLE_ENVIRONMENT_MODEL.md)),
  with a verifier that ties a stored environment to a verified overlay history
  and a named freshness policy
  ([ENVIRONMENT_DERIVATION_MODEL.md](docs/phase-08/m4a/ENVIRONMENT_DERIVATION_MODEL.md)),
  and a checker of supplied abstract transitions over those environments that
  reports unidentified effects as unknown
  ([ABSTRACT_TRANSITION_MODEL.md](docs/phase-08/m4a/ABSTRACT_TRANSITION_MODEL.md)),
  joined read-only in an assessment of stored transitions
  ([TRANSITION_ASSESSMENT_MODEL.md](docs/phase-08/m4a/TRANSITION_ASSESSMENT_MODEL.md)),
  and a checker of supplied operation claims against a versioned catalog of
  documented IAM operation effects
  ([OPERATIONAL_TRANSITION_MODEL.md](docs/phase-08/m4a/OPERATIONAL_TRANSITION_MODEL.md)),
  and a checker of supplied transition histories: bindings between steps,
  principal and session, and persistent session constraints
  ([TRANSITION_HISTORY_MODEL.md](docs/phase-08/m4a/TRANSITION_HISTORY_MODEL.md)),
  recorded by the engine and reconstructed by an independent verifier, with a
  history exposed as modelled only when the verification succeeds
  ([HISTORY_VERIFICATION_MODEL.md](docs/phase-08/m4a/HISTORY_VERIFICATION_MODEL.md)).
- **Condition fragments (M4b, one request at a time):** one-variable
  condition atoms extracted from policies with every unsupported construct
  named, an exact algebra of their value sets, wildcard patterns and set
  operators included, checked against brute force and the pinned evaluator, partitions of the keys of one request into disjoint
  covering regions with provenance, declared budgets, and a semantic profile
  digest ([FRAGMENT_ALGEBRA_MODEL.md](docs/phase-08/m4b/FRAGMENT_ALGEBRA_MODEL.md)).
  Residuals of condition blocks, in which missing information is never a
  conclusion, over contexts read from a verified environment and bound to it
  ([CONDITION_RESIDUAL_MODEL.md](docs/phase-08/m4b/CONDITION_RESIDUAL_MODEL.md)).
  It decides no request.
- **Request classification (M4c, one supplied request):** the decision of the
  model over every state the context may have, exposed only when an
  independent verifier obtains it again, with what stays uncertain
  ([REQUEST_CLASSIFICATION_MODEL.md](docs/phase-08/m4c/REQUEST_CLASSIFICATION_MODEL.md),
  [CLASSIFICATION_COMMANDS.md](docs/phase-08/m4c/CLASSIFICATION_COMMANDS.md)).
  It searches for no request and no path.
- **Policy evaluation:** an external IAM evaluator (`@actsecurity/iam-simulate`,
  pinned) behind a project-owned adapter, run in an isolated worker with
  limits, checked by versioned conformance and normative vectors
  ([SUPPORT_MATRIX.md](docs/phase-08/m2b/SUPPORT_MATRIX.md)).
- **Path validation:** `validate` takes single-step `sts:AssumeRole`
  candidates, with an independent verifier
  ([VERIFIER_SUPPORT_MATRIX.md](docs/phase-08/m3/VERIFIER_SUPPORT_MATRIX.md)),
  and reports every other candidate as `UNKNOWN`. `classify-path` takes one
  declared path of up to 16 steps, bound to a supplied history and its requests
  ([PATH_BINDING_MODEL.md](docs/phase-08/m4d/PATH_BINDING_MODEL.md)). Role
  assumption, changes of the policies or the boundary of one role or user
  ([IDENTITY_CHANGE_MODEL.md](docs/phase-08/m4d/IDENTITY_CHANGE_MODEL.md)), and
  the launch of an instance
  ([LAUNCH_PERMISSIONS_MODEL.md](docs/phase-08/m4d/LAUNCH_PERMISSIONS_MODEL.md))
  can be concluded; of Amazon S3 only a single request to read an object
  ([OBJECT_ACCESS_MODEL.md](docs/phase-08/m4d/OBJECT_ACCESS_MODEL.md));
  the other transition families stay `UNKNOWN`.
- **Outcomes:** `VALIDATED`, `REJECTED`, `UNKNOWN` (with blockers) or
  `INPUT_ERROR`; a classified request may also be `CONDITIONAL` on one
  context key. A result counts only with its verification status; missing,
  stale or conflicting evidence and evaluator errors give `UNKNOWN` or an
  error, never a permissive default.

An outcome is a statement about the supplied evidence under the documented
model. It is not a guarantee about a real AWS account.

## Commands

```text
stratovigil ingest --fixture <dir> --config <file> --workspace <dir> [--candidates <file>]
stratovigil validate --workspace <dir> --run <ingest-run-id> --spec <file>
stratovigil verify --workspace <dir> --run <validate-run-id or classify-run-id>
stratovigil inspect --workspace <dir> --run <validate-run-id> [--verification <verify-run-id>]
stratovigil report --workspace <dir> --run <validate-run-id or classify-run-id> [--verification <verify-run-id>]
            --format json|html --output <new file>
stratovigil explain --workspace <dir> --run <validate-run-id or classify-run-id> [--verification <verify-run-id>]
            [--step <n>]
stratovigil import-exposure --workspace <dir> --run <ingest-run-id> --exposure <file>
stratovigil access-review --fixture <dir> --config <file> [--output summary|evidence]
stratovigil classify --workspace <dir> --run <ingest-run-id> --request <file> [--domains <file>]
            [--group-fixture <dir> --group-config <file>] [--output summary|claim|run]
stratovigil classify-path --workspace <dir> --run <ingest-run-id> --path <file>
            [--group-fixture <dir> --group-config <file>]
stratovigil verify-classification --workspace <dir> --run <ingest-run-id> --request <file> --classification <file>
            [--domains <file>] [--group-fixture <dir> --group-config <file>]
stratovigil baseline --workspace <dir> --run <ingest-run-id> --path <file> --output <new file>
            [--group-fixture <dir> --group-config <file>]
stratovigil seal --protocol <file> --results <dir> --output <new file>
stratovigil gate --protocol <file> --scenarios <dir> --results <dir> --sealed <file> --output <new file>
```

`baseline`, `seal` and `gate` belong to the benchmark harness
([BENCHMARK_RUN.md](docs/phase-08/m7b/BENCHMARK_RUN.md)). Three programs are
apart, each with its own `--help`: `dist/application/confinement/main.js` runs a
command in the confined profile, `dist/application/benchmark/main.js` runs the
benchmark, and `dist/application/scoring/main.js` scores it.

In place of `--workspace`, a command after `ingest` takes `--base <dir>`, up to 8
times, for workspaces that it only reads. One that publishes then takes `--into
<dir>` for what it writes. See
[STORE_LAYERS.md](docs/phase-08/m6/STORE_LAYERS.md).

`classify-path` takes one declared path of several steps, with every step and
every request written by its caller. It looks for no path and completes none.
See [PATH_COMMAND.md](docs/phase-08/m5/PATH_COMMAND.md).

`import-exposure` stores the internet exposure of resources as another tool
reported it. `report` and `explain` repeat it with `--exposure <import-run-id>`.
It is not validated and no outcome depends on it. See
[IMPORTED_EXPOSURE_MODEL.md](docs/phase-08/network/IMPORTED_EXPOSURE_MODEL.md).

The JSON a command prints holds visible characters only: control characters,
characters that change the reading direction and unusual spaces are written as
JSON escapes, so an imported name can neither move nor hide text.

After `npm run build`, run them as `node dist/application/main.js <command>`.
`npm run demo:report` goes from bundled synthetic evidence to seven reports and
shows every outcome; [GETTING_STARTED.md](docs/GETTING_STARTED.md) walks through
it. `npm run demo:ingest` and `npm run demo:m3` show single parts.

## Build and check

Requires Node.js 26.14.0 (`.nvmrc`) and npm 11.21.3 (`package.json`
`packageManager`); `npm run check:toolchain` checks both.

```sh
npm ci --ignore-scripts
npm run verify                 # toolchain, lint, typecheck, build, tests, boundaries, licences
npm run test:conformance       # evaluator conformance vectors
npm run test:mutation-corpus   # verifier mutation corpus
npm run check:traceability     # public traceability matrix
npm audit --audit-level=high
```

`npm run verify` and `npm run check:traceability` need a clone with the whole
history, because they look for the commits that the evidence names. In a shallow
clone run `git fetch --unshallow` first.

## Documentation

- [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md): from the installation to a
  report, with synthetic data.
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md): what it does not do, and what an
  outcome does not say.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): the parts of the product and
  how evidence becomes a verified outcome.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): what is protected, against
  whom, and what is left.
- [docs/README.md](docs/README.md): index of the technical documents.
- [docs/TRACEABILITY.md](docs/TRACEABILITY.md): public requirements, the
  traceability matrix and what its evidence does and does not establish.
- [docs/PROVENANCE.md](docs/PROVENANCE.md): how this repository relates to
  the project's development history, and the labels used in the documents.

## Contributing and security

Issues are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Licence

Project-owned code is licensed under the GNU Affero General Public License,
version 3 or (at your option) any later version (`AGPL-3.0-or-later`). See
[LICENSE](LICENSE) and [NOTICE](NOTICE). Dependencies keep their own
licences (see NOTICE).
