# M2a identity and licence gate: iam-simulate

| Field | Value |
| --- | --- |
| Milestone | M2a (G4-B) |
| Executed | 2026-12-07, before any installation into the repository |
| Method | npm registry metadata and attestations; a blobless clone of the upstream repository; a throw-away probe install with `--ignore-scripts`, outside the repository |
| Outcome | **Identity established.** One material discrepancy in the M0 policy (wrong package name), resolved by an owner decision |
| Owner decision | Option A, "Approve @actsecurity": rename the M0 exception and grant to `@actsecurity/iam-simulate`, pin 0.1.214, and add two transitive-only exceptions for `@actsecurity/iam-policy` and `@actsecurity/iam-utils` |
| Evidence | gate provenance summary (decoded attestation payloads, with lockfile integrity cross-check; not published) |

Maintainer contact data from the npm metadata is deliberately not reproduced
here.

## 1. Identity

| Question | Finding |
| --- | --- |
| Which package did phase 4 review? | Repository `act-security-labs/iam-simulate` at `fc0fde4`, npm version 0.1.214 |
| What did M0 name? | `@cloud-copilot/iam-simulate`, taken from `npm view` without checking the version. This was an implementer error in M0 |
| Status of `@cloud-copilot/iam-simulate` | Frozen at 0.1.173. Its provenance points to `cloud-copilot/iam-simulate` at `4470c6f8fd7133df1bddcb4e675197c1b21bfd9d`, an ancestor of upstream tag `v0.1.173` (`35f783afe9bb74832018ef054fed14bb7a1dc82d`) |
| Status of `@actsecurity/iam-simulate` | Continues the same version line from 0.1.173 to 0.1.214. The `repository` field is `act-security-labs/iam-simulate` |
| Repository relation | `github.com/cloud-copilot/iam-simulate` answers with an HTTP 301 redirect to `act-security-labs/iam-simulate`, which is a repository transfer. Both names show the same history and HEAD. The same npm maintainer account publishes both scopes |
| Provenance of 0.1.214 | SLSA v1 provenance (npm attestation, signature verified by `npm audit signatures`). Built by `.github/workflows/release.yml` of `act-security-labs/iam-simulate` on `refs/heads/main`, at commit `d93dd079becb3d0698bd8151086407b443fc6211` |
| Correspondence with the reviewed tag | `v0.1.214` = `fc0fde4b65a7e5ce169b8a455160766253d26d46`, whose only parent is `d93dd079`. The diff between the two touches only `CHANGELOG.md`, `package.json` (the version) and `package-lock.json`. It is the release bump that semantic-release creates after the build |
| Tarball integrity | The lockfile `sha512` integrity of 0.1.214 equals the provenance subject digest (`41f4c8c1dee51f7c…`). The same holds for the three dependencies (summary file) |
| Install scripts | None declared in the four packages. The repository keeps `ignore-scripts=true` anyway |
| Known vulnerabilities | `npm audit` on the probe: 0 |

Conclusion: `@actsecurity/iam-simulate@0.1.214` is the evaluator reviewed in
phase 4, published under its current scope. It is not a substitute
evaluator.

**Limitation.** The correspondence between the published `dist/` and the
source rests on the signed SLSA provenance and the commit ancestry. The
upstream build was not reproduced locally to compare `dist/` byte for byte. A
reproducible-build check is recorded as an open point for the release
instance of ST09.

## 2. Dependencies and licences

Resolved by the probe install. The direct pin is exact (`save-exact`); the
lockfile fixes the transitive versions.

| Package | Version | Licence | Provenance commit (upstream `main`) | Notes |
| --- | --- | --- | --- | --- |
| `@actsecurity/iam-simulate` | 0.1.214 | AGPL-3.0-or-later | `d93dd079…` (iam-simulate) | evaluator |
| `@actsecurity/iam-policy` | 0.1.127 | AGPL-3.0-or-later | `ded5848b…` (iam-policy) | policy parser and validator |
| `@actsecurity/iam-utils` | 0.1.105 | AGPL-3.0-or-later | `31709331…` (iam-utils) | ships `UNICODE-LICENSE.txt` (Unicode License V3) for embedded Unicode data |
| `@actsecurity/iam-data` | 0.22.202612021 | MIT | `5586ed2d…` (iam-data) | AWS service, action and condition-key metadata. The dependency range is `>=0.22.202610281 <1.0.0`, so this data changes over time. The lockfile pins it, and it must be recorded with every conformance result |

M0's exception covered only one exact package and stated that transitive
dependencies get no exception. `iam-policy` and `iam-utils` were therefore
blocking. The exception was not widened automatically: the discrepancy was
reported to the owner, who chose option A.

## 3. Policy changes applied (option A)

- `tools/supply-chain/licence-policy.mjs`:
  - the exception is renamed to `@actsecurity/iam-simulate`, and its conditions
    now record the exact pin;
  - two new entries, `@actsecurity/iam-policy` and `@actsecurity/iam-utils`,
    each with one exact name and one exact licence. They have
    `modules: []` and `transitiveOf: '@actsecurity/iam-simulate'`;
  - `validateExceptions` accepts an empty `modules` list only for a
    transitive-only entry whose parent is another, direct exception. Such an
    entry must have no importing module;
  - the new `transitiveOnlyProblems` makes `check:licences` fail (exit 1)
    when a transitive-only package is required by anything other than its
    parent, including the root project.
- `tools/architecture/module-rules.mjs`: the grant to `adapters` and the
  `APPROVED_PACKAGES` entry now use the new name.
- The tests in `test/supply-chain/licence-policy.test.ts` and
  `test/architecture/boundaries.test.ts` were updated. Both old names stay
  blocking: `@cloud-copilot/iam-simulate` and `@cloud-copilot/iam-policy`.
- `docs/phase-08/m0/SUPPLY_CHAIN.md` and `MODULES.md` note the correction.

No other package, scope or licence was approved.

## 4. Installation mode

The evaluator is installed as an exact **devDependency** for the test-only
harness (`test/conformance/`). It is not a runtime dependency, so rule 3 of
the module grants still rejects an import from `src/` until a later
milestone adds the production adapter. This is the "test-only harness under
the existing package and adapter boundaries" that the milestone plan prefers.

## 5. iam-lens

Facts checked on 2026-12-07 with `npm view @actsecurity/iam-lens` (version
0.1.209, AGPL-3.0-or-later):

- iam-lens declares runtime dependencies on `@actsecurity/iam-simulate`
  (`^0.1.203`), `iam-policy`, `iam-utils`, `iam-data`, and `iam-collect`;
- it therefore resolves the same policy parser, the same service metadata
  and the same evaluator code.

The phase 4 static review (§2.1, the iam-lens column) describes it as a
wrapper over iam-simulate and iam-collect that fills unknown context with
placeholders in Strict mode.

Conclusion: iam-lens shares the evaluation logic and is **not an independent
oracle**. Agreement between the two says nothing about correctness. M2a
does not install it, and any later use stays diagnostic (a differential smoke
test only), as the roadmap states. The oracle for M2a is the AWS
documentation (see `CONFORMANCE_VECTORS.md`).
