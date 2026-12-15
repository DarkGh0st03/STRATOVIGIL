# Licensing and supply chain

Requirements: SEC02, SEC10, NFR08, NFR13 (see
[traceability/public-requirements.json](../../../traceability/public-requirements.json)).
This document describes the controls as they exist in this repository; the
commands below reproduce every result it mentions.

## Project licence

- `LICENSE`: verbatim GNU AGPL version 3 text from
  https://www.gnu.org/licenses/agpl-3.0.txt (661 lines, SHA-256
  `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0`).
- Declaration `AGPL-3.0-or-later`: in `package.json` `license`, in `NOTICE`,
  and as an `SPDX-License-Identifier` header in every project-owned source
  file.
- `NOTICE` lists the third-party obligations that apply to the runtime
  dependencies.

## Dependency licence policy

Policy: `tools/supply-chain/licence-policy.mjs`. Check:
`npm run check:licences` (exit 1 on a blocking finding, exit 2 on a malformed
policy). Tests: `test/supply-chain/licence-policy.test.ts`. The check covers
every package in `package-lock.json`, direct and transitive, including
optional platform packages that are not installed on the current machine.

| Class | Allowed licences | Rationale |
| --- | --- | --- |
| Runtime (shipped) | 0BSD, Apache-2.0, BlueOak-1.0.0, BSD-2-Clause, BSD-3-Clause, CC0-1.0, ISC, MIT | permissive licences that can be distributed together with AGPL-3.0-or-later code |
| Development only (never shipped) | the above plus MPL-2.0 | file-level weak copyleft, used unmodified as a build tool |
| Approved exception | one exact package with one exact licence | see below |
| Anything else | blocking | a missing licence, an unknown or unparseable SPDX expression (including `WITH` exceptions), or strong copyleft in a dependency is reported and must be resolved or explicitly approved. The tool never waives a finding. |

The licence data comes from the lockfile metadata. Classifying a package does
not mean its licence was reviewed legally, and the policy makes no general
compatibility claim beyond the table above.

## Approved dependency exceptions

Copyleft is not allowed in dependencies in general. `APPROVED_LICENCE_EXCEPTIONS`
in `licence-policy.mjs` lists individual, owner-approved exceptions:

- An exception names **one exact npm package** (no wildcard, no scope-wide
  entry) and **one exact licence expression**, compared as a string with the
  lockfile value. It records the approval, the modules allowed to import the
  package and the conditions that remain open.
- It never covers a missing licence, a different licence, a different package
  (including other packages of the same scope), or the excepted package's own
  transitive dependencies. A runtime use of a development-only exception is
  blocking.
- `validateExceptions` rejects wildcards, duplicates, unparseable licences,
  licences that are already permitted, and entries without a decision,
  rationale or permitted module.
- The report (schema `stratovigil.licence-report/v0.2`) lists each exception
  and whether the lockfile uses it.

| Package | Licence | Modules | Conditions |
| --- | --- | --- | --- |
| `@actsecurity/iam-simulate` | AGPL-3.0-or-later | `adapters` | exactly 0.1.214; release-time verification |
| `@actsecurity/iam-policy` | AGPL-3.0-or-later | none (transitive-only, parent `@actsecurity/iam-simulate`) | version fixed by the lockfile; release-time verification |
| `@actsecurity/iam-utils` | AGPL-3.0-or-later | none (transitive-only, parent `@actsecurity/iam-simulate`) | version fixed by the lockfile; keep its bundled Unicode License V3 notice; release-time verification |

Transitive-only entries are never importable by any module:
`transitiveOnlyProblems` makes `check:licences` fail if anything other than
the declared parent requires them, including the root project. The evaluator
is granted only to `adapters` in the module rules
(`tools/architecture/module-rules.mjs`); a test requires the exception's
modules to match that grant. How the evaluator's identity and provenance were
established is recorded in
[IDENTITY_AND_LICENCE_GATE.md](../m2a/IDENTITY_AND_LICENCE_GATE.md).

## SBOM

`npm run --silent sbom > sbom.cdx.json` generates a CycloneDX SBOM from the
lockfile. CI generates it on every run and reports the component count; it is
not committed. Regenerate it whenever the lockfile changes.

## Vulnerabilities and registry signatures

- `npm audit --audit-level=high` (also `npm run check:audit`): a finding of
  high or critical severity blocks CI.
- `npm audit signatures`: verifies the registry signatures (and, where
  published, provenance attestations) of the installed packages.

Both commands query the npm registry; their result depends on the date they
are run.

## Install-time hardening

`.npmrc` sets `ignore-scripts=true` and CI runs `npm ci --ignore-scripts`, so
dependency lifecycle scripts never run. `npm ci` refuses to install when the
lockfile and `package.json` disagree. Exact versions are pinned in
`package.json`, and the lockfile records an integrity digest for every
package. `npm run check:toolchain` requires the exact Node.js version of
`.nvmrc` and the exact npm version of `package.json` `packageManager`.

## Secret scanning

Tool: gitleaks 8.30.1, run as a checksum-verified release binary. CI runs
`gitleaks git --redact` over the full history of this repository. Locally:

```sh
gitleaks git --redact .
gitleaks dir --redact .
```

`.gitleaksignore` holds no exception. A finding is never suppressed by a
path- or rule-wide exclusion; if a finding is a confirmed false positive, its
exact fingerprint may be added with a written justification after review.
Fixtures and test vectors are synthetic and use invented identifiers.
