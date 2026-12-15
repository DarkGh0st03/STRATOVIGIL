# MC4 verifier mutation corpus

Status in M3: **malformed-structure is REQUIRED** and populated; the other
five categories are NOT_RUN until M4c. The verifier seed (`src/verification/`)
and the M3 proof format (witness and direct-refutation certificates, path
results) exist. The corpus says nothing about the M4c categories yet.

## Purpose

MC4 (the independent-verification rule of the semantic engine) requires an
independent verifier. The roadmap (M3, M4c) requires a
versioned corpus of deliberately corrupted proof artefacts, run in the light CI
tier. For every entry the verifier must return `FAILED` or `INCONCLUSIVE`;
`VERIFIED` is never an acceptable expected verdict.

## Layout

- `manifest.json` (schema `stratovigil.mutation-corpus/v0.2`): the roadmap
  milestone order, the current milestone, the six categories with their
  activation milestone (`requiredFrom`) and status, the allowed expected
  verdicts, and `entries`.
- One artefact file per entry, inside this directory, referenced by the entry's
  `artefact` path. M3 paths are `malformed/<base>/<role>/<id>.json`: `base`
  is the T1 scenario whose real validate run the entry corrupts (`t1a`
  witness, `t1d` direct refutation) and `role` the artefact it replaces
  (`certificate` or `path-result`).
- `valid/`: the real valid artefacts the entries are derived from, as
  produced by `validate` on the frozen T1a and T1d fixtures (canonical bytes).
  `test/verification/derive-malformed.ts` derives every entry from them
  deterministically (`node test/verification/derive-malformed.ts`).

Each entry has `id`, `category`, `artefact`, `expectedVerdict` and
`description`. An entry is derived from a valid hand-built certificate by one
targeted corruption, so that the verdict can be traced to that corruption.

## Progressive activation (M0-R3)

| Category | Mandatory from (latest allowed) |
| --- | --- |
| malformed-structure | M3 (verifier seed) |
| omitted-region, wrong-context-justification, dc-without-coverage, hidden-truncation, state-digest-mismatch | M4c (verifier grows per proof type) |

- A category whose `requiredFrom` is after `currentMilestone` is **NOT_RUN**.
  It is shown in the manifest with that status, and no entry is required yet.
- Once the current milestone reaches `requiredFrom`, the status must be
  **REQUIRED** and the category must have at least one entry with an existing
  artefact; otherwise validation fails.
- Coverage cannot be weakened silently. The latest allowed `requiredFrom` per
  category and the milestone order are fixed in `test/verification/corpus-rules.ts`;
  a manifest may make a category mandatory earlier, never later. Categories
  cannot be dropped, and VERIFIED is never an allowed verdict.
- `currentMilestone` cannot stay before M3 once `src/verification/` contains
  source code.

Each milestone that advances the core path updates `currentMilestone` and the
statuses in the same change. Ceilings change only through a reviewed edit of
`corpus-rules.ts`.

## Checks

`npm run test:mutation-corpus` (also part of `npm test` and the CI workflow)
validates the manifest against these rules (`mutation-corpus.test.ts`) and
runs the corpus (`mutation-runner.test.ts`). The runner rebuilds real T1a and
T1d validate runs with the production worker, replaces one artefact with the
entry's bytes and re-forges every reference to it, so the corruption is the
only defect; the verifier must return the expected verdict with a failing
`structure:<role>` check. Controls: the committed valid artefacts equal a
fresh run's and VERIFY. The same runner reports a mismatch for every entry
when given a defective checker (accept-all, or a checker that falls back to
the engine's artefact when it cannot read one): the tests fail on a defective
checker.

The corpus must never contain independent holdout material or real cloud data.
