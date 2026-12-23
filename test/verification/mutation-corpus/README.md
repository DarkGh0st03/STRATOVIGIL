# MC4 verifier mutation corpus

Status: **all six categories are REQUIRED** and populated. The current
milestone of the manifest is still M3: the five categories of M4c are mandatory
earlier than they have to be, which the rules allow, and this is no claim that
M4c is complete. There are two groups of entries: path certificates and path
results (M3), and classifications of supplied requests and histories (M4c).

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
- `classification/<base>/<id>.json`: real classifications with one corruption,
  derived in `test/verification/classification-corpus.ts` from
  `valid/classification-<base>.json`. The bases are ten requests (`allowed`,
  `denied`, `refused`, `depends`, `bounded`, and five that are unknown: `tagged`,
  `taggable`, `sourced`, `loose`, `excluded`), a recorded `history` that is denied, and
  `walk`, two role assumptions that are both allowed. To write the files again,
  run `classification-corpus.test.ts` with `STRATOVIGIL_WRITE_CORPUS=1` and
  review the change.

Each entry has `id`, `category`, `artefact`, `expectedVerdict` and
`description`; an entry for a classification also has `check`, the check of the
verifier that has to notice it. An entry is derived from a valid hand-built certificate by one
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
  a manifest may make a category mandatory earlier, never later, as this one
  does. Categories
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

`classification-corpus.test.ts` gives every classification entry to the
verifier with the true inputs. The verdict must be the expected one, the
outcome `UNKNOWN`, and the named check must not pass. Controls: the committed
valid claims equal a fresh run's and are VERIFIED, every committed entry equals
its derivation and differs from all others, and three defective checkers are
reported for every entry.

The corpus must never contain independent holdout material or real cloud data.
