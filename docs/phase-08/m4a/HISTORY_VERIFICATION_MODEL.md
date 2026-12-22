# Engine record and independent verification of transition histories (M4a)

This document describes how a checked transition history is recorded by the
engine, reconstructed by the independent verifier, and exposed. It builds on
the history checker ([TRANSITION_HISTORY_MODEL.md](TRANSITION_HISTORY_MODEL.md))
and the operation catalog
([OPERATIONAL_TRANSITION_MODEL.md](OPERATIONAL_TRANSITION_MODEL.md)). Nothing
here searches, orders, composes or executes steps.

Modules: `src/domain/transition-history-record.ts`,
`src/validation/transition-record.ts`, `src/verification/history-verifier.ts`,
`src/application/history-verification.ts`.

## The engine record

`recordTransitionHistory(history, context)` checks the supplied history and
returns a canonical record (`stratovigil.transition-history-record/v0.1`):

| Field | Content |
| --- | --- |
| `historyDigest` | RFC 8785 SHA-256 of the history; null when the history does not parse |
| `environmentDigest`, `m1StateDigest` | the environment and the evidence state the history was checked against |
| `versions` | catalog, operation interpreter and history checker versions |
| `conclusion` | `consistent` (steps, final principal and overlay, undischarged preconditions, `authority: hypothetical`), `constraint-violated` (the violation and the steps not checked), `unknown` (every reason and the steps not checked), or `refused` (the issue codes) |
| `recordDigest` | RFC 8785 SHA-256 of every other field |

## The verifier

`verifyTransitionHistoryRecord({ record, history, context })` imports no engine
code. It shares, as trusted code, the domain contracts, the canonicalization
and digest primitives, the operation catalog and the abstract transition
checker with its slot views; a defect there affects both sides and is bound by
the build identity. Everything else is written again on the verifier side: the
walk over the steps, the acting principal and session, the reading of every
operation claim (version, parameters and their domains, target identity, the
one documented effect against the identified effects, the slot in the
pre-state, the written value), the overlay chain, inherited source identities
and transitive tag keys, and the session-policy uncertainty.

| Check | Fails when |
| --- | --- |
| `record:structure` | the record does not parse (INCONCLUSIVE) |
| `record:digest` | the recomputed record digest differs |
| `evidence:validated` | the environment or the M1 adapter output was not validated by its module (INCONCLUSIVE) |
| `binding:environment`, `binding:evidence-state` | the record names another environment or evidence state |
| `binding:versions` | the record names versions the verifier does not reconstruct |
| `history:structure` | the history does not parse (INCONCLUSIVE) |
| `binding:history` | the recomputed history digest differs |
| `conclusion` | the reconstructed conclusion differs from the record in any field |

Status: FAILED when any check fails; otherwise INCONCLUSIVE when any check is
inconclusive; otherwise VERIFIED. `verifyTransitionHistoryRecordBytes` reads
both artifacts under the verifier's bounds first; bytes that do not decode or
exceed the bounds are INCONCLUSIVE.

## Exposure

`assessVerifiedHistory(history, context)` runs the engine and the verifier.
A history is exposed as `modelled` only when the record is `consistent` and
the verification is VERIFIED; every other combination is `not-established`,
with both statuses. A verification that fails or cannot be completed never
improves what is exposed, and a `modelled` history is still hypothetical.

## Verification

The negative tests were written before the verifier, against a stub that
returned INCONCLUSIVE: edited records (overlays, principals, preconditions,
steps, operations, requests, identifiers, digests, versions), omitted
uncertainty (an unknown or violated history recorded as consistent, a reason
dropped or changed), substituted histories (reordered, shortened, edited,
another principal), artifacts of another environment or evidence state, and
unvalidated or unreadable input. A property checks that the honest record of
any generated chain of role assumptions, with or without operations, is
VERIFIED whatever its outcome.

A mutation run before integration showed that the honest histories did not
yet cover every refusal code and uncertainty reason the verifier rebuilds
(another session of the principal, a step named twice, another environment,
an effect or parameters other than the documented ones, an unresolved initial
principal, an operation on a target that is not current or has no unique id),
nor a failure together with missing evidence. Those cases were added; a test
checks that the set of codes they produce is the expected one. No synthetic
target is `superseded` (no recreated identity in the shared test world): that
existence is covered only through the same rule as the others.

## Not done

Path construction and search, composition of several histories, group policy
applicability inside the record, a command-line surface, and consumption by
any classifier.
