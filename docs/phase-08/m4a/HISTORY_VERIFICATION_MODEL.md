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
checker with its slot views, and it relies on the validation of the
environment and of the M1 adapter output by their own modules (the
derivation of the environment is not rebuilt; only its digest is compared). A
defect in that shared code affects both sides in the same way and is not
caught by the verifier: it is bound by the build identity and, for the
catalog, by the catalog version in the record. Everything else is written again on the verifier side: the
walk over the steps, the acting principal and session, the reading of every
operation claim (version, parameters and their domains, target identity, the
one documented effect against the identified effects, the slot in the
pre-state, the written value), the overlay chain, inherited source identities
and transitive tag keys, the session-policy uncertainty, and (from verifier
0.2.0) the binding of the evidence state and the starting overlay to the
environment.

| Check | Fails when |
| --- | --- |
| `record:structure` | the record does not parse (INCONCLUSIVE) |
| `record:digest` | the recomputed record digest differs |
| `evidence:validated` | the environment, its support (from 0.3.0) or the M1 adapter output was not validated by its module (INCONCLUSIVE) |
| `binding:environment`, `binding:evidence-state` | the record names another environment or evidence state |
| `binding:versions` | the record names versions the verifier does not reconstruct; INCONCLUSIVE when it names the earlier engine (history checker 0.1.0), which the verifier no longer reconstructs |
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
checks that the set of codes they produce is the expected one. The shared
test world has a role recreated under the same name: an operation on, or an
assumption of, its superseded incarnation is unknown on both sides, the
current incarnation binds, and a record that treats the superseded one as
current FAILS.

## Starting point (checker and verifier 0.2.0)

An audit of what the verifier shares with the engine found that both
checked the evidence state of the M1 adapter output and the starting overlay
of a history only through its operations. A history of role assumptions
alone could start at an overlay the environment does not name, which became
the final overlay of a `consistent` conclusion, or read its identities from
the M1 output of another evidence state; the record of either was VERIFIED.
The rule was missing on both sides, so this was a gap of the specification,
not of shared code.

From history checker 0.2.0 and verifier 0.2.0 both sides refuse such a
history (`pre-mismatch`); the verifier rebuilds the rule on its own. The
tests were written against the verifier first: the honest refusal is
VERIFIED, a record that keeps the earlier conclusion FAILS, a history may
start at any overlay the environment names, and a record of the earlier
engine is INCONCLUSIVE rather than FAILED. Records made by the earlier engine
keep their meaning under the versions they name; they are not rebuilt.

## Unvalidated evidence (checker and verifier 0.3.0)

Until 0.2.0 the engine noticed an M1 adapter output, evidence state, overlay
or freshness assessment that its module had not validated, or an overlay that
was missing, only when an operation read it. A history of role assumptions
alone was `consistent`, while the verifier was INCONCLUSIVE for an
unvalidated M1 output and VERIFIED for unvalidated or missing support.

From 0.3.0 the engine refuses all of it before any step
(`unvalidated-support`), and the verifier is INCONCLUSIVE. Over validated
evidence the conclusions did not change.

## Expired evidence (interpreter 0.2.0, verifier 0.4.0)

Until interpreter 0.1.0 the prior content of a slot was read without its
freshness, on both sides. With expired evidence a slot still counted as
present, and `prior-state-undocumented` was missing from the preconditions
nobody discharged. An observation now counts only while the assessment calls
it fresh; without an assessment the prior content is `unknown`. A write of an
earlier step has no observation time and counts as before.

Records that name interpreter 0.1.0 are INCONCLUSIVE, whichever checker they
name: make them again.

A consumer that needs a verified history must ask for one.
`partitionVerifiedPostState` (`src/application/verified-post-state.ts`) takes
the record together with the history, runs the verifier, and gives a result
only for a `consistent` record that is VERIFIED; the result is bound to the
digest of that record.

## Not done

Path construction and search, composition of several histories, group policy
applicability inside the record, a command-line surface, and consumption by
any classifier.

## A history that begins in a session (checker 0.4.0, verifier 0.5.0)

The history can begin in a declared session of a role
([TRANSITION_HISTORY_MODEL.md](TRANSITION_HISTORY_MODEL.md), section 2.1).
The verifier starts from the declaration, not from the record: a record that
leaves out the source identity, the tag keys or the policy of that session is
FAILED, as is one in which the role acts without a session. A record of an
earlier checker is INCONCLUSIVE.

## The launch of an instance (checker 0.5.0, verifier 0.6.0)

A step can launch an instance with a role
([TRANSITION_HISTORY_MODEL.md](TRANSITION_HISTORY_MODEL.md), section 2.2). The
verifier derives who acts after it from the step. A record that gives the
session of the instance a source identity, a tag key or a session policy of the
caller is FAILED. A record of checker 0.4.0 is INCONCLUSIVE.

## The reading of an object (checker 0.6.0, verifier 0.7.0)

A step can read an object of Amazon S3 (section 2.3 of the same page). The
verifier finds the caller unchanged after it, and the authorization and the
success of the call still open. A record of checker 0.5.0 is INCONCLUSIVE.
