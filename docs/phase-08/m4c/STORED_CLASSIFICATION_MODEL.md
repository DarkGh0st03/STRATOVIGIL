# Stored classifications (M4c)

A classification of a supplied request or of the requests of a supplied
history can be stored with everything it rests on, and used later only after
it was verified again. `classify --output run` and `classify-path`
store one, and `verify` checks it.

## The manifest

`stratovigil.classification-run/v0.2` (`src/domain/classification-run.ts`)
names by reference:

| Field | Content |
| --- | --- |
| `inputs` | for a request the snapshot, the request and the declared domains; for a history the snapshot, the stored history, the record of its verification with the build that made it, the requests and the written documents; for both the group evidence and its adapter output, or null |
| `profile`, `build` | the semantic profile, and the build that verified |
| `classification`, `verification`, `uncertainty` | the claim of the engine, the record of the verifier, and the report of what stays uncertain |
| `outcome` | the exposed outcome |
| `authorization` | always `not-established` |

Policy documents have no field of their own: the snapshot and the digests in
the claim bind them. A manifest has at most 64 KiB, an object it names at most
64 MiB.

## Storing

`publishRequestClassification` and `publishHistoryClassification`
(`src/application/classification-run.ts`) copy what is supplied, classify it,
verify the claim, and store the manifest last. An `UNKNOWN` outcome is stored
like any other. Nothing is stored when the inputs cannot be classified.

## Using

`requireClassification` (`src/application/classification-use.ts`) is the way to
use a stored classification. It does not reach the engine. The
consumer names its own inputs, profile and build.

1. Every object must be the referenced one, in canonical form.
2. A manifest about other inputs, another profile or another build is refused.
3. The claim is verified again over the stored inputs. For a history, the
   record of the history is required again first.
4. The verification record, the report and the outcome must be those obtained
   now.

A stored outcome is never believed. The answer keeps the status of the engine,
which is inside the claim, apart from the exposed outcome.

| Issue | Meaning |
| --- | --- |
| `invalid-request`, `limit`, `store` | the call, a bound or the store |
| `object` | an object is missing, is another one, or is not canonical |
| `malformed-manifest`, `manifest-version` | the manifest does not parse, or has a version this build does not read |
| `other-inputs`, `other-profile`, `other-build` | the manifest is about something else |
| `not-classified` | the inputs or the claim cannot be classified or verified |
| `not-reproduced` | the record, the report or the outcome is not the one obtained now |

## The negative corpus

`test/verification/mutation-corpus/` holds real claims with one corruption
each: omitted regions, wrong justifications of context, denials without
coverage, hidden truncation, digests of another state, and malformed claims.
Each entry names the check that has to notice it. See its README.

## Limits

- A digest shows integrity and context. It does not show who wrote an object.
- The build identity covers the verification and the pinned evaluator, not the
  machine it runs on. It does not cover the engine: a classification stays
  usable after a change of the engine alone, because only what the verifiers
  obtain now is exposed. The versions of the engine are in the claim.
- The corpus is a finite list. It does not show that every corruption is
  refused. A defect in code that engine and verifier share is outside it.
