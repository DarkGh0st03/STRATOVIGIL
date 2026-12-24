# Stored supplied histories (M4c)

A transition history is written by its supplier: a list of role assumptions and IAM operation claims over a synthetic environment. The engine checks it and records a conclusion; an independent verifier reconstructs that conclusion ([history verification](../m4a/HISTORY_VERIFICATION_MODEL.md)). This page describes how a history and its verification are stored, and when a stored verification may be used.

Nothing here builds, extends, reorders or searches histories, and nothing is executed. A verified history is a verified **structure**: it never says that a step or a request is authorized. The record states this in a field of its own (`authorization: not-established`).

## 1. Artifacts

Both are canonical JSON (RFC 8785) under strict contracts, stored by the SHA-256 of their bytes. Neither contains its own digest.

| Artifact | Contents |
| --- | --- |
| `stratovigil.supplied-history/v0.1` | reference of the history; its context; the semantic profile it is supplied for |
| `stratovigil.history-verification-record/v0.1` | references of the supplied history, the history and the engine record; the same context and profile; versions of the engine and of both verifiers; build identity; outcome of the engine; verification status; every check |

The context names everything the meaning of a history depends on:

| Component | Meaning |
| --- | --- |
| `derivation` | the derivation manifest of the environment; the anchor the rest is rebuilt from |
| `environmentDigest`, `stateDigest` | the environment and the evidence state below it |
| `adapterOutput` | the stored M1 adapter output that holds that state |
| `startOverlay` | the overlay the history starts from, with its generation |
| `finalOverlayDigest` | the last overlay of the verified overlay history |
| `assessmentDigest` | the freshness assessment, computed from the named policy, or null |
| `seedCoverage` | whether every document of the seed was retained |
| `initialIdentity` | the identity the history starts with |

## 2. Use

`src/application/supplied-history.ts`:

- `publishSuppliedHistory` rebuilds the context from the store, requires the history to be of it, and only then writes the history and its manifest;
- `openSuppliedHistory` reads the manifest, rebuilds the context and refuses any component that differs;
- `verifySuppliedHistory` runs the independent verifier on an engine record and stores the outcome, also when it is `FAILED` or `INCONCLUSIVE`;
- `requireVerifiedHistory` gives a consumer the history, or the reason why the record cannot be used.

The caller supplies references, a history and an engine record. It cannot supply a context.

A verification record is usable only when all of these hold:

1. it is of the supplied history, the semantic profile and the build the consumer names, and of the current verifier versions;
2. every component of its context is the one rebuilt from the store now;
3. its status is `VERIFIED`;
4. the verifier, run again on the stored engine record, gives exactly this record.

Because of the last point a stored status is never believed: a record rewritten to say `VERIFIED` is refused as `not-reproduced`.

A `VERIFIED` record may be of a history that is not `consistent` (`unknown`, `constraint-violated`, `refused`). It is returned as it is; the consumer must read the outcome.

## 3. Refusals

A refusal has a status and one code.

| Status | Codes |
| --- | --- |
| `inconsistent` | `invalid-request`, `malformed-*`, `*-mismatch`, `other-history`, `other-profile`, `stale-build`, `stale-version`, `not-verified`, `not-reproduced` |
| `insufficient-evidence` | `*-unavailable` |
| `unsupported` | `manifest-version`, `verification-version`, `seed-contract` |
| `bounds` | `limit` |

`context` keeps the status and the code of the derivation verifier; `store` is a write that failed.

## 4. Build identity

`historyBuildIdentity` (`src/application/build-info.ts`) covers the compiled import closure of this module. The engine is not in it: the engine record is an input to verify. The identity of the path pipeline has its own entry modules and does not depend on these.

## 5. Bounds

Manifest 64 KiB, verification record 256 KiB, history 8 MiB, engine record 4 MiB. Sizes are checked before reading.

## 6. Limits

- The digests show integrity and reproducibility, not who wrote an artifact, and not that the evidence is true.
- The semantic profile is named, not read: the structure of a history does not depend on it. It keeps a record from being reused by an analysis under another profile.
- Only overlay histories with an M1 adapter seed are supported; the history checker needs that output.
- The shared trusted code is that of the history verifier: a defect there affects both sides.
- Earlier artifacts (history records, derivation and ancestry manifests, run manifests) keep their schemas and bytes.
- No command takes a history alone. `classify-path` builds one from the declared
  path and stores it, and `verify` checks it again.
