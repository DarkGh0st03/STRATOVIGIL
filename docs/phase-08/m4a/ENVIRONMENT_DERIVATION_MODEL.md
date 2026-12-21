# Derivation of variable environments

A stored variable environment ([VARIABLE_ENVIRONMENT_MODEL.md](VARIABLE_ENVIRONMENT_MODEL.md))
is accepted only when replaying its log with the caller's support gives it.
The support is the caller's word: which evidence state, which overlays, which
freshness assessment. A recomputed digest gives a self-consistent environment
of another identity. This document describes the verification that ties an
environment to artifacts outside it.

## 1. Derivation manifest

`stratovigil.variable-environment-derivation/v0.1` is a canonical artifact of
its own. The environment, overlay, write-set, ancestry and freshness contracts
do not change.

| Field | Content |
| --- | --- |
| `environment` | Canonical reference of the stored environment, and the digest it records |
| `parent` | `null`, or the canonical reference, digest and number of steps of the environment it extends |
| `overlays.ancestry` | Canonical reference of an overlay ancestry manifest ([OVERLAY_ANCESTRY_MODEL.md](OVERLAY_ANCESTRY_MODEL.md)) |
| `overlays.finalOverlay` | Canonical reference of the final overlay of that history |
| `policy` | Canonical reference of a freshness policy ([STATE_FRESHNESS_MODEL.md](STATE_FRESHNESS_MODEL.md)), or `null` |

**Identity.** The SHA-256 of the RFC 8785 bytes of the manifest, supplied by
the caller as trust anchor. The manifest holds no digest of itself. Naming
content by digest is neither authentication nor authorization.

## 2. Verification

`verifyEnvironmentDerivation({ store, derivation, allowUnavailableDocuments? })`
reads only, through the artifact store, and stops at the first failure.

1. **Manifest.** Read by its anchor, checked against hash and size, decoded
   within bounds, in a supported version and in canonical form. The sizes of
   the environments and the policy are checked before any of them is read.
2. **Overlay history.** The final overlay is read and passed, with the ancestry
   manifest, to `verifyOverlayAncestry`, whose status is kept. Every overlay of
   the history is then rebuilt from the stored seed output and write sets with
   the same replay function. The evidence state is the one of the verified
   seed. The caller supplies no overlay and no state.
3. **Assessment.** When a policy is named, the assessment is computed by
   `assessStateFreshness` from the verified state and the stored policy. An
   assessment is never read from the store or the caller.
4. **Environment.** Read, replayed by `readVariableEnvironment` with that
   support, and required in canonical form with the digest the manifest names.
   The root overlay and the overlay of every request must be the overlay of
   that generation of the verified history: same digest, same parent. The
   interpreter checks only that each request's overlay is the current one or a
   direct child of it; this check ties it to the history.
5. **Parent.** When named, the parent is read and replayed the same way, must
   have the digest and step count the manifest names, the same root as the
   environment, and its steps must be the first steps of the environment.
6. **Unresolved information.** `summarizeVariableEnvironment` counts what the
   environment leaves open (§4).

## 3. Results

| Status | Meaning |
| --- | --- |
| `verified` | Every check passed |
| `inconsistent` | An artifact, a claim or a replay disagrees with what was read or rebuilt |
| `insufficient-evidence` | An artifact is missing or unreadable, or the environment needs support (an assessment) the manifest does not provide |
| `unsupported` | Another version of the manifest, the environment, the policy, or a component of the overlay history |
| `bounds` | A bound was reached |

A failure has one issue: a code, a message and, when a component failed, that
component's own code (`componentCode`), whose status is kept.

A verified result reports four statements, kept apart:

| Statement | Value | Meaning |
| --- | --- | --- |
| `structure` | `valid` | Every artifact follows its contract |
| `derivation` | `reproduced` | Replaying the log with the verified support gives the stored environment |
| `lineage` | `verified` | Overlays of a verified ancestry, state of its verified seed, assessment computed from the named policy, parent as a prefix |
| `semantics` | `not-established` | Always. Whether declarations, assumptions, sharing rules, correspondences and evolution orders are justified outside is not established here |

It also reports the seed coverage of the overlay history, the parent, the
assessment and policy digests, and `authority: 'hypothetical'`.

**Siblings.** Two environments that extend one parent are verified apart, each
with its own manifest. A parent is read, never changed.

## 4. Unresolved information

`summarizeVariableEnvironment(env, support)` counts, without resolving:

- variables by the class they are read in (a declaration without a
  justification reads as U), and declarations without a justification;
- choice variables in force with no choice;
- instances of environmental variables with no condition;
- evolution orders that are undetermined;
- entity domains whose coverage is not structurally supported;
- the subjects that read `unknown` at the last request, by reason.

Its cost is bounded by the variables times the requests.

## 5. Bounds

The bounds of the components apply. Added: the manifest is at most 64 KiB;
the environment and parent, the contract bound of an environment; the policy,
the bound of the freshness contract. Together these bound the bytes read
besides the overlay history, whose own bounds are those of the ancestry
verifier. The overlay history is read twice, once by the ancestry verifier and once to rebuild its overlays.

## 6. Scope

The verifier never writes. There is no publication function and no CLI
command; the engine and the independent verifier do not use this module. No
transition, effect, action sequence or path is derived. The overlay ancestry
verifier, the environment interpreter (apart from the new counting function)
and every existing contract are unchanged.

Distribution identity: the contract and the counting function are reachable
through the domain and evidence barrels and are therefore part of
`distributionSha256`. The application module is not reachable from the entry
modules that identity covers, like the overlay ancestry module.
