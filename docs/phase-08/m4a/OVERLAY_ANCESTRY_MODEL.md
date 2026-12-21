# Overlay ancestry

Modules: `src/domain/overlay-ancestry.ts` (manifest contract),
`src/evidence/overlay-ancestry.ts` (manifest read and replay, no store and no
adapter), `src/application/overlay-ancestry.ts` (`verifyOverlayAncestry`,
`publishOverlayAncestry`, version `0.2.0`). Tests:
`test/evidence/overlay-ancestry.test.ts`,
`test/application/overlay-ancestry.test.ts`,
`test/application/overlay-ancestry-limits.test.ts`.

The verifier answers one question: is this overlay what a named, ordered
history of write sets gives, starting from the seed overlay of a verified
adapter output? It is generic. It interprets no slot, operation or permission.

## 1. Why the final overlay is not enough

A state overlay ([STATE_OVERLAY_MODEL.md](STATE_OVERLAY_MODEL.md)) records the
digest of its parent and the layers applied so far. Reading an overlay checks
that it is consistent with itself and with a given evidence state. It does not
resolve `parent`, and it cannot show that the layers were applied to the seed
of any verified evidence: anybody can write a well-formed overlay with any
layers and any parent, and compute its digest.

Ancestry verification applies the recorded write sets again and compares the
result.

## 2. Manifest

`stratovigil.overlay-ancestry/v0.1` is a canonical artefact of its own. The
overlay and write-set contracts have no new field.

| Field | Content |
| --- | --- |
| `seed.contract` | Adapter contract of the seed: `stratovigil.m1-overlay-adapter/v0.1` or `stratovigil.m1-group-overlay-adapter/v0.2`. Always stated, never inferred. |
| `seed.output` | Canonical reference of the adapter output |
| `seed.artifactDigest`, `seed.overlayDigest` | Identity of the output and of the seed overlay it holds |
| `seed.lineage` | v0.1: `ingest-run`, the run id and the document selection (or null when the recorded number determines it). v0.2: `group-evidence-manifest`, the canonical reference of that manifest. |
| `base` | State digest and observed digest of the evidence state |
| `steps[]` | In application order: canonical reference of the write set, digest of the overlay it applies to (`parent`), digest of the overlay it gives (`child`) |
| `final` | Digest and generation of the final overlay |

Each write set is a canonical artefact in the unchanged contract
`stratovigil.state-write-set/v0.1`, named by kind, SHA-256 and size.

**Identity.** The identity of a manifest is the SHA-256 of its RFC 8785 bytes.
It covers the whole history. The manifest holds no digest of itself: the
expected identity is what the caller supplies, from a channel it trusts.
Naming content by digest is neither authentication nor authorization. Two
histories that differ in one write set, their order or their seed have two
identities, and both can be valid.

The order of writes inside one write set is not normalized. The overlay sorts
them, so two documents that differ only in that order give the same overlay
and are still two write-set artefacts.

## 3. Verification

`verifyOverlayAncestry({ store, ancestry, finalOverlay, allowUnavailableDocuments? })`
stops at the first failure.

1. **Manifest.** Read by the anchor, checked against its hash and size, decoded
   within bounds, in a supported version, in canonical form. The number of
   steps must equal the final generation.
2. **Sizes.** Every artefact the manifest names is counted from its reference
   before the first of them is read (§5).
3. **Seed.** The adapter output is read, checked against its reference, its
   contract and its artefact digest, and passed to the lineage verifier of that
   contract: `verifyM1AdapterLineage` with the run id, or
   `verifyGroupAdapterLineage` with the group-evidence manifest. The evidence
   state and the seed overlay are those of the verified output. The caller
   cannot supply an overlay as seed. The seed must have generation 0, no parent
   and no layer, and match the digests the manifest claims.
4. **Final overlay, first look.** The supplied overlay (bytes or value) is
   validated against the verified evidence state, and must have the digest the
   manifest names.
5. **Replay.** For each step: the write set is read and checked against its
   reference and canonical form; the claimed parent must be the overlay
   reconstructed so far; the write set must name that overlay as its base;
   `applyWriteSet`, the one interpreter of write sets, applies it; the result
   must have the claimed child digest.
6. **Final overlay.** The canonical bytes of the supplied overlay must equal
   those of the reconstructed one.

Layers of the final overlay are never used to recreate a missing write set: a
missing write set is missing evidence.

With zero steps the final overlay must be the seed overlay. A shorter history
is a history of its own final overlay, and verifies nothing about a longer one.

## 4. Results

| Status | Meaning |
| --- | --- |
| `verified` | Every check passed |
| `inconsistent` | An artefact, a claim or a step disagrees with what was read or reconstructed |
| `insufficient-evidence` | An artefact is missing or unreadable, or documents of the seed were never retained and partial coverage was not requested |
| `unsupported` | Another version of the manifest, seed contract, seed output, write set or overlay |
| `bounds` | A bound of §5, or of a component, was reached |

A failure has one issue: a code, the index of the failing step (or null), a
message and, for `seed-lineage`, the code of the seed's own verifier. The
status of that verifier is kept as it is. The same store content and request
give the same result.

**Coverage.** Verification is complete by default. With
`allowUnavailableDocuments` the seed lineage may be partial. The result then
says `seedCoverage: 'partial'` and carries the seed lineage. Replay does not
improve it.

**What a verified result establishes, separately:**

- structural validity: manifest, write sets and overlays follow their contracts;
- reproduction: the write sets, in this order, give this overlay from this seed;
- evidence lineage below the seed: what the seed verifier reports, no more;
- document coverage: `seedCoverage`.

**What it does not establish:**

- authenticity: who produced the manifest, the evidence or a write set. The
  writer in a write set is a declared name;
- authority or execution: every write set is `hypothetical`. A verified history
  is a reproducible model of changes. It does not show that a change was
  authorized, possible or executed in any account;
- uniqueness: other valid histories exist, under other identities;
- derivation across builds: replay uses this build.

## 5. Bounds

Bounds are checked before the work they bound. Exceeding one gives `bounds`,
never a shorter history.

| Bound | Value | Source |
| --- | --- | --- |
| Steps | 1024 | `STATE_OVERLAY_LIMITS.maxGeneration` |
| Manifest | 4 MiB, depth 8 | this contract |
| Adapter output | 16 MiB (v0.1), 32 MiB (v0.2) | adapter contracts |
| One write set | 8 MiB; 256 writes | overlay contract |
| Writes over the history | 4096 | overlay contract, applied at each step |
| One overlay | 8 MiB canonical | overlay contract, applied at each step |
| Artefacts read here | steps + 2 | follows from the step bound |
| Bytes read here | 44.25 MiB: manifest, larger adapter output, write sets | counted from the references before the first read |
| Replay | 1 GiB, sum of the canonical sizes of the reconstructed overlays | bounded from above before the first step |

The write sets of a history the overlay contract allows fit in one overlay of
8 MiB, apart from the schema and base fields that a layer does not keep. The
read bound allows 256 bytes per step for them, so it excludes no such history.

**Replay cost.** Applying a write set canonicalizes and hashes the whole
overlay again, so the work of a replay grows with the sum of the sizes of its
overlays, and that sum grows with the square of the length of the history.
Before the first step the verifier computes an upper bound of the sum from
sizes alone: for each step, the seed overlay plus the write sets applied so
far. The estimate is conservative by construction. A layer is its write set
without the `schema` and `base` fields, which take 118 canonical bytes. The
overlay gains one comma per layer after the first, 62 bytes once when the
parent digest replaces `null`, and one byte for each new digit of the
generation. After step `i` the estimate exceeds the size of the overlay by
`117 i - 60 - d` bytes, where `d` is the number of digits of `i`.

The bound is on that sum and on nothing else. It is not a bound of processor
time, of memory or of all serialization work: every overlay is canonicalized
more than once, write sets are decoded, and the supplied final overlay is
validated apart. How long a replay takes depends on the machine.

This bound is **stricter than the overlay contract**, which allows 1024
overlays of 8 MiB (a sum of 8 GiB). 1 GiB admits a history of the maximum
generation whose overlays average 1 MiB, which includes the maximum number of
small writes over a small seed. A larger history is valid under the overlay
contract and is refused here explicitly, before any step.

**Separate budgets.** The seed lineage verifiers count their own reads against
their own bounds: 512 MiB for the ingest-run lineage, and the group read bound
for the group part ([M1_GROUP_ADAPTER_MODEL.md](M1_GROUP_ADAPTER_MODEL.md)).
There is no limit shared by the three. The work a store does inside `readRun`
before it returns stays outside all of them.

## 6. Publication

`publishOverlayAncestry` is separate from the verifier. It verifies the seed,
applies the write sets, and only then stores the adapter output, each write set
and the manifest. It takes canonical copies of the write sets before its first
wait, computes every reference itself, and refuses a store that answers with
another one. It returns the manifest reference and the final overlay. The final
overlay is not stored.

## 7. Scope

The verifier never writes, and changes no seed, state, manifest, write set or
overlay. The adapters, the lineage verifiers, `applyWriteSet` and every existing
contract are unchanged. There is no CLI command, and the engine and the
independent verifier do not use this module.

Distribution identity: the contract and the replay module are reachable through
the domain and evidence barrels and are therefore part of
`distributionSha256`. The application module is not reachable from the entry
modules that identity covers, like the two lineage modules.
