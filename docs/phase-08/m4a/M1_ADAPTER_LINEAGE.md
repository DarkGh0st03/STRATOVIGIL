# Lineage of an M1 overlay adapter output

Module: `src/application/adapter-lineage.ts` (`verifyM1AdapterLineage`,
version `0.1.0`). Tests: `test/application/adapter-lineage.test.ts`.

## 1. Purpose

The M1 overlay adapter ([model](M1_OVERLAY_ADAPTER_MODEL.md)) checks an
output against the evidence it is given. It does not derive the semantic
configuration digest from the configuration, it inherits the dispositions of
documents whose bytes are not supplied, and its read checks cannot detect an
output changed consistently and re-sealed with a recomputed digest.

The lineage verifier binds an adapter output to the published ingest run
whose snapshot it translates. It derives the configuration digest from the
raw configuration of that run, takes every document byte the run retained,
and computes the output again. It adds no evidence semantics: no IAM effect,
transition, path or overlay ancestry.

## 2. Trust anchor and its limits

The anchor is the **run id** the caller supplies: the SHA-256 of the canonical
run manifest. The caller must obtain it from a channel it trusts. Nothing else
is trusted:

- **Store.** It is untrusted storage. The verifier bounds the manifest value
  the store returns before parsing it (section 8), checks that it is the
  manifest the run id names, and recomputes its semantic digest. It checks
  every object it reads, or lets the run integrity check read, against the
  reference that names it, whatever the store implementation checks. It never
  writes: the view of the store it uses refuses writes. The work a store does
  inside `readRun`, before it returns the manifest, is bounded by that store,
  not by the verifier (section 8).
- **Manifest.** It is not accepted for being internally consistent. The
  configuration digest is derived again (section 4). The transitive integrity
  check of the run (`checkRunIntegrity`, reused unchanged) re-derives the
  snapshot from the raw bundle and documents, and reproduces every retained
  document disposition from its bytes.
- **Output.** It is not accepted for its self-digest. It is computed again
  from the run material, and the canonical bytes are compared byte by byte
  (section 6).

What the anchor cannot give:
- **Authenticity.** Content addressing and re-derivation give integrity,
  consistency and reproducibility. They do not show who produced the material.
- **Freshness.** Nothing shows that the material is current.
- **Truth of the world.** Nothing shows that the material is true of any real
  account.

A run id read from the same untrusted place as the store binds nothing.

## 3. Request

| Field | Meaning |
| --- | --- |
| `store` | The artefact store holding the run; read only. |
| `runId` | The trust anchor (lower-case SHA-256). |
| `output` | The adapter output: its serialized bytes (`Uint8Array`) or an in-memory value. It is read and checked as the adapter module does (`validateM1AdapterOutput`), never modified. |
| `documentSelection` | Optional. The document files that were supplied to the adapter when the output was produced (section 5). |
| `allowUnavailableDocuments` | Optional, default `false`. Accept a run in which some named documents were never retained as bytes; the result then states partial coverage. |

## 4. Checks, in order

The first check that fails ends the verification with one issue.

1. **Request and output.** The run id is checked, and so is the selection: an
   array of distinct file names, within the bounds. The output is checked
   next: within the size bound, a supported contract, then the read checks of
   the adapter module.
2. **Run.** Before the manifest the store returns is parsed or canonicalized,
   its input and output counts are checked, then its shape by a bounded walk.
   Its canonical size is bounded and counted in the read budget. It must hash,
   in canonical form, to the run id. Its semantic digest is recomputed. It must be an ingest run with the
   component versions of this build. If the versions differ, the
   configuration digest cannot be derived and the artefacts cannot be
   reproduced, so the result is `unsupported`. The run must name exactly one
   `ingest-config` input, one `fixture-bundle` input and one `snapshot`
   output. The total material size, summed from the references, is checked
   before any object is read.
3. **Binding from references.** The output's `snapshotDigest` must be the
   digest of the run's snapshot. Its `bundleRaw` must be the run's bundle
   input: kind, digest and size.
4. **Configuration.** The raw configuration of the run is read, decoded
   within the configuration bounds and validated as an ingest configuration.
   Its semantic configuration digest is derived with the derivation used by
   ingestion (`semanticConfigDigest`). It must equal the digest the manifest
   records, the digest of the run's configuration object, and the digest the
   output records.
5. **Run integrity.** `checkRunIntegrity` runs over the checked view of the
   store.
6. **Snapshot binding.** The snapshot of the run is read. It must record the
   derived configuration digest. The output's bundle id, analysis time,
   normalizer version and number of named documents must agree with the
   snapshot, the configuration and this build.
7. **Document selection** (section 5).
8. **Reproduction** (section 6).
9. **Coverage.** Unless `allowUnavailableDocuments` is set, every named
   document must be available as bytes.

## 5. Documents

Every document the snapshot names is reported as:

| `verification` | Meaning |
| --- | --- |
| `reproduced` | Its raw bytes are an input of the run, read and checked against their reference, and its disposition (accepted with its canonical form, or rejected with its error code) was derived again from them. |
| `unavailable` | The run never retained its bytes (missing, refused, over a bound). Only the run's record of the disposition exists; nothing about its content is verified, and it is never reported as verified. |

`inSelection` says whether the document belongs to the selection with which
the output was reproduced (`documents.selection.files`). The top-level
`coverage` is `complete` only when every named document is `reproduced`.

**Coverage.** Complete coverage is the default. Partial coverage requires
`allowUnavailableDocuments`, and the result then carries `coverage:
'partial'` next to its status, with the unavailable documents counted and
listed. An `unavailable` document is never reported as `reproduced`. A
document the run retained, whose object is missing from the store, is not an
unavailable document. It is missing evidence (`insufficient-evidence`), even
when partial coverage is accepted. Bytes that differ from their reference are
an inconsistency (`inconsistent`), not missing evidence.

**Selection.** A v0.1 output records only how many documents were checked
(`input.documents.verified`), not which ones. The verifier never changes that
number. It determines the selection as follows:

- If the caller declares it (`documentSelection`), every declared file must be
  named by the snapshot. The count must equal the recorded number. Every
  declared file must have bytes in the run; otherwise the result is
  `insufficient-evidence`, because a document checked from bytes outside the
  run cannot be reproduced.
- Without a declaration, the selection is determined only when the number
  fixes it: zero, or every retained document when no document was left out
  for being over the retention bound. An over-bound document can be checked
  by the adapter from bytes supplied outside the run. Any other number gives
  `insufficient-evidence` (`selection-ambiguous`).

The result reports `selection.source` (`declared` or `determined`) and
`selection.binding: 'count-only'`: a v0.1 output binds the number of checked
documents, not their names. Two different selections of the same size can
give the same output bytes. A declared selection is therefore shown to
**reproduce** the output; it is **not** shown to be the selection used when
the output was produced, and `inSelection` is not an attested historical fact
for a declared selection. A determined selection is the only one the recorded
number allows under the adapter's rules.

## 6. Reproduction

The adapter runs again with the run's snapshot, bundle bytes, raw
configuration and the selected documents' bytes, all read and checked here.
The canonical bytes of the result must equal the canonical bytes of the
supplied output, compared byte by byte (equal length and equal bytes, not a
comparison of digests). An output changed in any way, even with a recomputed
artifact digest and tables that pass the read checks, is `inconsistent`
(`not-reproduced`).

## 7. Result

| Status | Meaning |
| --- | --- |
| `verified` | Every check passed. The value states the run (id and semantic digest), snapshot, bundle, raw configuration and derived digest, the output digest and size, the coverage (`complete` or `partial`), the recorded number of checked documents, the selection with its source and binding, and one entry per named document. |
| `inconsistent` | The request is malformed, or the output, the run or the store contradict each other or the derivations. |
| `insufficient-evidence` | Material needed for the claim is missing: the run, an object, document bytes, or a determinable selection. |
| `unsupported` | Another output contract, a run that is not an ingest run, or a run made with other component versions. |
| `bounds` | A bound was exceeded; nothing was truncated. |

Issue codes: `invalid-request`, `output-invalid`, `output-version`,
`run-unavailable`, `run-mismatch`, `run-kind`, `run-versions`, `run-roles`,
`object-unavailable`, `object-mismatch`, `config-invalid`, `config-digest`,
`run-integrity`, `snapshot-binding`, `bundle-binding`, `output-binding`,
`documents-named`, `selection-not-named`, `selection-count`,
`selection-unavailable`, `selection-ambiguous`, `documents-unavailable`,
`not-reproduced`, `limit`.

**What `verified` establishes.** The output is exactly what this build of the
adapter derives from the material of the run the id names, with the stated
documents supplied. That material is the raw configuration, the raw bundle,
the retained documents and the snapshot re-derived from them. The run's
configuration digest is the one derived from its raw configuration. Every
`reproduced` document has the disposition its bytes give.

**What it does not establish.** It does not establish authenticity, freshness
or real-world truth (section 2). It says nothing about an `unavailable`
document's content, and a `partial` result is not a verification of every
document. It does not identify which documents the original producer
supplied beyond the recorded number: a declared selection reproduces the
output but is not attested by it. It gives no lineage between
overlays (overlay ancestry). It makes no IAM, authorization or path claim.

## 8. Bounds

`M1_ADAPTER_LINEAGE_LIMITS` sets these bounds:

- run inputs: 10 003; run outputs: 8. Both are counted on the manifest value
  the store returns, before it is parsed;
- manifest shape: at most 200 000 values, nested at most 16 levels, strings
  and keys of at most 65 536 characters, JSON values only. A bounded walk
  checks these before the manifest is parsed or canonicalized; it stops at
  the first bound exceeded, so a cyclic value is rejected too;
- canonical manifest: 4 MiB, checked before it is hashed;
- declared selection: 10 000 files of at most 1024 characters each;
- serialized output: 16 MiB;
- material named directly by the run: 1 MiB + 16 MiB + 64 MiB + 64 MiB,
  summed from the references before any read;
- read budget: 512 MiB for the canonical manifest plus every object read
  through the verifier's checked view of the store, the run integrity check
  included, each counted before it is read.

**Limits that belong to the store.** The verifier receives the manifest from
`readRun` as a value the store has already read and decoded. The store
interface offers no way to read a manifest's bytes under a caller's bound.
The work a store does inside `readRun` is bounded by the store, not by the
verifier's budget: reading and decoding the manifest, and checking the
references it names. The file store reads at most 4 MiB, decodes within its
own limits, and verifies every referenced object. A store implementation
could therefore spend more before returning than the verifier's budget
allows. The verifier bounds everything it does with what the store returns.

Cumulative work is also bounded by `INTEGRITY_LIMITS` and by the adapter's own
bounds. The result is deeply frozen. Inputs, the store and the run are never
changed.

## 9. Compatibility

The API is additive, in a new module. Nothing changes in M1, in the evidence
state, overlay or adapter v0.1 contracts, in the CLI, in access-review, in the
evaluator or in the verifier. v0.1 outputs are read as they are, from bytes
or in memory. No dependency is added.

**Build identity.** The distribution digest (`distributionSha256`) covers the
compiled modules reachable from the `verify` and `inspect` commands and from
the build identity itself. Those commands do not import this module for one
candidate path, so that digest does not bind it. The build identity of stored
classifications has a scope of its own, and this module is in it
([STORED_CLASSIFICATION_MODEL.md](../m4c/STORED_CLASSIFICATION_MODEL.md)).
