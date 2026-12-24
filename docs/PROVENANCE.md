# Provenance of this repository

The code of the product is developed in this repository. Part of the earlier
development took place in a separate, private repository and came here as new
commits with a history of their own. That earlier history, the review records
and the planning documents are not published.

## What this means for the documents

- Some of the technical documents under [docs/phase-08/](phase-08/) are
  published copies of earlier ones. In them, statements that cited unpublished
  records (review reports, run logs, planning documents, development commits)
  were shortened or marked "not published"; the technical content is unchanged.
- Results stated in those copies were obtained in the earlier history and
  are **not** evidence for this repository. The only public evidence is
  what [TRACEABILITY.md](TRACEABILITY.md) describes, and the public matrix
  starts with every requirement at `NOT_RUN`.
- Every result can be re-run here: the commands are listed in
  the repository [README](../README.md) and in the documents themselves.

## Labels used in code, tests and documents

Identifiers of the following kinds are kept because tests and documents use
them to name rules and cases. They are labels, not links to published records.

| Label | Meaning |
| --- | --- |
| `M0` … `M8` | Milestones of the project roadmap: M0 foundation, M1 evidence and ingestion, M2 evaluator, M3 one step and its verifier, M4 requests, histories and paths, M5 reports, M6 confined profile, M7 experiment and benchmark, M8 release. A label says where something was introduced, not that the milestone is complete. |
| `M2a`, `M2b`, `M4a` … `M4d`, `M7a` … `M7c` | Parts of a milestone. M4a evidence states and histories, M4b condition fragments, M4c classification of requests, M4d declared paths; M7a replay harness, M7b benchmark harness, M7c import from another tool, which is not here. |
| `M0-R1`, `M1-R1`, `M1-R1.1`, `M2b-R1`, `M3-R1`, `IAM-G-R1`, `M4A-S-R1`, `O-R1`, `R-1`, `R-2`, … | Review rounds: a correction made after review of the named milestone, with its regression tests. `O-R` and `R-` are rounds of the M3 final review and of the pre-M4 review. |
| `P1` … `P8` | Acceptance obligations of the evaluator integration (input decoding, policy grammar, request context, coverage and related properties), checked by the tests that cite them. |
| `MC1` … `MC8b` | Rules of the semantic engine: MC1 classification and deny/allow completeness, MC2–MC3 state and scope, MC4 independent verifier, MC5 supported fragment, MC6 policy slots and listing completeness, MC7 evidence relevance, MC8a exposed label and verification status, MC8b separate scoring. |
| `ST01` … `ST11`, `M-S1`, `M-S2` | Security test scenarios and threat-model items of the project. |
| `T1a` … `T1d` | Synthetic M3 fixtures (`test/fixtures/m3/`). |
| `G4-B` | The evaluator identity and conformance gate (M2a). |
| `FR`, `NFR`, `SEC`, `AC` identifiers | Requirements; the public subset is [traceability/public-requirements.json](../traceability/public-requirements.json). Identifiers are shared with the internal set and are therefore not consecutive. |

## Frozen data

The following files are frozen: tests pin their SHA-256 digests, so they are
published byte for byte, without edits. Some of their descriptive fields cite
documents that are not published (for example the reference labels of the M3
fixtures or the roadmap); those references are historical and have no public
target.

| File | SHA-256 |
| --- | --- |
| `test/conformance/vectors/iam-conformance-vectors.v0.1.json` | `2eebc9b3534ef0dc650c1f26064b664820dde8266a189e3ddae9b2b8c03cd810` |
| `test/conformance/vectors/generate_vectors.py` | `a2d23d59f1d7573b1c24f7fbd3d2571eb9a6837258bcc0d6c25c8bd4aba18f19` |
| `test/normative/vectors/normative-vectors.v0.2.json` | `d2b67b03d6a3df496540962b0c9471c4fcf37130992a7fd98ac3f870f7491323` |
| `test/normative/vectors/normative-vectors.v0.3.json` | `b6fe51f72990cc406033b655382dde2dfeab5a89843e907b811c2019b9d926a7` |
| `test/normative/expectations.v0.2.json` | `9c865a33ae3206d037ef68f5082682cd223dd72ea08ea4bd46db9fed41d5f88a` |
| `test/normative/expectations.v0.2.1.json` | `707022f0ad0961a9135ba2f576dbf5b1b23a5017f7d1368f4f402952b3a0a165` |
| `test/fixtures/m3/expected-outcomes.v0.1.json` | `5264dce3c91d7323534925d3ec899f474b4491daf4318a4ca633d34bd52b0150` |

A change to any of them needs a new version of the file, never an edit.
