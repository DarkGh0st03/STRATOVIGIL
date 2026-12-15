# Evidence state model v0.1 (M4a state foundation)

Status: first bounded increment of M4a (the M4a state foundation), including the review corrections M4A-S-R1 and M4A-S-R2 (rules 10 and 11, section 7). It is not M4a as a whole.

## 1. Purpose and scope

A generic, immutable record of what was observed about abstract keys, with explicit provenance, for defensive offline review. The state is infrastructure only:
- no authorization semantics, IAM operation, transition effect, path, partition, proof or certificate;
- no engine, verifier, resolver or CLI reads it;
- inputs in this increment are generic synthetic records.

| Artefact | Schema id | Defined in |
| --- | --- | --- |
| Seed (input) | `stratovigil.evidence-state-seed/v0.1` | `src/domain/evidence-state.ts` |
| Update (input) | `stratovigil.evidence-state-update/v0.1` | same |
| Evidence state (output, stored) | `stratovigil.evidence-state/v0.1` | same |

Contract version `0.1.1` (`EVIDENCE_STATE_CONTRACT_VERSION`, bound into every state body); rules version `0.2.0` (`EVIDENCE_STATE_VERSION`, `src/evidence/state.ts`). Major 0: a reader accepts only the identical minor of a schema id (foundation schema-id rule), and the body binds the exact contract version, so a state is read only by the contract that wrote it.

| Version | Change |
| --- | --- |
| contract 0.1.0, rules 0.1.0 | first increment (pre-publication) |
| contract 0.1.1 | M4A-S-R1: strings and numbers restricted to what the foundation canonicalizes and decodes (rule 10); issue code `unvalidated-state`. Document structure and schema ids unchanged. Every state that 0.1.1 rejects was one that 0.1.0 could not construct (lone surrogate: exception) or could not read back (noncharacter, string over 1024 UTF-16 code units) or read back changed (negative zero as 0) |
| rules 0.2.0 | M4A-S-R2: validated boundary (rule 11); `serializeEvidenceState` returns a result; `validateEvidenceState` and `isValidatedEvidenceState` added |

## 2. Compatibility assessment

| Existing component | Use |
| --- | --- |
| `foundation` JCS (RFC 8785) and SHA-256 | canonical bytes and digests, unchanged |
| `foundation` bounded JSON decoder | read bounds before any schema check (size, depth, strings, members, elements, nodes, duplicate members) |
| `foundation` schema-id and envelope rules | schema ids and the envelope check |
| `domain` `LocalId`, `Sha256Hex`, `TimeOrUnknown` | identifiers, digests, observation times |
| `domain` `RawRef`, `CanonicalRef` | references of the original evidence bytes, unchanged |
| module boundaries | contracts in `domain` (pure, zod), operations in `evidence` (pure, no zod import). No new module, rule, package or dependency |

The new contracts do not change any existing schema. `PathState` (M3) and the evidence state do not accept each other's documents. M1 snapshot, M2b evaluation, M3 path and IAM group contracts are untouched.

**Build identity (expected change).** The `domain` and `evidence` barrels now export the new files. They are in the verification closure (R4, pre-M4 R-3), so `distributionSha256` changes and VerificationRecords of earlier builds are PENDING (by design). The verifier does not call the new code.

## 3. Contracts

**Key.** `{ subjectKind, subject, attribute }`. `subjectKind` and `attribute` are `LocalId`; `subject` is 1–256 printable ASCII characters. A key is opaque: nothing interprets it.

**Observed record.** `{ recordId, key, observation, provenance }`.
- `observation` is one of:
  - `present` with a bounded JSON scalar (string ≤ 1024, finite number, boolean, null);
  - `absent`: the source reported that the value does not exist;
  - `unavailable` with a reason: the source could not obtain the value.
- `provenance` is `{ sourceId, observedAt (timestamp or "unknown"), evidence (RawRef or CanonicalRef) }`. `evidence` names the original evidence bytes.

**Review annotation.** `{ annotationId, authority: "hypothetical", key, proposition (present or absent), author, rationale, basis }`. `basis` lists observed record ids; it cannot cite an annotation.

**Scope.** `{ scopeId, subjectKinds, sources, reviewers }`. Every subject kind, source and reviewer that the state references must be declared here. A reviewer cannot also be a source.

**State.** The body is `{ schema, contractVersion, scope, parent, generation, records, annotations }`. The state adds derived content:
- `conflicts`;
- `observedDigest`, over the schema, scope and records;
- `stateDigest`, over the body, which is also the identity of the state.

A seed state has `parent: null` and generation 0. A derived state has the digest of its parent and generation + 1.

## 4. Rules

1. **Canonical order.** Records are sorted by id, annotations by id, and scope lists and each basis are sorted and unique. Output bytes are RFC 8785 canonical. State, digests and bytes depend only on content, never on input order.
2. **Immutability.** Every returned state and view is deeply frozen. Input is validated into new objects, so changing the input afterwards has no effect.
3. **Append-only.** An update adds records and annotations and may withdraw annotations. It cannot remove, replace or re-add an observed record: `record-exists`, or `unknown-annotation` for a record id in a withdrawal. Every parent record is kept byte for byte, with its evidence reference.
4. **Atomic update.** The update must name the current state digest as `base` (`base-mismatch` otherwise). If any issue is found, the whole update is rejected, every issue is listed, and nothing is derived. The input state is never changed.
5. **Isolation.** Copies derived from one parent are independent. None of them changes the parent or a sibling.
6. **Scope and references.** The following are rejected, never ignored:
   - an undeclared source, reviewer or subject kind (`out-of-scope-*`);
   - a reviewer that is also a source (`scope-overlap`);
   - a basis that is not an observed record of the state (`unknown-basis`);
   - a duplicate id (`duplicate-id`).

   Record and annotation ids share one namespace.
7. **Missing and conflicting data.**
   - A key with two or more different present/absent observations is a conflict. Every disagreeing value is kept with its records, and a conflict is never resolved: later records cannot remove it.
   - `unavailable` is missing data, never a contradiction.
   - A key with no record is `unknown` (`no-observation`), never absent. A key with only `unavailable` records is `unknown` (`unavailable`).
8. **Hypotheses.** Annotations never contribute to a view's status, value, record lists, to conflicts or to `observedDigest`. A view lists them apart as `hypotheses` with authority `hypothetical`. Adding or withdrawing one changes `stateDigest` only.
9. **Checked read.** `readEvidenceState` applies the read bounds, then the schema, then every invariant of rules 1, 3 and 6. It recomputes the derived content. A stored value that disagrees is rejected with `integrity-mismatch`: a record, the order, the conflicts, a digest, or the parent and generation pairing.
10. **JSON text and numbers (M4A-S-R1).** A string of a state (present value, unavailable reason, rationale) is accepted iff the foundation can both canonicalize it (RFC 8785: no lone surrogate) and decode it again (bounded decoder, I-JSON: no lone surrogate, no noncharacter). Its length bound counts UTF-16 code units, the unit of the bounded decoder (zod 4.6.7 `max` counts code points, so it is not used for these strings). A number is finite and not negative zero, which the canonical form would turn into 0. Any other value is a located `malformed` (or `bounds`) issue at construction, update and validation, never an exception, and is never normalized: canonically equivalent spellings (NFC, NFD) stay different values. If the foundation still refused to canonicalize a value, the operation would return a `malformed` issue instead of throwing; the schemas make that path unreachable.
11. **Validated boundary (M4A-S-R2).** `applyStateUpdate`, `viewKey` and `serializeEvidenceState` accept only a state validated by this module: one returned by `createEvidenceState`, `applyStateUpdate`, `readEvidenceState` or `validateEvidenceState`. The module records these states by object identity in a private registry (`WeakSet`, constant-time check, no copy). Any other object is refused with `unvalidated-state`: a deserialized or cloned copy, a spread, a proxy, or a forged or hand-built object. A TypeScript type is not evidence of validation. `validateEvidenceState(value)` applies to an in-memory value the checks of rule 9 after the schema. It returns the value itself if already validated, or a new validated state; the value is never changed or frozen. Validated states are deeply frozen, so they cannot change after the check. `isValidatedEvidenceState` reports membership. The registry belongs to one module instance: a state validated by another copy of the module must be validated again.

## 5. Bounds

`EVIDENCE_STATE_LIMITS`; exceeding a bound is an explicit issue (`bounds`), never a truncated state.

| Bound | Value |
| --- | --- |
| records / annotations per state | 4096 / 1024 |
| records / annotations / withdrawals per update | 1024 / 256 / 256 |
| sources / reviewers / subject kinds | 256 / 64 / 64 |
| basis per annotation | 64 |
| generation | 1024 |
| subject / text | 256 / 1024 characters |
| issues per result | 64 (the last says that more exist) |
| records listed per view | 256 (`truncated: true` beyond) |
| canonical state size, decoded input size | 8 MiB |
| decoded depth | 16 |

## 6. Tests

| File | What it covers |
| --- | --- |
| `test/evidence/evidence-state.test.ts` | Contracts: schema ids, envelope check, digests equal to the foundation canonical digests, mutual rejection with `PathState`, RawRef/CanonicalRef kept. Seed: order, derived content, deep freezing. Immutability of original evidence: input changed after construction, parent records byte for byte, no replace/re-add/withdraw of records. Isolation: sibling copies and later updates. Determinism. Malformed input (13 cases). Out-of-scope and dangling references (10 cases, every issue located). Atomic updates: stale base, one invalid element, annotation ids, bounded generation. Missing and conflicting data. Hypotheses without authority. Bounds, including the issue list, the view and the serialized size. Serialization: round trip, 6 integrity tampers, scope re-check, decode errors and oversized input. |
| `test/evidence/evidence-state-properties.test.ts` | fast-check: order independence; every record exactly once in the view of its key; conflict iff disagreement; hypotheses never change observed content or digest; isolation of two updates of one parent; atomicity with an invalid element at any position; checked round trip and tamper rejection. |
| `test/evidence/evidence-state-corrections.test.ts` | M4A-S-R1: invalid Unicode (lone surrogates, reversed pairs, noncharacters) and negative zero as located issues without exception, also in updates (parent unchanged); valid Unicode kept exactly (astral, controls, NFC/NFD distinct); bound in UTF-16 code units; fast-check agreement of construction with the foundation canonicalizer and decoder, and exact round trip of every finite number. M4A-S-R2: copies, spreads, clones, proxies and forged states refused by update, view and serialization; validation of in-memory values (identity for validated states, new frozen state otherwise, input unchanged, tampered derived content rejected); preservation of evidence references through validation, update and read; documented limits (ancestry, authentication). |
| existing suites | M1, M2a, M2b, M3 and IAM group regressions run unchanged; results are compared in the evidence record. |

## 7. Limitations and open items

- Infrastructure only. No PolicySlot overlay, write sets, `A→state`, scope rules for variables, transition laws or MC6 slot semantics (roadmap M4a activities beyond this increment). These remain open, and M4a is incomplete.
- No freshness rule. `observedAt` is recorded but not interpreted: the state does not decide that an observation is current.
- Synthetic offline records only. No adapter maps M1 snapshots or group evidence into states; such a mapping needs its own review.
- Keys are opaque. Two keys that denote the same real entity under different spellings are different keys. No identity resolution is done here.
- Integrity is not authentication: a digest identifies content, not its source.
- **Validation establishes internal consistency only** (rules 9 and 11). Every invariant holds and the derived content matches the body. Validation does not establish ancestry: `parent` is a digest that is not resolved against any stored state, so a consistent state may name a parent that never existed, and a generation number is not a proof of a history. It does not authenticate the original evidence: `provenance.sourceId` is a declared label and `provenance.evidence` is the digest and size of bytes that are not read or verified here. Both are tested as documented limits (`evidence-state-corrections.test.ts`). A lineage verification system is out of scope.
