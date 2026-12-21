# State overlay model v0.1 (M4a, second increment)

Status: second bounded increment of M4a, for review. It is not M4a as a whole: section 7 lists what remains open.

## 1. Purpose and scope

A hypothetical, immutable state laid over one validated evidence state ([EVIDENCE_STATE_MODEL.md](EVIDENCE_STATE_MODEL.md)) without changing it.

- **Slots.** An overlay gives generic slots two kinds of content:
  - an observed content, read from the base evidence state;
  - a modelled content, written by ordered write sets.
- **Infrastructure only:**
  - no authorization semantics, operation, transition effect, path, partition, proof or certificate;
  - no engine, verifier, resolver or CLI reads it;
  - inputs are generic synthetic records.

| Artefact | Schema id | Defined in |
| --- | --- | --- |
| Overlay seed (input) | `stratovigil.state-overlay-seed/v0.1` | `src/domain/state-overlay.ts` |
| Write set (input) | `stratovigil.state-write-set/v0.1` | same |
| State overlay (output, stored) | `stratovigil.state-overlay/v0.1` | same |

Versions:

- **Contract** `0.1.0` (`STATE_OVERLAY_CONTRACT_VERSION`), bound into every overlay body.
- **Rules** `0.1.0` (`STATE_OVERLAY_VERSION`, `src/evidence/overlay.ts`).
- The evidence-state contract and rules are unchanged.

## 2. Reuse of the accepted foundation

| Existing component | Use |
| --- | --- |
| Evidence state (`state.ts`) | The base. It is checked by identity (`isValidatedEvidenceState`) and never changed. The observed content of a bound slot is `viewKey` of its key, so conflicts, unavailable data and unknown keys keep the evidence-state meaning. |
| `StateKey`, `StateScalar`, `Proposition`, text rules | Owners, bound keys, modelled values and rationales. The JSON-text and number rules of the evidence state therefore apply. |
| Foundation | JCS (RFC 8785), SHA-256, bounded decoder and the schema-id rule, all unchanged. |
| Snapshot vocabulary | Slot keys `{ by: "name" }` and `{ by: "singleton" }`, slot statuses `present`, `known-absent` and `unknown`. |
| Module boundaries | Contracts in `domain`, operations in `evidence`. No new module, rule, package or dependency. |

The overlay does not read M1 snapshots. The snapshot `PolicySlot` and `ListingCoverage` stay the observed slot model of M1; mapping them into an overlay is not part of this increment (section 7).

**Build identity (expected change).** The `domain` and `evidence` barrels export the new files, which are in the verification closure. The distribution digest changes, and verification records of earlier builds become `PENDING`, by design. The verifier does not call the new code.

## 3. Contracts

**Slot.** `{ subjectKind, subject, slotClass, slotKey }`.
- The owner is `(subjectKind, subject)`, as in an evidence-state key.
- `slotKey` is `{ by: "name", name }` or `{ by: "singleton" }`.
- A slot is opaque: nothing interprets it.

**Scope.** `{ overlayId, slotClasses, writers }`.
- Each slot class has a subject kind, which must be declared in the base scope, and a cardinality, `singleton` or `multi`.
- Writers are the only authors of modelled content. They cannot be sources of the base.

**Binding.** `{ slot, key }`: the observed content of `slot` is the base view of `key`.
- The key has the same owner as the slot.
- A slot and a key are bound at most once.

**Listing declaration.** `{ owner, slotClass, completeness, basis }`.
- It applies to a multi class only.
- `complete` cites at least one observed record of the base about the same owner. Records must be present or absent, never `unavailable`.
- The overlay checks the citation, not the meaning of the records.
- An owner and class without a declaration is incomplete.

**Write set.** `{ schema, base, writeSetId, writer, authority: "hypothetical", rationale, writes }`.
- Each write is either:
  - `put` with a slot and a bounded JSON scalar;
  - `remove` with a slot.
- `base` is the digest of the overlay the write set was prepared against.

**Overlay.** The body is `{ schema, contractVersion, base, scope, bindings, listings, parent, generation, layers }`.
- `base` holds the `stateDigest` and `observedDigest` of the evidence state.
- `layers` are the applied write sets, in application order.
- `overlayDigest`, the digest of the body, is derived and is the identity of the overlay.
- A seed overlay has `parent: null`, generation 0 and no layer. A derived overlay has the digest of its parent and one more layer.

## 4. Rules

1. **Base preserved.** An overlay names its base by digest and never changes it, its records or its observed digest. Every view and read needs the base itself: a validated evidence state with the same digest (`unvalidated-base` or `base-mismatch` otherwise).
2. **Canonical order.** The following are sorted, and duplicates are `duplicate-id`:
   - slot classes, writers, bindings, listings and each basis;
   - the writes inside a write set.

   The order of write sets is content. Overlay, digest and bytes depend only on the content.
3. **Immutability.** Every returned overlay, view and listing is deeply frozen. Input is validated into new objects, so changing the input afterwards has no effect.
4. **Atomic write set.** A write set is applied entirely or not at all. Every issue found is listed (bounded), and the input overlay is never changed. It is rejected when any of the following holds:
   - it names another overlay as base (`base-mismatch`). A write set prepared on one branch therefore cannot be applied to another;
   - it reuses a write-set id (`write-set-exists`);
   - its writer is undeclared (`out-of-scope-writer`);
   - it writes a slot twice (`conflicting-write`);
   - it names an undeclared class or a subject kind of another class (`out-of-scope-*`);
   - it breaks the cardinality of a class (`singleton-violation`);
   - it goes beyond a bound (`bounds`, `generation-limit`).
5. **Isolation.** Overlays derived from one parent are independent. None of them changes the parent or a sibling.
6. **Singleton.** A singleton class has exactly one slot position per owner, `{ by: "singleton" }`.
   - A named key in a singleton class, or the singleton key in a multi class, is a `singleton-violation`, in bindings, listings, writes and queries.
   - Its listing always has the one position and is complete. Its content can still be unknown.
7. **Observed content.**
   - **Bound slot.** The evidence-state view of its key gives the status:
     - an agreed present value is `present`, an agreed absence is `known-absent`;
     - disagreeing observations are `conflicting`;
     - no definite observation is `unknown`.
   - **Unbound slot of a multi class with a complete listing:** `known-absent`, with origin `listing`.
   - **Any other unbound slot:** `unknown`, never absent.
8. **Modelled content (MC6, generic).**
   - The last write set that writes a slot gives its modelled content: `put` is `present` with the value, and `remove` is `known-absent`, also when the observed content was unknown.
   - The modelled content has authority `hypothetical` and names its write set and generation.
   - It is shown next to the observed content, which a view always keeps.
   - The resolved content is the modelled content if any, otherwise the observed content.
9. **Frame.** A write set changes only the modelled content of the slots it names. Every other slot view stays identical, as do the observed content of every slot and the completeness of every listing.
10. **Listings.** A listing contains the bound and written slots of one owner and class.
    - It is sorted by slot key and paged with an exclusive cursor (`after`), at most `limit` ≤ 256 entries per page.
    - It reports `total` and `nextAfter`, which is null on the last page.
    - It is deterministic: the same overlay and query give the same page.
11. **Checked read and validated boundary.** `readStateOverlay` and `validateStateOverlay` check every invariant against the given base and recompute the canonical order and the digest. A disagreement is `integrity-mismatch`: a stored order or digest, a generation that does not match the layers, or a missing or extra parent. `applyWriteSet`, `viewSlot`, `listSlots` and `serializeStateOverlay` accept only overlays validated by this module, recorded by identity in a module-private registry (`unvalidated-state` otherwise). They also accept only bases validated by the evidence-state module.
12. **Structured failure.** Invalid content is a located issue, never an exception, and is never normalized.

## 5. Bounds

`STATE_OVERLAY_LIMITS`. Exceeding a bound is an explicit issue, never a truncated overlay.

| Bound | Value |
| --- | --- |
| slot classes / writers | 64 / 64 |
| bindings / listings | 4096 / 1024 |
| basis per listing | 64 |
| writes per write set / over all write sets | 256 / 4096 |
| write sets (generation) | 1024 |
| entries per listing page / records per view | 256 / 256 |
| issues per result | 64 (the last says that more exist) |
| canonical overlay size, decoded input size | 8 MiB |
| decoded depth | 16 |

## 6. Tests

| File | What it covers |
| --- | --- |
| `test/evidence/state-overlay.test.ts` | Contracts, digest and schemas. Canonical seed, freezing and no shared input. Repeatability. Observed views: bound, listed, unknown and conflicting. Base byte-identical after writes. Modelled `put` and `remove` and last write wins. Frame. Branch isolation and cross-branch rejection. Singleton positions. Listings: sorting, completeness and exact paging. Atomic rejection with located issues. Malformed values without exception. 13 seed rejections. Validated boundary: copies, spreads, clones and foreign bases. Checked read: 5 tampers, decode, size and foreign base. Bounds: per write set, total, generation and issue list. |
| `test/evidence/state-overlay-properties.test.ts` | fast-check properties: order independence; frame and separation (base bytes unchanged); isolation of two branches; atomicity with an invalid write at any position; exact paging for any page size; checked round trip and tamper rejection. |
| existing suites | All existing suites run unchanged. |

## 7. Limitations and open M4a items

- **Infrastructure only.** No operation, transition effect or `A→state`. No attacker-choice or environment variables, and no per-request, history-scoped or monotone scope (MC2 and MC3). No transition laws.
- **Generic slots only.** No IAM slot class and no mapping from the M1 snapshot `PolicySlot` or `ListingCoverage`. Effects on unidentified slots (which MC6 requires to be `UNKNOWN`) belong to transition laws and are not represented.
- **Listing completeness is declared,** with a cited observed basis. The overlay does not decide completeness from the records' values, pagination or filters. Writes never change it.
- **No freshness or applicability rule.** As in the evidence state, observation times are not interpreted.
- **Internal consistency only.** Validation does not establish ancestry (`parent` is not resolved here; see [OVERLAY_ANCESTRY_MODEL.md](OVERLAY_ANCESTRY_MODEL.md)), and it does not authenticate writers, sources or evidence.
