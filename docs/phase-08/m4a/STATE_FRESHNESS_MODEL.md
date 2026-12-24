# State freshness

Modules: `src/domain/state-freshness.ts` (contracts, version `0.1.0`),
`src/evidence/state-freshness.ts` (policy, assessment, time-aware views),
`src/evidence/adapter-freshness.ts` (`assessAdapterFreshness`),
`src/application/adapter-freshness.ts` (`assessVerifiedAdapterFreshness`).
Tests: `test/evidence/state-freshness.test.ts`,
`test/evidence/overlay-freshness.test.ts`,
`test/evidence/state-freshness-properties.test.ts`,
`test/evidence/slot-class-knowledge.test.ts`,
`test/evidence/slot-class-properties.test.ts`,
`test/evidence/adapter-freshness.test.ts`,
`test/application/adapter-freshness.test.ts`.

An evidence state records what sources reported and when. It does not say
whether a report is recent enough at a given time. This increment adds that
judgement next to the state, without changing it: the evidence-state and
overlay contracts, their digests, `viewKey`, `viewSlot` and `listSlots` are the
same as before.

Freshness is about time only. A stale record is not false. A fresh record is
not true. An unavailable record holds no value, however recent it is.

## 1. Policy

`stratovigil.state-freshness-policy/v0.1`:

| Field | Meaning | Values |
| --- | --- | --- |
| `schema`, `contractVersion` | Contract | `0.1.0`; another version is `unsupported-version` |
| `policyVersion` | Name given by the author | 1 to 64 characters `A-Za-z0-9._-` |
| `asOf` | Analysis time | RFC 3339, UTC (`Z`), seconds, at most three decimals; a real calendar date |
| `defaultMaxAgeSeconds` | Maximum age for a source without an override | integer seconds, 0 to 31 536 000 |
| `perSource` | `{ sourceId, maxAgeSeconds }`, one per source | at most 256 |
| `futureToleranceSeconds` | How much later than `asOf` an observation may be | integer seconds, 0 to 86 400 |

- The analysis time is always given. Nothing reads a clock.
- Time and duration schemas are those of the ingest configuration.
- An override replaces the default for its source, longer or shorter. There is
  no other level of precedence.
- Two overrides for one source are refused (`duplicate-source`). An override
  for a source that the state does not declare is refused (`unknown-source`),
  because a misspelt id would otherwise leave the default in force unnoticed.
- The identity of a policy (`policyDigest`) is the SHA-256 of its RFC 8785
  bytes with the overrides sorted by source id. The order in which they are
  given is not content. The text of `asOf` is: `…:00Z` and `…:00.000Z` give
  the same judgement and two identities.

## 2. Classification

For an observation at `t`, analysis time `a`, tolerance `w` and maximum age
`m`, the first condition that holds decides:

| Condition | Freshness |
| --- | --- |
| time not recorded | `time-unknown` |
| `t > a + w` | `after-analysis-time` |
| `max(0, a - t) > m` | `stale` |
| otherwise | `fresh` |

Both limits are inclusive: `t = a + w`, and an age of exactly `m`, are fresh.
Times are compared to the millisecond. An observation inside the tolerance has
age 0, so with `m = 0` only observations from `a` to `a + w` are fresh.

The calculation is one function, `freshnessAt`, also used by the freshness
rule of the ingest normalizer.

## 3. Assessment

`assessStateFreshness(state, policy)` returns a
`stratovigil.state-freshness-assessment/v0.1`: the digests of the state, the
policy and its digest, and one entry for each record of the state, unavailable
records included. An entry holds the record id, source, observation time,
maximum age that applied, where that age comes from, and the freshness.

An assessment is a claim that anybody can write with a consistent digest. It
is therefore never used as given:

- `validateStateFreshness(value, state, policy)` and `readStateFreshness(bytes,
  state, policy)` compute the assessment again and require equality. `policy`
  is the one the caller expects, not the copy inside the assessment. The result
  names what differs: `state-mismatch`, `policy-mismatch` or
  `integrity-mismatch` (an entry is missing, repeated, moved or changed).
- The views accept only an assessment that this module computed, recognized by
  object identity, and only for the state it was computed from.

## 4. A key at the analysis time

`viewKeyAsOf(state, assessment, key)`. Only records that are fresh **and**
definite (present or absent) support a proposition.

| Records of the key | `status` | `unknownReason` |
| --- | --- | --- |
| none | `unknown` | `no-observation` |
| unavailable only | `unknown` | `unavailable` |
| definite, none fresh | `unknown` | `not-fresh` |
| fresh and equal | `observed` (present or absent) | |
| fresh and different | `conflicting` | |

- **Guarantee.** Every definite proposition of the view has at least one fresh,
  definite record, and `records` names all of them.
- Time creates no evidence: a stale presence does not become an absence, and a
  stale absence does not become a presence.
- The latest observation does not win. Two fresh records that disagree are a
  conflict, also when they come from one source.
- `excluded` and `unavailable` name the other records with their freshness.
  `observed` is the view without time. `originalConflict` is the conflict the
  state records, and `conflict` the one among fresh records.

**The view can be more determinate than the state.** When a fresh and a stale
record disagree, the state is `conflicting` and the view is `observed` with the
fresh value. This says what the evidence supports at the analysis time. It does
not resolve the recorded conflict, and it does not say which record was right.
For the same reason the status is not monotone: a longer maximum age can admit
a record that turns an observed key into a conflicting one.

## 5. A slot at the analysis time

`viewSlotAsOf(overlay, base, assessment, slot)` keeps four contents apart:

| Field | Content |
| --- | --- |
| `observed` | Observed content without time, as in `viewSlot` |
| `current` | Observed content supported by fresh records |
| `modelled` | The last hypothetical write, as in `viewSlot` |
| `resolved` | The write if there is one, otherwise `current` |

- A **bound** slot has the content of its key and nothing else. When its
  evidence is stale or unavailable it is `unknown`, also if the listing of its
  class is complete.
- An **unbound** slot of a multi class is `known-absent` only while the listing
  is complete at the analysis time. Otherwise the reason is `listing-not-fresh`
  or `listing-incomplete`. An unbound singleton slot is `unbound`.
- A write has no observation time. It never changes `current`, and a modelled
  removal is not an observed absence.

**Two kinds of support.** Content with `origin: binding` rests on fresh records
of the key, which `key.records` names. An absence with `origin: listing` is
derived: no record states it. It rests on the completeness declaration of the
listing and on the freshness of the whole basis, which `listing.basis` names.
The guarantee of §4 is about the first kind.

## 6. A listing at the analysis time

`listSlotsAsOf(overlay, base, assessment, query)` returns the page of
`listSlots` with each slot as in §5. Order, cursor, limits and total are the
same, and slots whose evidence expired stay listed.

- A listing declared complete stays complete only while **every** basis record
  is fresh. `downgradedBy` names the others with their freshness, and
  `declared` keeps the original declaration.
- No other record is taken as a basis instead.
- A listing declared incomplete stays incomplete. If a contradiction was the
  reason, the expiry of one side does not remove it.
- A singleton class has one position and is complete in that sense only
  (`origin: singleton`). Its content can still be unknown.
- A complete listing always cites at least one record, so no completeness is
  exempt from this rule.
- What is checked is whether the declared basis is recent enough. That the basis
  is sufficient for the declaration, or that the declaration is true, is not
  proved here.
- As in the overlay contract, the citation of a basis is checked and its
  meaning is not interpreted. A disagreement between a basis record and another
  record of the same key does not by itself make a listing incomplete; whoever
  declares the listing decides that.

### 6.1 A class at the analysis time

`viewSlotClassAsOf(overlay, base, assessment, { owner, slotClass })` says
whether a class is closed or open at the analysis time. The meaning of the two
words is in [STATE_OVERLAY_MODEL.md](STATE_OVERLAY_MODEL.md) §4.1.

| Without time (`observed`) | Basis of the listing | At the analysis time |
| --- | --- | --- |
| `closed`, `singleton` | none | `closed`, `singleton` |
| `closed`, `listing-complete` | every record fresh | `closed`, `listing-complete` |
| `closed`, `listing-complete` | any record not fresh | `open`, `listing-not-fresh` |
| `open` | any | `open`, same reason |

- Time only opens a class. An open class stays open however recent its evidence
  is, and also when the evidence that spoke against its listing expires.
- `listing` is the listing of `listSlotsAsOf`, computed once by the same
  function, with the records that opened the class in `downgradedBy`.
- The view keeps the class knowledge without time in `observed`.
- It needs an assessment computed for the same state, as the other views do.
- A singleton class keeps its one position when the evidence about its content
  expires. The content is then `unknown`.
- A fresh complete listing describes the time it was taken. An identity created
  after that and before the analysis time is reported absent until the listing
  is older than the policy allows.

## 7. States that an adapter derived

The ingest normalizer and the adapters judge applicability and freshness at the
`analysisAsOf` of their input. What did not pass is recorded as unavailable, so
a later assessment cannot recover it. A different analysis time needs a new
normalization and translation.

An evidence state does not say that an adapter derived it, so
`assessStateFreshness` cannot enforce this. Use the function for what is known:

| Function | Takes | What its result says |
| --- | --- | --- |
| `assessStateFreshness` | an evidence state | nothing about where the state comes from |
| `assessAdapterFreshness` | an adapter output, contract v0.1 or v0.2 | `basis: structurally-validated`: the output passes the checks of its contract |
| `assessVerifiedAdapterFreshness` | the output, a store and a trust anchor | `basis: verified-lineage`, with the result and the document coverage of the lineage verifier |

- The last two require that `asOf` is the instant the output was normalized for
  (`analysis-time-mismatch` otherwise). Maximum ages may differ. For a v0.2
  output both recorded times, of the group evidence and of the embedded M1
  output, must be that instant.
- `assessVerifiedAdapterFreshness` uses the existing lineage verifiers and
  passes on their status and issues. It checks the policy, the output and the
  time before it reads the store.
- Source ids are those of the state. A policy override applies to every record
  of that source id.

Overlay ancestry manifests hold no freshness. An assessment and an ancestry
verification are independent statements about the same overlay.

## 8. Bounds and cost

| Bound | Value |
| --- | --- |
| Source overrides | 256 |
| Assessment entries | 4096, one for each record |
| Policy read | 64 KiB |
| Assessment read | 2 MiB; every valid assessment fits |
| JSON depth | 8 |
| Reported issues | 64 |

List lengths and byte sizes are checked before elements are read.

With `n` records, `k` overrides, and `r` records for a key:

- an assessment costs `O(n + k log k)`, and one canonicalization of the result;
- validation costs an assessment and a canonical comparison of the entries;
- a key view costs `O(r)`, plus sorting the values of a conflict. Records are
  indexed by key once for each state;
- a slot view costs its key view, or the at most 64 basis records of its
  listing;
- a class view reads the basis of its listing, at most 64 records, and no
  slot;
- a listing page costs `listSlots` and the slot views of its at most 256
  entries. Each record belongs to one key and each key is bound to at most one
  slot, so the bound entries of a page together read each record a fixed number
  of times. Each unbound entry reads the basis of the listing, at most 64
  records.

The lists of a time-aware view are complete and not cut at 256 as in the
untimed view. They are bounded by the records of the state.

## 9. What this does not do

- It does not verify a source, an observation time or the original bytes.
- It resolves no conflict and prefers no source.
- It derives no permission, transition effect or attack path.
- `validate`, the evaluator and the path verifier do not use it. `classify`,
  `classify-path` and the verification of their runs do.
