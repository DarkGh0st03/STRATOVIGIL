# M1 → overlay adapter model v0.1 (M4a)

Status: third bounded increment of M4a, for review. It is not M4a as a whole: section 8 lists what remains open.

## 1. Purpose and scope

A pure, defensive adapter translates the policy-slot and listing evidence of one M1 snapshot into:

- an evidence state ([EVIDENCE_STATE_MODEL.md](EVIDENCE_STATE_MODEL.md));
- a seed overlay over it ([STATE_OVERLAY_MODEL.md](STATE_OVERLAY_MODEL.md));
- bounded correspondence tables that map every encoded value back to the M1 evidence it came from.

What it does **not** do:

- interpret a policy, evaluate authorization, or model an IAM operation, a transition or a path;
- write any modelled content (the overlay is a seed, generation 0);
- touch group evidence (a later increment).

`validate` and the path verifier do not read the output. `classify` with group
evidence, `classify-path` and the verification of their runs do.

| Artefact | Schema id | Defined in |
| --- | --- | --- |
| Adapter output (stored) | `stratovigil.m1-overlay-adapter/v0.1` | `src/domain/m1-overlay-adapter.ts` |

Versions:

- **Contract** `0.1.0` (`M1_OVERLAY_ADAPTER_CONTRACT_VERSION`).
- **Rules** `0.1.0` (`M1_ADAPTER_VERSION`, `src/evidence/m1-adapter.ts`).
- The evidence-state, overlay, snapshot and fixture contracts are unchanged.

## 2. Reuse

| Existing component | Use |
| --- | --- |
| `validateBundle`, `normalize` (M1) | Bundle validation and **renormalization**: the input snapshot must equal the M1 normalization of the supplied evidence (section 4). No second normalization rule set exists. |
| `classifyDocument` (M1) | Checks supplied document bytes against their recorded disposition. |
| `currentListingCompleteness` (M1) | The only source of "complete now". |
| `createEvidenceState`, `viewKey` | Construction of the base and the content views. |
| `createStateOverlay`, `viewSlot` | Construction of the seed overlay, existence views and listing-derived absence. |
| Foundation | JCS (RFC 8785), SHA-256 and the bounded decoder. |
| Module boundaries | Contract in `domain`, operations in `evidence`. No new module, package or dependency. |

## 3. Input

```ts
adaptM1Snapshot({ snapshot, bundleBytes, config, documents? })
```

| Field | Meaning |
| --- | --- |
| `snapshot` | An M1 snapshot (untrusted value). |
| `bundleBytes` | The exact fixture-bundle bytes the snapshot names by `bundleRaw`. |
| `config` | The ingest configuration the snapshot was normalized under. |
| `documents` | Optional document bytes by file name. |

The input is never changed.

## 4. Evidence binding

The aggregated `ListingCoverage` of a snapshot holds aggregated facts only, so the adapter never derives completeness from it. It accepts a snapshot only if all of the following hold, in this order:

1. **Bounds.** All bounds hold (section 6).
2. **Bundle digest.** SHA-256 and size of `bundleBytes` equal `snapshot.bundleRaw` and the `bundleRaw` of every observation.
3. **Bundle validation.** The bytes decode under the M1 bundle bounds and pass `validateBundle`.
4. **Document dispositions.** Each file has exactly one disposition. Every supplied document matches its disposition:
   - raw digest and size;
   - classification;
   - canonical digest for accepted documents;
   - error code for rejected documents;
   - observed size over the retention bound for unretained documents.
5. **Renormalization.** `normalize(validated bundle, bundleRaw, config, semanticConfigDigest, dispositions)` is canonically equal to the snapshot. The `semanticConfigDigest` and the dispositions passed here are the snapshot's own; see *Not established* below.

Renormalization establishes the correspondence between:

- raw evidence and observation ids;
- observation scope, listing owner and class;
- pagination, filters, partial-result flags and items;
- the normalized representation.

Each listing-part record is then built from the original listing content of its observation in the validated bundle.

A failure at any step is a structured rejection; nothing is inferred.

**Not established:**

- **Configuration digest.** The adapter passes the snapshot's own `semanticConfigDigest` back to `normalize`; it does not derive it from `config`. Renormalization therefore cannot contradict it: a snapshot whose digest is not the digest of `config` is not detected here.
- **Unsupplied documents.** The dispositions of documents whose bytes are not supplied are taken from the snapshot and enter renormalization unchanged, so renormalization cannot contradict them either. `input.documents` says how many files are named and how many were verified against their bytes.
- **Authenticity.** A digest identifies bytes; it does not authenticate their source.

**Kinds of guarantee.** These are distinct properties, and the adapter establishes only the first two:

| Property | Established by |
| --- | --- |
| Structural validity of an output | `readM1AdapterOutput` / `validateM1AdapterOutput` (section 7): schemas, encodings, tables, digest |
| Consistency with the supplied evidence | `adaptM1Snapshot`: bundle bytes, supplied documents, renormalization (this section), within the two limits above |
| Reproducibility of an output from verified inputs | Not by the adapter: needs the verified inputs and a recomputation |
| Lineage to a verified run (configuration and documents included) | Not by the adapter: needs the run manifest and its artefacts |

## 5. Output

### 5.1 Encodings (recomputed on every read)

| Value | Encoding |
| --- | --- |
| Subject kind | `m1-owner` for every owner |
| Subject | `id-` + SHA-256(JCS(`{ d: "stratovigil.m1-adapter.subject/v1", owner }`)). `owner` is the complete M1 identity id (partition, account, region, entity type, native id and `#uniqueId` incarnation) or an `unresolved:` alias. Always a digest, whatever its length. |
| Slot key | `{ by: "singleton" }` for `permissions-boundary`, `trust-policy` and `resource-policy`. Otherwise `n-`/`p-`/`o-` (name, policy ARN, Organizations policy id) + SHA-256(JCS(`{ d: "…/slot-key/v1", slotKey }`)). |
| Existence attribute | `e:<class>:<slot name or "singleton">` |
| Content attribute | `c:<class>:<slot name or "singleton">` |
| Listing-part attribute | `l:<class>:` + SHA-256(JCS(`{ d: "…/listing-part/v1", observationId }`)) |
| Record id | `r-` + SHA-256(JCS(`{ d: "…/record/v1", observationId, role, key }`)) |

Properties of the encodings:

- **Typed and domain-separated.** Every digest input is typed and separated by domain, so a name and an Organizations policy id with the same text encode differently.
- **Collision-checked, not injective.** SHA-256 is deterministic and collision-resistant; it is not injective. Every encoding is checked against the original value it came from, and any collision found within the accepted input is rejected (`encoding-collision`).
- **Incarnation-preserving.** Two incarnations behind one ARN, or an unresolved alias and an identity, are distinct subjects.

### 5.2 Records

One record per M1 observation and role. Provenance:

- `sourceId`: the M1 source;
- `observedAt`: the M1 observation time (`unknown` stays `unknown`; no time is invented);
- `evidence`: the bundle `RawRef`.

The record table adds the observation id and its `rawPointer`.

| Role | Key | Observation |
| --- | --- | --- |
| `slot-existence` | existence | `present: true` (status `ok`), `absent` (`evidenced-absent`), otherwise `unavailable` with the M1 reason |
| `slot-content` | content | `present: "<kind>:sha256:<digest>"`, where kind is one of `document-accepted`, `document-rejected`, `document-not-retained`, `attached-policy`, `none` and the digest is over the M1 slot document of that observation; otherwise `unavailable`. An evidenced-absent observation has no content record. |
| `listing-existence` | existence | `present: true` from a usable part that lists the slot. `absent` from a usable complete part of a listing M1 calls complete that omits it. |
| `listing-part` | listing part | `present: "listing:sha256:<digest of the original listing facts>"` for a usable part, otherwise `unavailable` |

**Non-current evidence.** A slot or listing whose M1 applicability is not `current` gives only `unavailable` records, with the reason. This covers:

- stale, time-unknown or after-analysis-time evidence;
- a superseded, evidenced-absent, unknown or unresolved owner.

The observed M1 status and completeness stay in the tables, unchanged: nothing non-current is turned into a current positive or negative observation.

### 5.3 Existence and content

The overlay takes one binding per slot, so existence and content cannot be two bindings of one slot.

- **Existence key.** It is the bound key: one binding per position, so a singleton position is never duplicated.
- **Content key.** It is not bound. It lives in the same evidence state, named by the slot table, and is read with `viewKey`.
- **Independence.**
  - A slot listed but never read is `present` with unknown content.
  - A rejected or unretained document leaves the slot `present`; its content kind says so.
  - Contents that M1 finds different are different values of one content key, so the view is `conflicting` with every record.
- **Inspection.** `inspectM1Slot(output, owner, class, slotKey)` returns:
  - the table entry;
  - the overlay view (existence);
  - the content view.

  The generic overlay contract is unchanged.

### 5.4 Listings and membership

- **Declaration.** An M1 listing of a multi class is declared `complete` only when `currentListingCompleteness` is `complete`, that is, observed complete and current.
  - The basis is the listing-part records of its usable complete parts.
  - Compatible incomplete parts beside a complete part follow the M1 rules.
  - In every other case the listing is declared `incomplete`.
- **Historical completeness.** A historically complete listing is not an error. It stays `observedCompleteness: complete` with `applicability: historical` and is declared `incomplete` now.
- **Singleton classes.** They take no declaration.
- **Membership.** The listing table keeps the observed membership: `members` are the M1 listing items, the union of the usable parts.
- **Slot table.** For each slot it records:
  - whether a listing enumerates it (`listed`: `current`, `not-current`, `no`);
  - its M1 status, including explicit absence;
  - its applicability.
- **Listing pages.** The entries of `listSlots` are the bound slots of the overlay, not the membership set. Use the listing table for membership.

### 5.5 Slots

- **M1 slots.** Every M1 `PolicySlot` is bound.
- **Empty singleton positions.** A singleton class with an empty, complete and current M1 listing, and no M1 slot, gets its one position bound with `absent` records from the complete parts (`origin: singleton-listing`).
- **Unbound slots.** They are `known-absent` only under a complete declared listing (the overlay rule), otherwise `unknown`.

### 5.6 Cross-check

Before returning, the adapter compares the overlay view of every M1 slot with its M1 status as it applies now:

- not current → `unknown`;
- M1 presence conflict → `conflicting`;
- otherwise the M1 status.

For content:

- M1 `present` → one usable content value;
- M1 content conflict → `conflicting`.

Any disagreement rejects the output (`derivation-mismatch`), so the adapter never states more than M1 does.

## 6. Bounds

| Bound | Value |
| --- | --- |
| Slots (bindings) | 4096 |
| Listings | 1024 |
| Records | 4096 |
| Parts per listing | 64 (the overlay basis bound) |
| Records per slot | 256 |
| Members per listing | 4096 |
| Members in all | 16 384 |
| Output size | 16 MiB canonical |

When bounds are checked:

- the slot, listing, part and member bounds are checked first, before any evidence is decoded;
- the record and source bounds are checked during construction;
- the output size is checked at the end.

An input over any bound is rejected (`bounds`); nothing is truncated.

Issue codes: `decode`, `malformed`, `bounds`, `unsupported`, `evidence-mismatch`, `encoding-collision`, `derivation-mismatch`, `state-rejected`, `overlay-rejected`, `integrity-mismatch`, `unvalidated-output`. At most 64 issues are reported.

## 7. Read, validation and the validated boundary

`readM1AdapterOutput` (bounded decode) and `validateM1AdapterOutput` check, in order:

1. the schema;
2. the evidence state (`validateEvidenceState`) and the overlay (`validateStateOverlay`, against that state);
3. the adapter scope and seed generation;
4. every encoding, recomputed from the original owner, slot key and observation id;
5. that the record table is exactly the state records, with matching role and attribute and citing the bundle;
6. that the overlay bindings are exactly the slot table;
7. that the overlay listing declarations are exactly the declared listing table;
8. that parts and basis are listing-part records of their listing;
9. that the tables are complete: every slot cites exactly the records of its existence and content keys, in order, and every listing-part record is the part of exactly one listing;
10. canonical table order;
11. the artefact digest.

A disagreement is `integrity-mismatch`.

These checks establish internal consistency only. An output changed and then given a recomputed digest passes them whenever the change is itself consistent (for example a different but well-formed record value); only a recomputation from the verified inputs detects that. Agreement with the M1 evidence is established by `adaptM1Snapshot`, which needs the evidence.

In particular, the values the tables copy from the M1 evidence, and that nothing else in the output determines, are not recomputed on read:

- the existence of an owner in the subject table;
- the observed M1 status and `listed` of a slot;
- the completeness of each listing part and the members of a listing;
- the raw pointer of a record;
- the whole input summary except the bundle reference, which every record cites: the snapshot digest, the semantic configuration digest, the bundle id, the analysis time, the normalizer version and the document counts.

A well-formed change to any of them, re-sealed with a recomputed digest, passes these checks. Binding the output to the snapshot and the configuration it came from needs the run that produced them, not the output alone.

The views (`inspectM1Slot`, `m1ListingOf`, `serializeM1AdapterOutput`) accept only outputs validated by this module, recorded by identity.

## 8. Tests and limitations

**Tests.**

- `test/evidence/m1-adapter.test.ts` covers:
  - evidence binding;
  - existence and content;
  - completeness and membership;
  - singletons;
  - bounds;
  - encodings;
  - incarnations;
  - table integrity;
  - the boundary.
- `test/evidence/m1-adapter-properties.test.ts` uses generated worlds and checks:
  - acceptance;
  - order independence;
  - agreement with M1;
  - conservative absence;
  - completeness declaration;
  - round trip.

**Build identity.** The `domain` and `evidence` barrels export the new files, so the distribution digest changes, and verification records of earlier builds become `PENDING`, by design. The verifier does not call the adapter.

**Open:**

- group evidence (memberships and their effect on slots);
- the lineage between an adapter output and the run manifest that produced its snapshot (the configuration digest included);
- modelled state changes;
- the transition interpreter and path composition;
- any consumer of the output.
