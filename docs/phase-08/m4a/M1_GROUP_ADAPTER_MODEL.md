# M1 + IAM group overlay adapter (contract v0.2) and its lineage

This document specifies an additive adapter. It translates the informational IAM group evidence of the group evidence extension ([IAM_GROUP_EVIDENCE_MODEL.md](../iam-group/IAM_GROUP_EVIDENCE_MODEL.md)) into an evidence state and a seed overlay. It does so next to the M1 policy-slot evidence that the v0.1 adapter translates ([M1_OVERLAY_ADAPTER_MODEL.md](M1_OVERLAY_ADAPTER_MODEL.md)).

It also specifies the group-evidence manifest, which links group evidence to a published ingest run. Finally it specifies the lineage verification of a v0.2 output against that manifest, which extends the v0.1 lineage ([M1_ADAPTER_LINEAGE.md](M1_ADAPTER_LINEAGE.md)).

The adapter is informational. It records what was observed about groups, memberships and group policies. It derives no inherited or effective permission and no authorization effect from them, and it is not wired into path validation.

| Item | Value |
| --- | --- |
| Contract | `stratovigil.m1-group-overlay-adapter/v0.2`, contract version `0.3.0`, module `src/domain/group-overlay-adapter.ts` |
| Adapter | `src/evidence/group-adapter.ts`, version `0.3.0` |
| Manifest | `stratovigil.group-evidence-manifest/v0.1` |
| Lineage | `src/application/group-lineage.ts`, version `0.2.0` |
| Tests | `test/evidence/group-adapter.test.ts`, `test/evidence/group-adapter-conflicts.test.ts`, `test/evidence/group-adapter-divergence.test.ts`, `test/application/group-lineage.test.ts`, `test/application/group-conflicts-lineage.test.ts` |

## 1. Inputs and what they must satisfy

`adaptGroupEvidence({ m1, group })` takes the two parts below.

**`m1`.** The v0.1 adapter input: snapshot, bundle bytes, ingest configuration and optional documents. It is adapted by `adaptM1Snapshot`, unchanged. A rejected M1 input rejects the whole output with `m1-rejected`.

**`group`.** The group evidence, the group-bundle bytes, the group configuration and the optional group documents. The group evidence is accepted only when all of the following hold:
- `bundleRaw` is the SHA-256 and size of the supplied bundle bytes;
- the bytes decode within the bundle bounds and pass `validateGroupBundle`;
- `normalizeGroupEvidence`, applied to those bytes, gives exactly the supplied evidence in canonical form. It runs under the supplied configuration (whose digest the normalizer derives) and the document dispositions the evidence records. A changed summary, another configuration, other bytes or another normalization fails here with `evidence-mismatch`;
- the component version is the supported group-evidence version (otherwise `unsupported`);
- the group evidence is judged at the M1 snapshot's analysis time, in its partition, and its accounts are a subset of the M1 scope (otherwise `scope-mismatch`).

Every supplied group document must be named by the evidence and agree with its recorded disposition (raw digest; for accepted documents, the canonical digest). Otherwise the result is `evidence-mismatch`.

No separate normalization model exists. The adapter reuses the validator and the normalizer of the group evidence extension.

## 2. Output

The output body holds the following fields; `artifactDigest` (RFC 8785, SHA-256) is computed over all of them.

| Field | Content |
| --- | --- |
| `schema`, `contractVersion` | contract identity |
| `input` | M1: artifact digest and document selection. Group: evidence digest, `bundleRaw`, configuration digest, analysis time, component version, scope and document selection |
| `m1` | the v0.1 output of the M1 part, embedded unchanged |
| `state` | one evidence state: the M1 records, then the group records |
| `overlay` | one seed overlay: M1 bindings and declarations, then group bindings and declarations |
| `group` | correspondence tables: subjects, slots, listings and records |

### 2.1 Document selection

For each source, `documents` is `{ named, verified, files }`:
- `files` lists the files whose bytes were checked, sorted and without duplicates;
- `files.length` must equal `verified`, and `verified ≤ named`;
- a duplicate, unsorted, unknown or inconsistent entry rejects the output (`selection-invalid`, or `malformed` for an entry that is not a valid file name).

The selection is inside the artifact digest. A changed selection is therefore a different artifact. Recording the selection binds the artifact to it and makes the output reproducible. It does not authenticate the original execution: it states which files this artifact was derived with, not who ran it or when.

v0.1 outputs keep their contract. They are read and verified by the v0.1 functions, which are unchanged. They are never reinterpreted as v0.2: a v0.1 output is not a valid v0.2 output.

## 3. Subjects, classes and keys

Group-evidence owners use their own subject kind, `m1-group-owner`. No group record shares a key with an M1 record (`m1-owner`), and the overlay declares the four group classes for that kind only.

The subject is the v0.1 subject encoding of the owner's full identity, which includes:
- partition, account, entity type (`group` or `user`), path and name;
- the native unique id (incarnation).

A user and a group of one name are therefore distinct subjects, and so are two incarnations of one group. An owner the group evidence leaves unresolved is encoded as `unresolved:<alias>#<pin>` and never merged with a resolved identity.

| Class | Owner | Cardinality | Key form | Source inventory |
| --- | --- | --- | --- | --- |
| `group-membership` | group | multi | `{ by: 'member', member }` | group → users (membership listings) |
| `user-group-membership` | user | multi | `{ by: 'group', group }` | user → groups (user-side listings) |
| `group-inline-policy` | group | multi | `{ by: 'name', name }` | group inline-policy inventory |
| `group-managed-attachment` | group | multi | `{ by: 'policy-arn', policyArn }` | group managed-attachment inventory |

Slot names are tagged digests, domain-separated per key family:
- `m-` for members, domain `stratovigil.group-adapter.membership-key/v1`;
- `g-` for user-side groups, domain `stratovigil.group-adapter.user-group-key/v1`;
- `n-` and `p-` for policy keys, domain `stratovigil.group-adapter.slot-key/v1`.

Attributes are `e:<class>:<slot>` for existence, `c:<class>:<slot>` for content (policy classes only) and `l:<class>:<part>` for listing parts. Encoded positions and record ids are checked for collisions, as in v0.1.

## 4. Records

There is one record per observation, role and key. Every record cites the group bundle, and its observation time is the original observation time.

**Listing parts.**
- A usable part of a current inventory gives a present `listing:sha256:…` value of its pagination facts. Those facts are recomputed from the validated bundle: pages fetched and truncation (`false`, `true` or `unknown`).
- Any other part gives `unavailable`.

**Slot existence.**
- Every class: each usable listing part that names the item gives one record, `present` when the inventory is current and `unavailable` otherwise.
- Inline policies, in addition: each direct observation of the policy gives `present` (fresh success), `absent` (fresh not-found) or `unavailable`. A managed policy version says nothing about the attachment and gives no existence record.

**Slot content** (inline policies and managed attachments, from the policy document or the default version's document). Each document observation gives `<disposition>:sha256:<digest>`. The digest is taken over the disposition and, for accepted documents, the canonical digest. Equal canonical content with different raw bytes is therefore one content, and different content is a conflict.

Memberships carry no content attribute: a membership is existence only.

## 5. Listing completeness

A group listing is declared `complete` exactly when the group evidence calls the inventory `complete-empty` or `complete-non-empty` and, for a membership listing, no pair is undetermined because of it (§5.1). That requires:
- the owner incarnation is current;
- the evidence is fresh;
- the inventory has at least one usable complete part;
- no part or direction contradicts it.

The basis is the set of its usable complete parts. Every other inventory state is declared `incomplete`:
- truncated or unknown pagination;
- denied or failed acquisition;
- stale or historical evidence;
- contradicted, conflicting or unknown evidence.

Consequences:
- an unbound key of a complete listing is `known-absent`; under an incomplete listing it is `unknown`. Absence is never concluded from missing, partial, stale, denied or contradicted evidence;
- a compatible incomplete part beside a complete one does not change the complete inventory: the facts of the complete part stand;
- historical inventories (superseded incarnations) stay historical. Their records are `unavailable`, and their listings are never complete for the current state;
- contradictions are preserved. Disagreeing complete parts, or two directions that contradict each other, leave the inventories incomplete, and the conflict stays in the bound group evidence;
- a membership observed outside the group's listing (from the user side) is recorded under the user's `user-group-membership` slot, not added to the group's listing.

### 5.1 The two membership directions

`group-membership` holds what group listings report about users. `user-group-membership` holds what user-side listings report about groups. They are separate classes, and neither is derived from the other.

A pair (group, user) is **contradicted** by the rule of the group evidence ([IAM_GROUP_EVIDENCE_MODEL.md](../iam-group/IAM_GROUP_EVIDENCE_MODEL.md) §4.1): both listings are current, one names the membership, and the other, complete by its own parts, does not name it and has no unattributed reference that may stand for it. Then:
- the observed record stays, in the direction that observed it, and its slot view is `present`;
- both inventories are declared `incomplete`, so the omitting direction gives `unknown`, never `known-absent`;
- `groupMembershipContradictionsOf(output)` names the pair, the direction that observed it and both inventories.

A listing that is not current, for example of a superseded incarnation of a group, contradicts nothing.

A pair is **undetermined** when only the unattributed reference stands in the way: a complete listing holds a reference to the same ARN that is attributed to nobody, and it may or may not be the identity the other direction names. The inventory stays `complete` as observed, and is declared `incomplete`: its overlay slot for that identity is `unknown`, not `known-absent`.

A `present` view of a membership slot is therefore what one direction reported. It is not a resolved membership while the pair is contradicted. A consumer that needs a fact about the pair must consult the contradictions; the adapter resolves nothing.

**Two independent checks.** The group evidence compares the listings it normalizes. The adapter compares the directions again from its own tables: it derives the completeness of each inventory by its parts from the parts and from the records that say which part lists which entry, then finds every pair, then derives the completeness each membership inventory must have recorded. It does not infer the first completeness from the recorded one, because `contradicted` does not tell whether an inventory was complete by its own parts. A difference rejects the output: `derivation-mismatch` when it is built, `integrity-mismatch` when it is read.

## 6. Combined state and overlay

The combined state and overlay are built as follows:
- the evidence state declares both subject kinds and the sources of both evidence artifacts;
- the overlay declares the M1 classes and the group classes, with the writer `m1-group-adapter.modeller`;
- both are created and validated by the existing evidence-state and overlay functions, under their own limits. The generic contracts are not changed.

Before the output is sealed, the adapter checks that:
- every M1 slot has the same view in the combined overlay as in the embedded v0.1 overlay;
- the M1 records are exactly the v0.1 records;
- every group slot's existence and content views equal the views the group evidence gives as it applies now;
- an unbound probe key of every listing is `known-absent` exactly when the listing is declared complete.

Any disagreement rejects the output (`derivation-mismatch`).

## 7. Reading and validation

`readGroupAdapterOutput` reads bytes within bounds. `validateGroupAdapterOutput` checks a value and returns a sealed copy. A sealed output is frozen and recognised by `isValidatedGroupAdapterOutput`. Validation checks:
- the embedded v0.1 output by its own validator;
- input consistency and the two selections;
- the state and the overlay by their validators;
- that the M1 records, bindings and declarations are exactly the embedded ones;
- that every group subject, slot, listing and record is consistent with the state and the overlay;
- that listing members are exactly the keys of the listing's slots;
- that every slot of an inventory is listed by usable parts of it, and that a part is usable exactly when its record in the state says so;
- that the recorded completeness of every membership inventory is the one its parts and the pairs of §5.1 give;
- that declarations match the inventory state and the undetermined pairs of §5.1;
- that the tables are complete and in canonical order;
- the digest.

## 8. Group-evidence manifest

`publishGroupEvidence({ store, runId, bundleBytes, configBytes, documents })` links group evidence to one ingest run:
1. It verifies the run against its id with `verifyIngestRunAnchor`: the manifest, every object it reads and the transitive integrity are checked here, as in the v0.1 lineage, whatever the store reports.
2. It checks that the group configuration's analysis time, partition and accounts lie within the run's ingest configuration.
3. It validates and normalizes the group bundle.
4. It stores the group bundle, the configuration, the retained documents and the normalized evidence.
5. It stores this manifest as a canonical object:

| Field | Binds |
| --- | --- |
| `ingestRun` | run id and semantic digest of the verified ingest run |
| `groupBundle` | raw reference (SHA-256, size) of the group-bundle bytes |
| `configuration` | raw reference of the configuration and its derived semantic digest |
| `normalization` | component `stratovigil-group-evidence` and its version |
| `documents` | file name and raw reference of every retained group document, sorted |
| `groupEvidence` | canonical reference of the normalized evidence |

Every reference in the manifest, and the reference of the manifest itself, is computed from the written bytes. A store that answers a write with another reference is refused, so it cannot choose the caller's trust anchor. A store that reports a write it did not make is found later: verification reports the missing object.

The manifest's identity is the SHA-256 of its RFC 8785 bytes, and that identity is the trust anchor of the group lineage. The ingest run manifest is not changed and does not contain group evidence. The link runs from the group-evidence manifest to the run, never the other way round.

## 9. Lineage of a v0.2 output

`verifyGroupAdapterLineage({ store, groupManifest, output, allowUnavailableDocuments? })` performs these steps in order. The first failure stops it with a typed status and one issue.

1. **Output.** The output is read or validated as v0.2; another contract, or another contract version, gives `unsupported/output-version`.
2. **Anchor.** The manifest is read through a checked view: size and SHA-256 equal the anchor, the bytes are canonical, and the schema is supported. The documents are sorted and unique.
3. **M1 part.** The embedded v0.1 output passes `verifyM1AdapterLineage` against the run the manifest names. It uses the M1 selection the v0.2 output records, and the run's semantic digest must equal the manifest's. A failure is `ingest-lineage` with the v0.1 status.
4. **Group material.**
   - The normalization version must be supported.
   - The output's bundle must be the manifest's.
   - The configuration is read, and its digest is derived again. That digest must equal the manifest's and the output's.
   - The output's evidence digest must be the manifest's.
   - The stored evidence must be canonical and name the same bundle and configuration.
5. **Documents.**
   - Every document the evidence retains must be bound by the manifest to its recorded bytes. A document that is not retained must not be bound, and the manifest binds nothing else.
   - The recorded selection must be a subset of the bound documents (`selection-not-bound`).
   - Every bound document is read and checked against its disposition.
6. **Coverage.** Coverage is `complete` when no document of either source is unavailable. Otherwise, without `allowUnavailableDocuments: true`, the result is `insufficient-evidence/documents-unavailable`.
7. **Reproduction.** The output is computed again with `adaptGroupEvidenceOver`, using the verified M1 output, the recorded selections and the verified group material. Its canonical bytes must equal the supplied output's, compared byte by byte (`not-reproduced`).

Statuses:
- `verified`;
- `inconsistent`: a mismatch or substitution;
- `insufficient-evidence`: a missing object or unavailable documents;
- `unsupported`: a version;
- `bounds`: a limit.

A missing object is never treated as an unavailable document. Every object is size-checked against its bound and the cumulative read budget before it is read. The verifier never writes to the store.

**What `verified` establishes.** The output is the output this build derives from:
- the group material the anchored manifest binds;
- the ingest run the manifest names, verified by the v0.1 lineage;
- the selections the output records.

No digest the caller or the output claims is trusted. A self-consistent set of forged digests fails unless it matches the bytes the anchor binds.

**The adapter alone and the anchored verifier.**

| Question | `adaptGroupEvidence`, `validateGroupAdapterOutput` | `verifyGroupAdapterLineage` |
| --- | --- | --- |
| Is the group evidence the normalization of the group bundle under the group configuration? | Yes, for the bytes the caller supplied (adaptation). Validation of a stored output checks internal consistency only | Yes, for the bytes the anchored manifest binds |
| Is the group configuration digest derived? | Yes, from the supplied configuration | Yes, from the bound configuration, and compared with the manifest and the output |
| Do the M1 snapshot and configuration belong to an ingest run? | Not checked: they are the caller's | Yes: the run the manifest names, verified against its id |
| Are the documents outside the selection checked? | No: their dispositions are taken from the evidence | Yes: every retained document is reproduced from its bytes |

**Expecting one artifact.** An output with another selection, or with another history of the same evidence, can be valid and verify, under its own identity. The result reports `output.artifactDigest`. A caller that expects a particular artifact compares it with the identity it holds; the verifier states what the supplied output is, not that it is the expected one.

**What it does not establish.**
- The authenticity of the anchor: the manifest identity must come from a trusted channel.
- The truth of the evidence about any real account.
- The content of unavailable documents.
- Which selection the original producer used, beyond the artifact's own record: a re-sealed output with another selection is another artifact, with another identity.
- Any authorization, permission or path claim.

The M1 part keeps the v0.1 limitations, including the count-only M1 selection of the embedded output when it is declared. Distribution identity: the contract and adapter modules are reachable through the domain and evidence module indexes, so the distribution identity covers them and changes with them. Like the v0.1 lineage module, the group lineage module is not reachable from the build-identity entry modules and is not bound by that identity. The source commit and its evidence identify it.

## 10. Bounds

| Limit | Value |
| --- | --- |
| Subjects, slots, records | 4096 each |
| Listings | 1024 |
| Parts per listing | 64 |
| Records per slot | 256 |
| Members per listing | 4096 |
| Inventory items | 16 384 |
| Selected documents | 10 000 |
| Serialized output | 32 MiB |
| Manifest | 4 MiB, 10 000 documents, file names of at most 240 characters |

The combined state also stays within the evidence-state limits (4096 records), and the overlay within its own.

Bounds of one lineage verification. They are separate, not one shared limit:

| Bound | Covers |
| --- | --- |
| Per object | manifest 4 MiB; configurations, bundle, evidence and documents at the bounds of their components |
| Group read bound | manifest, group bundle, group and ingest configuration, evidence and documents: the sum of the per-object and document bounds, counted before each read |
| Ingest-lineage read bound | the nested v0.1 verification, 512 MiB, counted by that verifier alone ([M1_ADAPTER_LINEAGE.md](M1_ADAPTER_LINEAGE.md)) |

The bytes read by one verification are at most the sum of the two read bounds. Processing is not counted in bytes: the run is normalized and adapted again by the nested verifier, and the group bundle is normalized and adapted again by this one, each once, over input within the bounds above. The work a store does inside `readRun` before it returns is outside both bounds.

## 11. Compatibility

The adapter is additive. The following are unchanged:
- the M1 adapter (one internal function is now exported) and the v0.1 contract;
- the v0.1 lineage;
- the group evidence extension and access-review (the contract itself; see the versions below);
- the evidence-state and overlay contracts;
- the CLI;
- the evaluator and the verifier;
- frozen material and dependencies.

**Versions.** Contract version `0.3.0` binds outputs to group evidence `0.3.0` and to the checks of §5.1. The shape is unchanged, so the schema id stays `v0.2`. A reader accepts only its own contract version.

| Output of contract version 0.2.0, read by this build | Result |
| --- | --- |
| `readGroupAdapterOutput`, `validateGroupAdapterOutput` | `unsupported` at `/contractVersion` |
| `verifyGroupAdapterLineage` | `unsupported/output-version` |
| as the seed of an overlay ancestry | `unsupported/seed-version` |
| `assessAdapterFreshness`, `assessVerifiedAdapterFreshness` | `unsupported-version` |

An output of contract version 0.2.0 keeps its bytes and its identity, and the build that made it reads and verifies it. A current output is adapted again from the same material, over a new manifest. The M1 adapter output (v0.1), its lineage and its freshness do not depend on group evidence and are the same in both versions. On the committed synthetic example the combined evidence state, the seed overlay and the freshness assessment keep their identities too, because contract version 0.2.0 already declared every contradicted inventory incomplete; the output, the manifest and an ancestry over the output have new ones.
