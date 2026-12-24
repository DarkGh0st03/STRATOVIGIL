# M1 information model and schemas

Status: M1 implementation, including the review corrections M1-R1 to M1-R4
(labels of review rounds, see [PROVENANCE](../../PROVENANCE.md)). Scope: offline ingestion of synthetic evidence only. Nothing in this
model is an authorisation result.

The schemas are strict Zod objects in `src/domain/` (unknown members are
rejected, nothing is coerced, `z.record` is not used because it drops a
`__proto__` member). Every persisted artefact carries a versioned `schema`
identifier. Decoding from bytes happens first, in `src/foundation/bounded-json.ts`
(duplicate keys, UTF-8, bounds, numbers; P6); Zod only checks the shape of an
already decoded, frozen, null-prototype value.

## Artefacts and schema identifiers

| Artefact | Schema id | Source file | Stored as |
| --- | --- | --- | --- |
| Fixture bundle (input) | `stratovigil.fixture-bundle/v0.1` | `fixture.ts` | raw bytes |
| Ingest configuration (input) | `stratovigil.ingest-config/v0.1` | `config.ts` | raw bytes |
| Candidate set (input) | `stratovigil.candidate-set/v0.1` | `candidate.ts` | raw bytes |
| Policy documents (input) | none (AWS JSON) | `evidence/documents.ts` | raw bytes, plus canonical bytes when accepted |
| Semantic configuration | `stratovigil.semantic-config/v0.1` | `application/semantic-config.ts` | canonical |
| Snapshot | `stratovigil.snapshot/v0.3` | `snapshot.ts` | canonical |
| Snapshot manifest | `stratovigil.snapshot-manifest/v0.2` | `snapshot.ts` | canonical |
| Graph model | `stratovigil.graph/v0.2` | `graph.ts` | canonical |
| Candidate records | `stratovigil.candidate-records/v0.2` | `candidate.ts` | canonical |
| Run manifest | `stratovigil.run-manifest/v0.1` | `run-manifest.ts` | `runs/<runId>.json`, published last |

References are typed: `RawRef {kind: "raw", sha256, size}` is the SHA-256 of the
original bytes; `CanonicalRef {kind: "canonical", sha256, size}` is the SHA-256
of the RFC 8785 canonical bytes. The two are never interchangeable. Hash
integrity is not authentication: a digest shows the bytes did not change after
they entered the store, not who produced them.

The review corrections changed the snapshot, snapshot manifest, graph and
candidate-record schemas from v0.1 to v0.2 and the component versions to
normalizer 0.2.0, graph derivation 0.2.0 and candidate structure 0.2.0. All of
them are part of the semantic configuration, so artefacts of the two versions
have different digests and are never confused. Artefacts published by the
first M1 commit stay valid as historical v0.1 artefacts; they are not
rewritten.

The final corrections (M1-R1.1, M1-R2.1, M1-R4.1) changed the snapshot schema
to v0.3 (current applicability of slots and listings, listing owner
existence) and the component versions to normalizer 0.3.0 and graph
derivation 0.3.0; the other schemas stay v0.2. Artefacts of v0.2 published by
the corrected source of the first review stay valid history and are not
rewritten.

## Fixture bundle (input contract)

- `origin` is the literal `synthetic`; real collection is not accepted in M1
  (FR34 disabled).
- `sources[]`: `sourceId`, `sourceKind` (`synthetic-api`, `emulator`,
  `handwritten`), tool and version, declared `knownGaps` (service, operation).
- `observations[]`: `observationId`, `sourceId`, `request` (service, operation,
  partition, account, region), `subject` (11 kinds), `transport`
  (`success`, `access-denied`, `not-found`, `throttled`, `error`,
  `not-attempted`, with the provider code), `observedAt` and `collectedAt`
  (RFC 3339 UTC or `unknown`), and `content`. `content` is required: it is a
  kind-specific object only for `success`, otherwise `null`. There is no
  missing-means-empty default.
- Attribute inputs keep three states: `present` (with value, which may be the
  empty string or `null`), `present-unknown-value`, `absent`.
- Policy content is never inline: an observation names a `documentFile`
  relative to the fixture directory. The path is untrusted. A name that is not
  a confined relative path (traversal, absolute, drive, device, reserved name)
  is an input error (`document-path`) of the whole bundle, before any file is
  read. A lexically valid path that is refused on disk (link or junction
  escaping the fixture), missing or unreadable is an acquisition failure: the
  observation gets status `error` with reason
  `document-acquisition-failed: <file> (<reason>)` and is not usable evidence.
  A document over the retention bound, or rejected by the decoder, leaves the
  observation usable and the content unknown.
- Cross-field consistency (input errors, M1-R2/R3): the subject ARN matches
  the subject kind (role `iam ... role/`, user `user/`, managed policy
  `policy/`, session `sts ... assumed-role/`, the session's role in the same
  partition and account); subject and owner ARNs match the request partition
  and account; the owner kind matches the slot class (identity slots on a
  principal, a trust policy on a role, a resource policy on a resource, SCP
  and RCP attachments on an account, root or OU); slot keys and listing items
  have the form of their class (inline by name, managed attachment by policy
  ARN, boundary, trust and resource policy singleton, SCP and RCP by policy
  id); listing items are not repeated and singleton classes list at most one;
  a listing with no fetched page carries no items and is not untruncated;
  resource regions in the ARN, the response and the request agree.

## Snapshot

| Field | Meaning |
| --- | --- |
| `analysisAsOf` | explicit analysis time from the configuration; freshness is relative to it |
| `scope` | declared analysis scope (partition, accounts, regions, evidence classes reported as gaps), copied from the configuration |
| `semanticConfigDigest` | digest of the semantic configuration (ST11) |
| `bundleRaw` | raw reference of the input bundle |
| `normalizer` | name and version |
| `observations[]` | SourceObservation: provenance (source, kind, version, quality, request, raw pointer into the bundle), `evidenceClass`, acquisition `status` and `reason`, times, `freshness`, `scope` (`in-scope` or `out-of-scope` with reasons) |
| `identities[]` | ScopedIdentity |
| `aliases[]` | AliasResolution |
| `assertions[]` | EvidenceAssertion, observed or derived |
| `effective[]` | EffectiveValue after freshness and conflict handling |
| `policySlots[]` | PolicySlot |
| `listings[]` | ListingCoverage |
| `coverage[]` | CoverageEntry |
| `conflicts[]` | Conflict |
| `blockers[]` | Blocker codes with evidence |

### Acquisition status (FR08)

`ok`, `access-denied`, `error`, `not-attempted`, `evidenced-absent`.

- A source with a declared emulator gap for the operation gives `error`
  (`emulator-gap: ...`) whatever the transport said, including `AccessDenied`.
- A genuine collection `AccessDenied` is `access-denied` with the reason
  "collection access denied; not an IAM authorisation result". It is never an
  IAM deny.
- `not-found` is `evidenced-absent` only for a subject identified by ARN or id;
  otherwise it is an `error`.
- `throttled` and `error` are `error`; `not-attempted` stays `not-attempted`.

Quality (`synthetic-api`, `emulated`, `handwritten`) is separate from origin
(`synthetic`) and from status.

### Declared scope (M1-R3)

An observation is `out-of-scope` when its request partition differs from the
scope partition, when the account it is about (from the subject ARN or
account id, or the slot or listing owner) is not a declared account, or when
the request or reported resource region is not a declared region (when
regions are declared). Organization-wide subjects (organization, OU, root,
Organizations policy) are checked on partition only, because the request
account is the collection vantage point. Out-of-scope observations are kept in
the snapshot with their reasons and influence nothing: no identity, alias,
assertion, slot, listing, coverage entry or blocker is derived from them. The
run summary counts them.

### Value states

`AssertedValue` distinguishes `present` (value may be `""`, `[]`, `{}` or
`null`, all kept distinct), `present-unknown-value`, `known-absent` (only with
evidence of absence) and `unknown-presence`. A missing member in the input is a
schema error, not one of these states.

### Freshness

`fresh`, `stale`, `time-unknown`, `after-analysis-time`. The age is
`analysisAsOf - observedAt`, compared with the per-class maximum (falling back
to the default) from the versioned freshness policy. An observation later than
`analysisAsOf` by more than the consistency window is `after-analysis-time`.
`unknown` times are `time-unknown`, never fresh. Only fresh assertions take part
in effective values.

Consistency window (M1-R1.1 clarification). An observation later than
`analysisAsOf` but within `consistencyWindowSeconds` is treated as concurrent
with the analysis time: its age is taken as zero and it is `fresh`. Such an
observation can therefore establish current existence (presence or, after
the last presence, evidenced absence), order incarnations and support current
applicability, exactly like an observation at `analysisAsOf`. Throughout this
document, "post-analysis" evidence means `after-analysis-time` evidence, later
than `analysisAsOf` by more than the window; only that evidence is excluded
from establishing current state. The window is declared by the operator,
bound into the semantic configuration digest and not validated.

### Identities (FR05; M1-R1, M1-R3)

`identityId = aws:<partition>:<account|->:<region|->:<entityType>:<nativeId>[#<uniqueId>]`.

Aliases are scoped keys `<partition>:<kind>:<native id or ARN>`, with kind one
of account, organization, org-root, organizational-unit, principal,
managed-policy, org-policy, session, resource. An id can never match an entity
of another partition or kind, and nothing is resolved by taking the first
match.

Identification (historical) and existence at the analysis time are separate:

- Identification: IAM principals keep both ARN and unique id. Observations
  with different unique ids, or with an unknown one, are never merged.
  Several incarnations of one alias are ordered (`recreated`, earlier ones
  `superseded-by-recreation`) only when each has known, in-time evidence
  (fresh or stale) and an evidenced absence lies between consecutive ones;
  otherwise the alias is `ambiguous` (an unknown unique id) or `conflict`.
  Time-unknown and post-analysis evidence never orders incarnations. Stale
  evidence is valid history and takes part in ordering.
- Existence (`ScopedIdentity.existence`, `AliasResolution.existence`):
  `current` only with fresh presence evidence of the identified incarnation
  and no later absence; `evidenced-absent` with a fresh absence after the last
  presence; `superseded` for earlier incarnations; `unknown` otherwise
  (stale-only, time-unknown or post-analysis presence, only stale absence,
  absence within the observed lifetime, unorderable evidence). Each identity
  carries `existenceReason`.
- `AliasResolution` has `resolution` (`resolved`, `ambiguous`, `conflict`,
  `recreated`, `absent`), `identified` (the latest ordered incarnation, or
  null), `existence`, and `current`, which equals `identified` only when
  `existence` is `current`.
- References made by an observation (slot and listing owners) are attributed
  by time: a unique id pinned in the reference selects exactly that
  incarnation, possibly superseded; otherwise the incarnation whose observed
  lifetime contains the observation time, or the one before it if no absence
  intervened, or, before the first incarnation, the first one if no absence
  intervened. Between a deletion and the next observed incarnation, at an
  unknown time with several incarnations, or with an unknown pinned id, the
  reference stays unresolved.
- A reference is never resolved by display name. Organizations policies are
  identified by policy id; two policies with the same display name (for
  example `RCPFullAWSAccess`) stay distinct.

### P3/P4 evidence prerequisites (no evaluation)

Derived assertions, each with rule name, version and evidence:
- account role `management` / `member` / `standalone` / `unknown` from
  `DescribeOrganization` and membership evidence only (never from a display
  name);
- organization policy type enabled state (`org.policyType.<TYPE>`), known
  absent only from a complete listing;
- Organizations policy id, type, `awsManaged` flag and content reference.
No SCP/RCP applicability or exemption is computed in M1.

### PolicySlot and listing coverage (MC6)

A PolicySlot has owner, owner resolution, owner existence (`current`,
`superseded`, `evidenced-absent`, `unknown` or `unresolved`), slot class (`identity-inline`,
`identity-managed-attachment`, `permissions-boundary`, `trust-policy`,
`resource-policy`, `scp-attachment`, `rcp-attachment`), slot key, status, content
reference, absence justification, time, freshness, current applicability and
evidence.

`status` is the observed state: what the evidence showed at the observation
time. It is kept for every owner, including historical ones, so positive
observations and history are never degraded.

| Status | When |
| --- | --- |
| `present` | slot observed with accepted content or an attachment target |
| `present-content-unknown` | slot listed or observed but its content was not obtained, was rejected (for example duplicate keys) or was not retained |
| `known-absent` | only with a `not-found` response for the slot or a complete listing that omits it (`absenceJustification`) |
| `unknown` | anything else, including a slot missing from an incomplete, unknown or contradicted listing, conflicting presence evidence, or a collection or document acquisition error |

Current applicability (M1-R1.1). Slots and listings carry `applicability`
(`state`, `reason`), separate from the observed state:

| `applicability.state` | When |
| --- | --- |
| `current` | the owner's existence is `current` and the evidence is `fresh` |
| `historical` | the owner is `superseded` or `evidenced-absent`: the observed state is history |
| `unknown` | the owner is `unresolved` or its existence is `unknown`, or the owner is current but the evidence is not fresh |

Consumer contract, enforced by the schema and the accessors in
`src/evidence/applicability.ts`:

- the snapshot schema refuses a `current` applicability unless the owner
  existence is `current` and the freshness is `fresh`, and refuses
  `historical` unless the owner is `superseded` or `evidenced-absent`;
- consumers that need the current state read `currentSlotStatus(slot)` and
  `currentListingCompleteness(listing)`, which return the observed value only
  when the applicability is `current` and `unknown` otherwise; a known
  absence or a complete listing of a non-current owner never establishes
  current policy applicability or current class completeness;
- coverage completeness of the `slot-listing` class uses the current
  completeness, and every slot or listing that is not currently applicable is
  cited by the blocker `not-currently-applicable`.

The graph keeps the observed status of slots of historical owners as
structure; their owner nodes carry `existence`, which is never `current`.

Listing coverage (M1-R2) groups every in-scope listing observation of one
owner (attributed by time) and slot class. Each observation is a `part` with
`usable` (ok, fresh), its own completeness (`complete`, `incomplete`,
`unknown`, or `not-usable` with the reason), reasons and item count; stale,
time-unknown and post-analysis parts are kept but used for nothing. `items` is
the union of the usable parts, so positive evidence is never dropped.
Completeness of the listing:

- `unknown`, with a material Conflict (predicate `listing.items`, unresolved),
  when complete parts disagree, or when any usable part lists an item outside
  the complete part(s) (for example a complete listing `{A}` and a fresh
  partial listing `{A, B}`);
- otherwise `complete` when a usable part is complete;
- otherwise `incomplete` when a usable part is truncated, filtered, partial or
  has no fetched page, else `unknown`.

Direct slot evidence against a complete listing (M1-R2.1). When a fresh,
successful direct observation of a slot of the same owner and class names a
slot key that the complete listing omits, the listing is contradicted: an
unresolved material Conflict (predicate `listing.completeness`, the complete
parts and each unlisted observed slot as values) is recorded, the listing's
completeness becomes `unknown` with reason "contradicted by direct slot
evidence", and therefore no other unlisted slot becomes known-absent through
that listing, and the class coverage is not complete. The directly observed
slot keeps its observed status and every observation is kept. Stale,
time-unknown or post-analysis direct observations, and direct observations of
listed slots, do not contradict the listing.

`pagination`, `filters` and `partialResults` are reported only when exactly
one part is usable. Only a `complete` listing justifies a known absence, and
an incomplete or contradicted listing never makes a slot absent. Listing
coverage also records `ownerExistence` and `applicability` (see above).

### Conflicts and precedence

Distinct fresh values for one subject and predicate are a material Conflict
listing every value with its assertions and sources. If the configuration
declares source precedence, the highest-ranked source wins (`precedence`);
otherwise the effective value is `unknown-presence` with basis
`conflict-unresolved`. Conflicts are never dropped.

### Coverage and blockers

CoverageEntry: evidence class, partition, account, region, selector, status,
reason, completeness, freshness, time, evidence. Declared scope with no
observation produces an entry with selector `*` and status `not-attempted`.
Blocker codes: `emulator-gap`, `collection-access-denied`, `collection-error`,
`evidence-not-fresh`, `unresolved-conflict`, `rejected-document`,
`slot-unknown`, `listing-incomplete`, `identity-unresolved`,
`identity-existence-unknown`, `not-currently-applicable`, `scope-gap`.
Coverage and blockers are computed from in-scope observations only.

## Graph model (FR06)

A typed directed multigraph derived from one snapshot (bound by its canonical
reference and the derivation version). Node types: account, organization,
org-root, organizational-unit, user, role, managed-policy, org-policy, session,
resource, policy-document, unresolved-reference. Edge types: `BELONGS_TO`,
`CHILD_OF`, `ATTACHED_POLICY`, `HAS_POLICY_DOCUMENT`, `ORG_POLICY_ATTACHED`,
`SESSION_OF`, `ASSOCIATED_NETWORK`. Edge id = digest of type, endpoints and a
discriminator, so parallel edges of different meaning are kept. Every node and
edge cites evidence. There are no effective-access edges: an attachment is a
structural fact, not a permission.

References inside the graph (account scope, organization parent, root,
organization, session role, network association, managed and Organizations
policy attachments) are resolved through scoped alias keys to the identified
incarnation; an organization parent is a root (`r-`) or an OU (`ou-`) by its
id form, otherwise an unresolved reference. Every identity node carries its
`existence`, so historical structure is kept and is never presented as
current; other nodes have `existence: null`. A policy document is attached to
its owner only when exactly one identity of the observed class carries the
observation.

## CandidatePath and candidate records (FR36, AC15 input part)

A candidate declares initial state (foothold, capabilities, abstract state),
goal, ordered transitions (step, family, actor, target, parameters), controlled
parameters, assumptions, domain (accounts, regions, services) and bounds. The
set-level file is strict (a malformed set, or label or holdout fields, rejects
the file). Each candidate gets a record:

- `structure: "input-error"`, `outcome: "INPUT_ERROR"` with issues
  (schema, transition order, bounds, duplicate parameter, assumption, state,
  outside-domain, duplicate id; M1-R3: `outside-scope` for a reference,
  domain account or domain region outside the snapshot scope or in another
  partition, `reference-kind` for a principal that is not an IAM role or user
  ARN or a managed policy that is not an IAM policy ARN);
- `structure: "well-formed"`, `outcome: "UNKNOWN"`, with each transition
  `not-evaluated` (FR37 family) or `unsupported`, reference resolutions
  (scoped alias, resolution, identified identity, its existence) and
  blockers (`semantic-validation-not-implemented-in-m1`,
  `unresolved-reference`, `reference-not-current`, `unsupported-transition`).

No other outcome exists in M1; in particular there is no ACCEPTED or REJECTED.

## Run manifest

`semantic` (deterministic): command, raw inputs, configuration reference,
semantic configuration digest, versions, canonical outputs, outcome
(`snapshot-published` or `snapshot-published-with-gaps`) and validity gates
(MC7 `not-run`). `semanticDigest` is the RFC 8785 digest of `semantic`.
`execution` (volatile): start and finish time, duration, Node version, platform,
peak RSS. The run id is the digest of the whole canonical manifest, so two runs
with the same semantics have the same `semanticDigest` and different run ids.

## Transitive artefact integrity (M1-R4)

The store checks the references a run manifest names directly.
`src/application/integrity.ts` also follows the references inside the M1
artefacts and checks their mutual consistency; `ingest` publishes a run only
after this check passes (`publishVerifiedRun`, store error at stage
`integrity`, exit 74), and `verifyPublishedRun` re-checks a published run.

- Role cardinality: exactly one `ingest-config` and one `fixture-bundle`
  input, any number of `policy-document` inputs, at most one `candidate-set`;
  exactly one `snapshot`, `snapshot-manifest` and `graph` output, and
  `candidate-records` exactly when a candidate set was given; no other role.
- Semantic configuration: the raw configuration re-derives the recorded
  `semanticConfigDigest`, which equals the configuration reference and the
  digests in the snapshot and snapshot manifest; the stored configuration
  object equals the re-derived one; the run versions are those of this build.
- Snapshot: analysis time and scope equal the configuration; the bundle
  reference of the snapshot and of every observation is the run's bundle
  input; every retained document's raw reference is a run input under the
  same file name, and its bytes reclassify to the same canonical reference
  (which must exist) or the same rejection code; no document input is unnamed
  and no not-retained document is an input; the snapshot re-derives from the
  stored bundle, configuration and dispositions.
- Snapshot manifest: same snapshot, raw inputs, digest, analysis time,
  versions and assumptions; protocol identity and version equal the
  ingestion protocol of this build (`stratovigil-m1-ingest`, version
  `INGEST_PROTOCOL_VERSION`), and `coverageSummary` (entry count and count per
  acquisition status) equals the summary recomputed from the snapshot
  coverage (M1-R4.1). The input origin is fixed by the schema.
- Graph: bound to the snapshot, no dangling edge, re-derives from the snapshot.
- Candidate records: bound to the snapshot and the candidate-set input; every
  candidate object exists, parses and carries the record's candidate id; the
  records re-derive from the candidate set.
- Run outcome follows the snapshot blockers.

Traversal is schema-driven, with explicit bounds (`INTEGRITY_LIMITS`: 200,000
references, 25,000 object reads) and no recursive discovery. This is artefact
integrity verification for this build, not the independent semantic verifier
of later milestones; it cannot re-check a document that was not retained
against the original file, and hash integrity is still not authentication.

## Reserved, not produced in M1

Semantic validation, evaluator results, state transitions, partition algebra,
verifier output, scores and benchmark results have no fields here; they are not
filled with placeholder values.
