# IAM group evidence extension: information model v0.2

Status: implemented, including the review corrections IAM-G-R1 and IAM-G-R2 and the pre-M4 correction R-2 (labels of review rounds, see [PROVENANCE](../../PROVENANCE.md)).

Scope: defensive, offline evidence management with synthetic inputs. Nothing in this model is an authorisation result. It computes no access path and no effective permission, and it is not a new canonical milestone.

## 1. Design and compatibility

The extension is a separate, versioned model beside the M1 snapshot. It does not modify that snapshot.

| Artefact | Schema id | Source |
| --- | --- | --- |
| Group evidence bundle (input) | `stratovigil.group-evidence-bundle/v0.1` | `src/domain/group-evidence.ts` |
| Group evidence configuration (input) | `stratovigil.group-evidence-config/v0.1` | same |
| Normalised group evidence | `stratovigil.group-evidence/v0.2` | `src/evidence/group-normalize.ts` |
| Access review summary | `stratovigil.access-review-summary/v0.2` | `src/evidence/group-summary.ts` |

The component is `stratovigil-group-evidence` version `0.2.1`: the pre-M4 correction R-2 changed a normalisation rule but not the output shape, so the output schemas stay at `v0.2`. Version `0.2.0` was the previously accepted state. Version `0.1.0` (`v0.1` artefact and summary) was the first review state; the corrections changed the document evidence shape and the default-version rule, so both output schemas and the component version were raised. The input schemas are unchanged. The configuration digest covers the configuration object together with the component name and version (`groupConfigDigest`), so a change to either changes the digest.

**Compatibility with M1.**
- The M1 fixture bundle, ingest configuration, snapshot, graph, candidate records and run manifests are unchanged.
- The M1 semantic versions are unchanged: normalizer `0.3.0`, snapshot `v0.3`, ingest protocol `0.1.0`. This is asserted in `test/application/access-review.test.ts`.
- The M1 snapshot does not list groups. The `ingest` command and the M3 commands `validate`, `verify` and `inspect` do not read group evidence.
- The single shared change is a type parameter on `IdentityRegistry` (`src/evidence/identities.ts`). It lets the registry carry the group, user and managed-policy entity types. The resolution rules and the runtime behaviour are identical.
- The bundle validators do not accept each other's input.

This is migration by explicit versioning. No existing artefact is rewritten or reinterpreted. Any future semantic use of group evidence needs a separate review: a resolver that took a group into account, a transition, or an entry in the authorisation support matrix.

**Build identity.** It covers the compiled closure (R4), so adding modules to `application` and `evidence` changes it. A verification record made by an earlier build is therefore shown as PENDING by `inspect`. This is the intended R4 behaviour, not a regression.

## 2. Official references and supported scope

All pages were consulted on 13 December 2026 (AWS IAM User Guide and IAM API Reference):

| Topic | Reference | What the model relies on |
| --- | --- | --- |
| User groups | <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_groups.html> | a group is not a principal: it cannot be named as `Principal` in a resource-based or trust policy. Groups cannot be nested and contain only users. There is no default group of all users. |
| GetGroup | <https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetGroup.html> | the response holds the group (`GroupId`, `Arn`, `Path`, `GroupName`) and its users. It is paginated (`IsTruncated`, `Marker`, `MaxItems`). A missing group gives `NoSuchEntity`. |
| ListGroupsForUser | <https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListGroupsForUser.html> | user-side membership. Paginated. A missing user gives `NoSuchEntity`. |
| ListGroupPolicies | <https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListGroupPolicies.html> | names of the inline policies only. Paginated. |
| ListAttachedGroupPolicies | <https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListAttachedGroupPolicies.html> | attached managed policies only (`PolicyArn`). Paginated. Has a `PathPrefix` filter (default `/`). |
| GetGroupPolicy | <https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetGroupPolicy.html> | the inline policy document, URL-encoded per RFC 3986. |
| GetPolicy | <https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetPolicy.html> | `PolicyId` and `DefaultVersionId`. No document. |
| GetPolicyVersion | <https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetPolicyVersion.html> | `Document` (URL-encoded), `VersionId` and `IsDefaultVersion`. |
| Policy versioning | <https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html> | up to five versions. The default version is the one in effect for every attached identity. AWS sets the default of AWS managed policies. Inline policies are not versioned. |
| Identifiers | <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html> | unique id prefixes: `AGPA` group, `AIDA` user, `ANPA` managed policy. The group ARN includes the path. A recreated user gets a new unique id. |
| Quotas | <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html> | for example, at most 10 managed policies per group (context only; not enforced). |
| Managed and inline policies | <https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-vs-inline.html> | an inline policy belongs to one identity, one-to-one, and is deleted with it. A managed policy is standalone with its own ARN. |

**Assumptions:**

| Id | Assumption | Basis |
| --- | --- | --- |
| A-G1 | A recreated group or managed policy gets a new unique id, as a recreated user does. | The identifier page states this explicitly for users only. Identification by unique id is therefore conservative: different or unknown ids are never merged. |
| A-G2 | Group members are users of the group's account. | The pages consulted do not state this. A listed member in another account is never attributed to a user of this account (`member-outside-group-account`). It is not rejected as an input error. |
| A-G3 | Document files hold the decoded JSON. | IAM returns URL-encoded documents. Decoding is a collection concern, outside this offline scope. |
| A-G4 | A version id identifies an immutable document of one policy incarnation. | Differing fresh documents for the same incarnation and version are therefore a conflict. |

**Supported subjects and operations.** Every request is `service: iam` with `region: null`, because IAM is a global service. The operation must be the one that produces the subject; any other operation is an input error.

| Subject | Operation |
| --- | --- |
| `group` | GetGroup (group part) |
| `group-members` | GetGroup (users part) |
| `user` | GetUser |
| `user-groups` | ListGroupsForUser |
| `group-policy-listing` with `group-inline` | ListGroupPolicies |
| `group-policy-listing` with `group-managed-attachment` | ListAttachedGroupPolicies |
| `group-inline-policy` | GetGroupPolicy |
| `managed-policy` | GetPolicy |
| `managed-policy-version` | GetPolicyVersion |

**Out of scope:**
- user inline and attached policies;
- permissions boundaries, SCPs, RCPs, resource policies and session policies;
- live collection and URL decoding;
- policy grammar;
- any evaluation.

## 3. Input boundary

The whole bundle is rejected (`INPUT_ERROR`, exit 65) on any of the following:
- a schema violation;
- duplicate or undeclared ids;
- content on a non-successful response, or no content on a success;
- a wrong service, region or operation;
- an ARN of the wrong kind (group, user or policy);
- an ARN outside the request partition;
- a group or user ARN, or a customer managed policy ARN, outside the request account;
- a group or user name or path that does not match its ARN;
- a repeated listing item;
- an item of the wrong form (inline policies by name, managed policies by ARN);
- items, or `truncated: false`, without a fetched page;
- a path filter on an inline listing;
- a document path that is not a confined relative path.

The bounds are the M1 profile (`m1-default`): bundle, configuration and document bytes, document count and retention.

## 4. Normalisation rules

**Acquisition and freshness** follow M1 (FR08):
- `AccessDenied` during collection is `access-denied`, a coverage gap and never an IAM deny.
- A declared emulator gap is `error`.
- `not-found` on these identified subjects is `evidenced-absent`.
- Freshness compares the observation time with `analysisAsOf` and the per-class maximum age. An unknown time is never fresh.
- Only successful, fresh and in-scope observations are usable. Stale, time-unknown and post-analysis observations are kept in the artefact as history and used for nothing current.

**Scope.** An observation is out of scope if its request partition is not the scope partition, or if the account of its subject or listing owner is not a declared account. AWS managed policies (`aws` namespace) are checked on partition only. Out-of-scope observations are kept and influence nothing, and the summary counts them.

**Identities** reuse the M1 registry:
- groups by ARN and `AGPA…`, users by ARN and `AIDA…`, managed policies by ARN and `ANPA…`;
- different or unknown unique ids are never merged;
- several incarnations are ordered (`recreated`, earlier ones `superseded`) only with an evidenced absence between them;
- existence at the analysis time is `current` only with fresh presence and no later absence.

A `NoSuchEntity` from GetGroup, ListGroupPolicies, ListAttachedGroupPolicies or ListGroupsForUser is absence of the named group or user. A `NoSuchEntity` from GetGroupPolicy or GetPolicyVersion may concern the policy, the version or the owner, so no identity absence is inferred from it.

**References.** A listing's owner and its items are attributed to an incarnation by a pinned unique id, or otherwise by observation time (M1 rule). They are never attributed by name alone, and never across accounts. A pinned id that was not observed leaves the reference unattributed. The summary lists such inventories under `unattributed`. Group, user and policy aliases are scoped by partition and kind, so a group and a user with the same name are different identities.

**Inventories.** There is one inventory per owner incarnation: membership (GetGroup users), user groups (ListGroupsForUser), inline policies and managed attachments. Every observed group has all three group inventories, empty of parts if nothing was observed.

Each listing observation is a `part`:
- a part is usable only if it is successful and fresh;
- it is `complete` only with a fetched page, `IsTruncated` false and, for managed attachments, a `PathPrefix` of `/`;
- it is `incomplete` when truncated, when no page was fetched, or when filtered;
- it is `unknown` when the truncation was not recorded.

The completeness of the inventory follows the M1-R2 listing rule. Complete parts must agree, and no usable part may list an item outside them; otherwise the inventory is `contradicted`.

The `state` at the analysis time is decided in this order:

| State | When |
| --- | --- |
| `unknown` | the owner is not attributable |
| `owner-absent` | the owner is evidenced absent; observed items are history |
| `historical` | the owner incarnation was superseded |
| `conflicting` | the evidence contradicts itself |
| `unknown` | the owner's existence is unknown |
| `complete-empty` / `complete-non-empty` | a complete, current listing |
| `partial` | a usable but incomplete listing: the items are a lower bound |
| `unknown` | no observation, or the truncation was not recorded |
| `not-fresh` | only stale, time-unknown or post-analysis evidence |
| `acquisition-failed` | only access-denied, error or not-attempted |

Only `complete-empty` documents emptiness. Missing, partial, stale, failed or contradicted evidence is never reported as empty. The `applicability` of each inventory (`current`, `historical`, `unknown`) follows the M1-R1.1 contract.

**Contradictions** are unresolved: nothing is chosen. The following are recorded as `GroupConflict` entries:
- disagreeing complete listings, or a usable listing with an item outside the complete one;
- a user-side listing that names a group while the group's complete listing omits the user, and the converse;
- a fresh, successful GetGroupPolicy for an inline policy that a complete inline listing omits (as M1-R2.1);
- fresh "present" and "not-found" responses for one inline policy;
- two fresh, different documents for one inline policy, or for one version of one policy incarnation;
- contradictory default-version claims (rule below);
- **(pre-M4 R-2, as M1 `slot.presence`)** a current listing (fresh, successful, attributable, complete or partial) that names an inline policy, and a fresh, in-scope NoSuchEntity of GetGroupPolicy for that policy of the same owner incarnation, with no fresh successful response; or a current listing that attaches a managed policy, and fresh NoSuchEntity of GetPolicy for its ARN while no incarnation of the policy is attributable (AWS requires a managed policy to be detached before it can be deleted). The conflict (`policy-listing`) lists the listing observations and the NoSuchEntity observations; the inventory becomes `conflicting` and is never complete. Stale or time-unknown NoSuchEntity, acquisition failures and references that do not resolve to the owner incarnation are not contradictions: they stay `not-fresh`, `acquisition-failed` or unattributed.

**Policy attachments and documents.**
- **Inline items** carry `listed` (true when a listing names the item; false when only a direct observation does) and the document of a fresh, successful GetGroupPolicy of the same owner incarnation.
- **Managed items** carry the policy reference, the default version established by fresh evidence of the same policy incarnation, and the document of that exact version, also from fresh evidence of the same incarnation.
- **Default version (IAM-G-R1).** All fresh claims about the default version of one policy incarnation are collected before any decision: positive claims (GetPolicy `DefaultVersionId`, GetPolicyVersion `IsDefaultVersion: true`) and negative claims (GetPolicyVersion `IsDefaultVersion: false`). The default version is `conflicting` when the positive claims name more than one version, or when a version is both asserted and denied; the conflict lists every claim with its observations. It is `known` when exactly one version is asserted and none denies it, and `unknown` otherwise (no positive claim). The result does not depend on the order of the observations, and a GetPolicy observation is not needed for the conflict to be found.
- **Document evidence (IAM-G-R2).** Each document item (inline policy, default version of a managed policy) lists every in-scope observation of it in `observations`, each with its own status, freshness, disposition (`accepted`, `rejected`, `not-retained`, `no-document`, `not-found`, `not-obtained`) and, where it has one, its own raw and canonical reference. Two kinds of support are kept apart:
  - `canonical` and `canonicalEvidence`: the canonical content (RFC 8785) and the fresh observations that support it;
  - `raw`: one entry per exact byte sequence (SHA-256 of the bytes), with the files and only the observations that carried those bytes.
  Canonically equal documents with different bytes are one canonical content and several raw entries. No raw reference is attached to an observation that carried other bytes.
- **Document state.** `accepted` requires that every fresh, successful observation is accepted and that all have one canonical content. Fresh observations with different dispositions (for example one accepted and one rejected, not retained, or recorded without a document) are `mixed`, which is never complete and raises the blocker `document-dispositions-mixed`. Different canonical contents are `conflicting`. Rejected documents (for example duplicate keys) keep only their raw reference; documents that were not retained (missing, over the bound, path refused) keep neither. Non-current and failed observations stay in `observations` and do not support the canonical content or a raw entry.
- **Policy versions.** Every version observation is kept in `policyVersions` with `isDefaultVersion`, freshness and disposition. Non-default versions are history and are never used as the reviewed document.

**Blockers** are codes with subject and evidence:
- collection access denied, collection error, emulator gap;
- evidence not fresh;
- group identity unresolved, group existence unknown;
- membership unknown, partial or in conflict;
- member identity unresolved or not current, member outside the group account;
- policy inventory unknown, partial or in conflict, policy listing filtered;
- inline document unavailable, rejected document, mixed document dispositions;
- managed policy unresolved, default version unknown, policy version document unavailable;
- reference unresolved.

Inventories of historical owners produce no blockers. They are history, not gaps.

## 5. Access review summary

`access-review --fixture <dir> --config <file> [--output summary|evidence]` reads `group-bundle.json` and the document files, and prints the summary (or the full artefact). It writes nothing and publishes no run. The references it prints are computed exactly as the artefact store would compute them.

For each observed group incarnation, the summary gives:
- existence;
- membership state, members with their attribution, and `evidenceComplete` (complete and every member current);
- inline and managed inventory states and items, with document state, canonical digest and the raw digests of the exact representations;
- `inventoryComplete` and `documentsComplete`;
- the group's blockers.

The summary also gives:
- the unattributed inventories;
- the conflict count;
- `evidenceCoverage`: counts per state, membership and policy evidence completeness, review completeness, out-of-scope observations.

`decisionCoverage` is fixed at `not-assessed`. The summary also carries fixed limitations. Evidence coverage is a different measure from the authorisation decision coverage of M2b (47/146) and M3. This extension does not change decision coverage and does not claim to recover it.

## 6. Tests

| File | What it covers |
| --- | --- |
| `test/evidence/group-evidence.test.ts` | Synthetic unit, regression and property tests: complete inventory; empty versus unknown membership; truncated, unpaged and unrecorded truncation; access denied, throttled and not attempted; group not found; stale, time-unknown and post-analysis; stale-only group existence; disagreeing listings; item outside the complete listing; user-side against group-side, both ways; unlisted inline policy; conflicting inline documents; default version conflict; group recreation with historical membership; a member with a deleted user's id against the recreated user; unordered unique ids; a pinned id never observed; exact default version; stale version document; recreated managed policy versions; raw/canonical provenance with rejected and missing documents; `PathPrefix` filter; unknown policy inventory; membership and policy coverage kept separate; out-of-scope account and partition; cross-account member; group and user with the same name; the input boundary (12 cases); M1 and group validators not accepting each other; determinism (byte-identical repeat; order independence apart from raw provenance, fast-check); a property that no state is complete without a fresh, successful, untruncated listing and that missing evidence is never emptiness; schema conformance. |
| `test/application/access-review.test.ts` | The CLI on the committed fixture `test/fixtures/iam-group/review-a` against `review-a.expected.json`, written from this document before the first run. Also: determinism, the evidence output, usage and input errors, and the M1 semantic versions unchanged. |
| `test/evidence/group-evidence-corrections.test.ts` | IAM-G-R1: default-version claims in both orders, with and without a GetPolicy default (assert and deny one version, two asserted versions, consistent assert and deny, only denials, GetPolicy against GetPolicyVersion, stale GetPolicy); mapped-id equality of both orders; a fast-check property against the reconciliation rule. IAM-G-R2: canonically equal documents with different bytes; identical bytes in two files; order independence; accepted with rejected, not retained and document-less observations (mixed, not complete); non-current and failed observations kept; conflicting documents keep their own raw entries; managed version records keep their own raw reference; a fast-check property that `accepted` and `documentsComplete` follow the rule and raw entries are exact. |
| `test/evidence/group-listing-contradictions.test.ts` | Pre-M4 R-2: listed inline policy against fresh NoSuchEntity, both orders, complete and partial listing; stale NoSuchEntity, acquisition failure, unattributed NoSuchEntity and stale listing (no contradiction); listed policy with a document (unaffected); managed attachment against fresh NoSuchEntity of GetPolicy, stale, failed and recreated policy (no contradiction); a fast-check property over listing and direct evidence kinds. |
| existing suites | M1 ingestion, the M3 T1 demonstration and the M2a/M2b normative suites run unchanged; their results are compared in the evidence record. |

No membership was invented to improve a metric. Every state in the fixture follows from its observations.

## 7. Limitations and open items

- Synthetic offline evidence only. Real collection (FR34) stays NOT_RUN.
- Not a semantic input. No resolver, engine, verifier or transition reads group evidence. A future integration (for example, group policies as identity policies of their members) needs a separate review and a change to the authorisation support matrix.
- **L-F2 (from M3)** is addressed at the request level by the pre-M4 correction R-1 (conclusion rules 0.3.0). It is unrelated to group evidence.
- Two rule sets. The listing and freshness rules mirror M1 in a separate component. The identity registry is shared; the listing rule is reimplemented and covered by its own tests.
- Assumptions A-G1 to A-G4 (section 2).
- **Accepted limitation (pre-M4 R-4).** A fresh, successful `group-members` page (GetGroup) pinned to a group id is not evidence that the group exists: existence comes only from `group` observations. A group observed only stale, with a fresh member page, therefore has `unknown` membership. This is conservative; no existence inference rule is introduced (pre-M4 decision).
- Gates. G4-B, ST03, NFR14 and M-S2 remain conditional PARTIAL. RTM entries are updated only at demonstrated scope.
