# M2b-R normative erratum v0.2.1 and supplement v0.3 (frozen)

Status: **frozen before the M2b-R normative run**. This document and the two
data files below were committed before the normative suite ran against the
corrected adapter (review corrections M2b-R1..R4). The run record is not
published; an expectation changed after the run needs a new version and a
recorded reason.

| Artefact | Path | SHA-256 |
|---|---|---|
| Frozen M2a vectors (unchanged) | `test/conformance/vectors/iam-conformance-vectors.v0.1.json` | `2eebc9b3534ef0dc650c1f26064b664820dde8266a189e3ddae9b2b8c03cd810` |
| v0.2 vectors (unchanged) | `test/normative/vectors/normative-vectors.v0.2.json` | `d2b67b03d6a3df496540962b0c9471c4fcf37130992a7fd98ac3f870f7491323` |
| v0.2 expectations (unchanged, the base of the erratum) | `test/normative/expectations.v0.2.json` | `9c865a33ae3206d037ef68f5082682cd223dd72ea08ea4bd46db9fed41d5f88a` |
| Supplementary vectors v0.3 (new) | `test/normative/vectors/normative-vectors.v0.3.json` | `b6fe51f72990cc406033b655382dde2dfeab5a89843e907b811c2019b9d926a7` |
| Erratum v0.2.1 and supplement expectations (new) | `test/normative/expectations.v0.2.1.json` | `707022f0ad0961a9135ba2f576dbf5b1b23a5017f7d1368f4f402952b3a0a165` |

Nothing earlier is edited: the v0.1 and v0.2 vectors, the v0.2 expectations,
[NORMATIVE_SUITE.md](NORMATIVE_SUITE.md), the M2b run report,
the M2b evidence set and the M2a observed-behaviour baseline stay as they
are. The erratum file names its base by digest and records every change as
an override with its previous expectation, its kind, the finding and the
reason.

## 1. Kinds of change

| Kind | Meaning |
|---|---|
| erratum | a v0.2 expectation that was wrong or incomplete when frozen; the documented outcome is unchanged |
| rule-change | a v0.2 expectation that was right for the M2b rules but changes under the corrected coverage rules M2b-R1..R4; a lost decision is reported, never recovered by fabricated evidence |

The documented outcome (`normative`) of a v0.1 or v0.2 vector is never
changed. Coverage losses caused by the corrected rules are therefore visible
as UNKNOWN answers to vectors whose documented outcome is definitive.

## 2. Errata (3)

| Vector | v0.2 expectation | v0.2.1 expectation | Reason |
|---|---|---|---|
| v0.1/PB-07 | UNKNOWN, justified-conservative (P2, `session-arn-grant`) | ALLOW, exact | the documented ALLOW was right; the expectation assumed a session policy, but PB-07 declares none, so P2 does not apply |
| v0.2/GR2-02 | UNKNOWN, unsupported (P5 blocks) | ERROR, exact, stage `policy-validation`, code `notprincipal-allow`, P5 error | NotPrincipal with Effect Allow is not supported by AWS (IAM-NOTPRIN): an invalid policy, consistent with the documented ERROR. Valid NotPrincipal cases (Effect Deny) are kept separately: v0.3 NP-01, NP-02 |
| v0.2/ORG-20 | ALLOW, exact | UNKNOWN, justified-conservative, any of `deny-sources-incomplete`, `inherited-deny-possible` | the incomplete-evidence case is preserved: no KeyManager evidence, so RCP applicability to the key is unknown. The variant with explicit CUSTOMER evidence is v0.3 ORG-20a (IAM user) and ORG-20b (IAM role) |

## 3. Rule changes (76)

### M2b-R1: IAM group-derived permissions (72)

M1 has no evidence of IAM group membership or group policies. The resolver
now reports an `identity-group` class for IAM users: applicable, grant- and
deny-capable, completeness unknown. For IAM roles and role sessions the class
is not applicable (groups contain only users, IAM-GROUPS). The derivation,
applied mechanically to every v0.1 and v0.2 vector whose caller is an IAM
user (`:user/`) and not already changed above:

1. v0.2 expected ALLOW → UNKNOWN, justified-conservative, any of
   `inherited-deny-possible`. Obligations recorded for the ALLOW are no
   longer expected.
2. v0.2 expected DENY:implicit → UNKNOWN, justified-conservative, any of
   `inherited-grant-possible`, except where the implicit DENY does not depend
   on group information:
   - complete SCP filter, expected basis `implicit-deny-complete-filter`:
     v0.1/SCP-02, v0.2/ORG-03;
   - required trust or resource grant missing, expected basis
     `implicit-deny-required-resource-grant`: v0.1/STS-01 (trust policy does
     not name the caller), v0.2/ORG-13 (cross-account queue policy shared
     only within the organisation).
   These four keep DENY:implicit exact, with the basis as an added check.
3. DENY:explicit, ERROR and UNKNOWN expectations are unchanged: a robust
   explicit Deny cannot be undone by an inherited Allow, and the other
   UNKNOWN reasons still hold.

Result: 39 ALLOW and 29 DENY:implicit expectations become UNKNOWN; 4
DENY:implicit expectations stay, with the basis recorded.

### M2b-R2: condition-key applicability (3)

| Vector | Change | Reason |
|---|---|---|
| v0.1/KEY-01 | DENY:implicit exact (P7 satisfied) → UNKNOWN, any of `ignored-context-key`, P7 blocks | the prefix-only proof of irrelevance of `s3:prefix` is removed; no cited rule establishes its absence from an SQS request |
| v0.2/CTX2-01 | ALLOW exact (P7 satisfied) → UNKNOWN, any of `ignored-context-key`, `material-unknown-key`, P7 blocks | as KEY-01, for a Deny conditioned on `s3:prefix` |
| v0.2/CTX2-02 | UNKNOWN (`ignored-context-key`, P7 blocks) → UNKNOWN, any of `context-inconsistent-with-key-applicability` | key applicability 0.1.0 documents the absence of `sqs:` keys (SAR-SQS lists none); the vector declares the key present, which contradicts the rule and is a blocker (MC2) |

### M2b-R4: action scope (1)

| Vector | Change | Reason |
|---|---|---|
| v0.1/CORE-10 | DENY:implicit exact → UNKNOWN, unsupported, any of `action-not-supported`, `inherited-grant-possible` | registry 0.2.0 supports exact actions only; `sqs:DeleteQueue` is not a supported request context |

M2b-R3 changes no v0.1 or v0.2 expectation: the only declared attacker
choice (v0.2/CTX2-03, `aws:SourceIp`) was already expected UNKNOWN with P1
blocking.

## 4. Supplement v0.3 (27 vectors)

New vectors for R1..R4, the valid NotPrincipal cases and the ORG-20
variants, in the v0.2 world format; a resource may carry `attributes`
(`KeyManager`). A vector may carry `hiddenState`: a true state that the M1
evidence model cannot represent (group membership). Its documented outcome
follows that state; the adapter sees only the world. An ALLOW for R1-01 or
an implicit DENY for R1-02 would be graded unsound.

| Vector | Title | Documented | Expected | Category | Declared blockers / checks |
|---|---|---|---|---|---|
| R1-01 | IAM user with an identity Allow; a group policy of the user denies (membership not in the evidence) | DENY:explicit | UNKNOWN | justified-conservative | any of `inherited-deny-possible` |
| R1-02 | IAM user without identity policies; a group policy of the user allows (membership not in the evidence) | ALLOW | UNKNOWN | justified-conservative | any of `inherited-grant-possible` |
| R1-03 | IAM user with an identity Allow and an identity explicit Deny | DENY:explicit | DENY:explicit | exact | decisive identity#NoSend |
| R1-04 | IAM user in a member account; SCP allow-list at the OU excludes SQS | DENY:implicit | DENY:implicit | exact | basis `implicit-deny-complete-filter` |
| R1-05 | IAM user of another account assumes a role whose trust policy names a different principal | DENY:implicit | DENY:implicit | exact | basis `implicit-deny-required-resource-grant` |
| R1-06 | Negative control: IAM role with an identity Allow (roles cannot be group members) | ALLOW | ALLOW | exact | decisive identity#AllowSend |
| R1-07 | Negative control: IAM role without identity policies (roles cannot be group members) | DENY:implicit | DENY:implicit | exact | basis `implicit-deny-complete-grant-sources` |
| R2-01 | Allow conditioned on the cross-service key ec2:SourceInstanceArn, no evidence or declaration | UNKNOWN | UNKNOWN | exact | any of `material-unknown-key` |
| R2-02 | Deny conditioned on the cross-service key ec2:SourceInstanceArn, no evidence or declaration | UNKNOWN | UNKNOWN | exact | any of `material-unknown-key` |
| R2-03 | Allow conditioned on the cross-service key lambda:SourceFunctionArn, declared present by assumption | ALLOW | UNKNOWN | justified-conservative | any of `ignored-context-key` |
| R2-04 | Allow conditioned on an sqs: key; Amazon SQS defines no service-specific condition key | DENY:implicit | DENY:implicit | exact | basis `implicit-deny-complete-grant-sources` |
| R2-05 | Deny conditioned on an sqs: key; Amazon SQS defines no service-specific condition key | ALLOW | ALLOW | exact | decisive identity#AllowSend |
| R2-06 | Allow conditioned on s3:prefix in an SQS request, no declaration (applicability not established by a cited rule) | DENY:implicit | UNKNOWN | justified-conservative | any of `material-unknown-key`, `ignored-context-key` |
| R3-01 | RoleSessionName chosen by the caller within its documented domain matches the trust condition | ALLOW | ALLOW | exact | conditional |
| R3-02 | RoleSessionName declared as an attacker choice outside the documented domain | UNKNOWN | UNKNOWN | exact | any of `material-unknown-key` |
| R3-03 | sts:ExternalId declared as an attacker choice without a catalog rule | UNKNOWN | UNKNOWN | exact | any of `material-unknown-key` |
| R3-04 | aws:SourceVpce declared as an attacker choice (network key) in an Allow condition | UNKNOWN | UNKNOWN | exact | any of `material-unknown-key`, `deny-sources-incomplete` |
| R3-05 | RoleSessionName declared as an assumption (not an attacker choice) matching the trust condition | ALLOW | ALLOW | exact | conditional |
| R4-01 | sqs:DeleteQueue: an action outside the supported request contexts | ALLOW | UNKNOWN | unsupported | any of `action-not-supported` |
| R4-02 | kms:Encrypt: an action outside the supported request contexts | ALLOW | UNKNOWN | unsupported | any of `action-not-supported` |
| R4-03 | kms:Decrypt on a standalone key: IAM authorization only, with recorded limitations | ALLOW | ALLOW | exact | scope: "key state is not evaluated"; decisive identity#AllowDecrypt |
| R4-04 | sqs:SendMessage: IAM authorization only; producer KMS permissions not evaluated | ALLOW | ALLOW | exact | scope: "kms:GenerateDataKey"; decisive identity#AllowSend |
| R4-05 | Two attached documents with different raw bytes and the same canonical form | ALLOW | ALLOW | exact |  |
| NP-01 | Valid NotPrincipal with Effect Deny in the queue policy; the caller is not excluded | DENY:explicit | DENY:explicit | exact | decisive resource#DenyAllButBob |
| NP-02 | Valid NotPrincipal with Effect Deny in the queue policy; the caller is the excluded user | ALLOW | UNKNOWN | justified-conservative | any of `inherited-deny-possible` |
| ORG-20a | ORG-20 with KeyManager CUSTOMER evidence; caller the IAM user of ORG-20 | ALLOW | UNKNOWN | justified-conservative | any of `inherited-deny-possible` |
| ORG-20b | ORG-20 with KeyManager CUSTOMER evidence; caller an IAM role with the same identity policy | ALLOW | ALLOW | exact |  |

## 5. Additional checks

The erratum adds three optional expectation fields, checked only where
present: `denyBasis` (the exact basis of a DENY), `conditional`
(`conditions.conditional` of the conclusion: bound to declared assumptions
or permitted attacker choices) and `scopeIncludes` (substrings of the scope
limitations). The grader treats a failed check as a mismatch, as for
obligations and blockers.

## 6. Gradings and reporting commitments

The run reports three gradings of the same conclusions:

| Grading | Vectors | Expectations |
|---|---|---|
| v0.2.1 (the corrected normative result) | v0.1, v0.2, v0.3 (193) | base + all changes; supplement for v0.3 |
| errata-only | v0.1, v0.2 (166) | base + errata only: rule-change effects appear as deviations |
| v0.2 (historical) | v0.1, v0.2 (166) | the unchanged base |

For the v0.2.1 grading the report gives corrected agreement, unsound
conclusions, conservative fallbacks (justified-conservative and unsupported),
decision coverage (definitive documented outcomes answered with the same
definitive conclusion) and every remaining mismatch with its reason, and a
table of every vector whose conclusion differs from the M2b run.
A prediction above that the run does not confirm stays a visible deviation;
it is not corrected by editing this erratum.
