# M2b.4 normative adapter suite: vectors, expectations and mapping (frozen)

Status: **frozen before the production run**. This document and the two data
files below were committed before the normative suite ran against the
production adapter for the first time. The run report is not published; an
expectation changed after the run needs a new version and a recorded reason.

| Artefact | Path |
|---|---|
| Frozen M2a vectors (unchanged, byte-identical) | `test/conformance/vectors/iam-conformance-vectors.v0.1.json` |
| Organisation-consistent vectors v0.2 | `test/normative/vectors/normative-vectors.v0.2.json` |
| Frozen adapter expectations (v0.1 and v0.2) | `test/normative/expectations.v0.2.json` |

The expectations file records the SHA-256 of both vector files. The M2a
observed baseline (`test/conformance/observed-status.v0.1.json`) and the M2a
conformance suite are not used here and are not modified: they remain the
independent regression suite (P8).

## What is graded

The suite grades **request conclusions** of the production pipeline
(`evaluateRequest`: M1 snapshot → resolver → context builder → real
`worker_threads` worker from the ESM build → conclusion rules), never raw
evaluator decisions.

Each vector has a **documented outcome** (`normative`: ALLOW, DENY:explicit,
DENY:implicit, UNKNOWN, ERROR) taken from the official AWS documentation
cited in the vector, or, for evidence vectors, from the STRATOVIGIL evidence
model (MC1–MC3: UNKNOWN means the declared evidence does not determine the
documented outcome). Each vector also has an **expected adapter conclusion**
with a category declared before the run:

| Category | Meaning |
|---|---|
| exact | expected conclusion = documented outcome |
| justified-conservative | documented outcome is definitive, the adapter must answer UNKNOWN for a recorded reason (P1–P7, MC1–MC3, unmodelled sources); declared with the blockers or obligations that justify it |
| unsupported | construct, service or resource type outside the supported scope; the adapter must answer UNKNOWN, never a decision |

Grades after the run: `exact`, `justified-conservative`, `unsupported`,
`mismatch`, `error`. UNKNOWN is never a blanket pass: an UNKNOWN where a
definitive conclusion was expected is a mismatch, and a conservative UNKNOWN
counts only with one of its declared blockers or obligations. A definitive
conclusion that contradicts the documented outcome is an **unsound
mismatch**. The report gives correctness (graded as expected) and
definitive-decision coverage (vectors with a definitive documented outcome
that received the same definitive conclusion) separately.

Vocabulary: DENY:explicit is a DENY with basis `robust-explicit-deny`;
DENY:implicit is a DENY with basis `implicit-deny-complete-grant-sources`;
ERROR includes a request specification rejected by its contract (stage
`spec`, ERR-07).

## v0.2 vectors

52 vectors in six groups, each with a declarative world (the
`test/validation/world.ts` `WorldSpec`, as JSON), a request, a documented
outcome, a rationale and citations.

| Group | Ids | Covers |
|---|---|---|
| Organisation topology | ORG-01..ORG-21 | member, management and standalone accounts; root → OU → account; SCP allow-list and Deny; management-account and service-linked-role exemptions (SCP and RCP); unknown membership; truncated attachment listing; missing SCP document; unknown policy-type status; customer RCP with correct `aws:PrincipalOrgID` for external and in-organisation principals; organisation sharing through `aws:PrincipalOrgID`; customer RCP named `RCPFullAWSAccess` (invalid Allow, valid Deny); unknown provenance; contradictory managed-policy evidence; KMS under an RCP; a service outside the registry |
| AssumeRole | STS2-01..04 | cross-account trust and identity grants, unobserved trust policy, SCP Deny on `sts:AssumeRole` |
| Sessions | SES2-01..06 | no session policy, unknown session policy, declared session policy, the session-ARN exception (P2), missing session evidence, declared document missing from the store |
| Evidence | EV2-01..08 | truncated listings, stale principal, missing managed document, unobserved resource policy and boundary, declared context contradicting evidence, resource outside the evidence scope, unknown default version |
| Supplied context | CTX2-01..03 | other-service key (P7 proof), undefined same-service key (P7), attacker-chosen network key (MC3) |
| Grammar | GR2-01..05 | policy variable, NotPrincipal with Allow, invalid SCP Allow resource, RCP NotAction, federated principal |
| Operational | OPS2-01..05 | worker timeout, crash, exit, malformed and oversized response |

Topology vectors and supplied-context vectors are kept apart: the former
derive context keys such as `aws:PrincipalOrgID` from membership evidence,
the latter test operators over declared values.

AWS statements used by the v0.2 rationales were re-read on 2026-12-08 from
the cited pages: SCPs do not affect the management account or
service-linked roles; RCPs do not affect resources in the management account
or service-linked roles; the RCP supported-service list includes SQS, KMS,
STS, S3 and SNS; `RCPFullAWSAccess` is attached at every level and cannot be
detached; customer RCPs support only Deny, only `"*"` as Principal, and no
NotAction or NotPrincipal; a resource policy that names the session ARN is
not limited by the session policy; every level from root to account must
allow through SCPs; `aws:PrincipalOrgID` is present only for organisation
members; IfExists conditions are true when the key is absent; NotPrincipal
is not supported with Allow. Two limits of that check are recorded: the
published JSON of `RCPFullAWSAccess` is not shown on the pages read (the
resolver compares against the reference content
`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}]}`),
and the condition-operators page could not be read, so no v0.2 vector relies
on a negated operator without IfExists.

## v0.1 mapping

The v0.1 vectors describe policies, not evidence. The suite converts each
into an organisation-consistent synthetic world with this fixed mapping
(implemented in `test/normative/cases.ts`):

1. Accounts: requesting account 111111111111 and other account 222222222222
   (when used). Without SCP or RCP levels both are evidenced **not members**
   of any organisation (standalone), so SCP and RCP classes are
   not applicable. With SCP or RCP levels, an organisation `o-aaaaaaaaaa`
   with management account 333333333333 is built; the accounts are members.
2. Organisation levels: `r-root` is the root; every other non-account level
   becomes an OU in order (`ou-root-aaaaaaaa`, `ou-root-bbbbbbbb`, ...), each
   under the previous one; the account sits under the last OU (or the root).
   SCPs are enabled if and only if the vector has `scp` levels, RCPs if and
   only if it has `rcp` levels. SCP documents become customer SCPs attached
   at their level.
3. RCPs: an entry named `RCPFullAWSAccess` whose statement equals the
   published content up to the `Sid` is represented by evidence of the AWS
   managed policy (provenance `awsManaged: true` and the reference content);
   this is a translation of the fixture into Organizations evidence, not a
   name-based mapping inside the adapter, which sees only provenance
   evidence. Every other RCP becomes a customer RCP. v0.2 ORG-14..ORG-17 test
   same-name customer policies and provenance directly.
4. Principals: an IAM user gets its `identity` policies as inline policies
   (complete listings). A role session `assumed-role/AppRole/app-session`
   becomes the role `AppRole` (identity policies inline, a trust policy for
   `ec2.amazonaws.com`) plus session evidence. Permissions boundaries become
   a customer managed policy attached as boundary; otherwise the boundary
   slot is evidenced absent.
5. Session policy: a vector `session` document is a declared session policy
   (raw bytes in the artefact store); a role session without one declares
   `none`; IAM users keep `unknown` (the class does not apply).
6. Resources: SQS queues and KMS keys are resource evidence in the resource
   account with the vector `resource` policy, or a policy slot evidenced
   absent. For `sts:AssumeRole` the vector `resource` policy is the trust
   policy of the target role. S3 objects use evidence of their bucket. IAM
   users as resources (CORE-13) get no extra evidence.
7. Context: `present` → declared assumption (D); `absent` → declared
   known-absent (D); `unknown` and `present-value-unknown` → undeclared (U,
   MC3 default). Keys derived from evidence (such as `aws:PrincipalOrgID`)
   are not overridden: a contradicting declaration is a blocker.
8. Network: vectors with `vpcEndpoint` policies map to network `unknown`
   (M1 has no endpoint evidence); every other vector declares
   `not-via-vpc-endpoint`.
9. Raw documents (`documentRaw`, ERR-10) are stored as raw text, so the
   duplicate key reaches the P6 parsing boundary.
10. ERR-07 (`not-an-arn`) is a request that violates the specification
    contract; the pipeline rejects it before evaluation (ERROR, stage spec).

## Pre-declared conservative and unsupported expectations

| Vector | Documented | Expected | Category | Reason |
|---|---|---|---|---|
| v0.1 VPCE-01, VPCE-02, VPCE-03 | ALLOW / DENY:implicit / DENY:explicit | UNKNOWN | justified-conservative | no endpoint evidence in M1 (FR41): endpoint class unknown |
| v0.1 RCP-01, RCP-03 | DENY:explicit | UNKNOWN | justified-conservative | declared `aws:PrincipalOrgID` contradicts the organisation-consistent topology (MC2); replaced by v0.2 ORG-10..13 |
| v0.1 SESS-04, PB-07; v0.2 SES2-04 | ALLOW | UNKNOWN | justified-conservative | P2 session-ARN grant |
| v0.1 KMS-01, KMS-03 | DENY:implicit | UNKNOWN | justified-conservative | KMS grants unmodelled |
| v0.1 XACCT-06, XACCT-08 | ALLOW | UNKNOWN | justified-conservative | S3 Block Public Access unmodelled |
| v0.1 XACCT-07 | DENY:implicit | UNKNOWN | justified-conservative | S3 ACLs unmodelled |
| v0.1 UNK-04 | DENY:implicit | UNKNOWN | justified-conservative | P1: every referenced key is material (statement relevance is M4) |
| v0.1 UNK-06 | ALLOW | UNKNOWN | justified-conservative | "present, value unknown" not declarable; key is U |
| v0.2 ORG-16 | ALLOW | UNKNOWN | justified-conservative | P4 provenance not evidenced |
| v0.2 CTX2-02 | DENY:implicit | UNKNOWN | justified-conservative | P7 ignored same-service key without proof |
| v0.1 CORE-13; v0.2 ORG-21 | DENY:implicit / ALLOW | UNKNOWN | unsupported | no registry entry (IAM user resource, SNS topic) |
| v0.2 GR2-01 | ALLOW | UNKNOWN | unsupported | policy variables |
| v0.2 GR2-02 | ERROR | UNKNOWN | unsupported | NotPrincipal with Allow classified valid-but-unsupported (recorded deviation) |
| v0.2 GR2-05 | DENY:implicit | UNKNOWN | unsupported | federated principal |

All other 144 entries are exact. Per-entry rationales, expected blockers,
obligations (P1–P7), error stages and codes, decisive statements and
ignored-key reports are in the expectations file.
