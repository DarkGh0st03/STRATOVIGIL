# M2a capability and support matrix: @actsecurity/iam-simulate 0.1.214

| Field | Value |
| --- | --- |
| Evaluator | `@actsecurity/iam-simulate@0.1.214`, with `iam-policy@0.1.127`, `iam-utils@0.1.105` and `iam-data@0.22.202612021` (lockfile) |
| Source commit tested | pre-publication history (not published) |
| Vectors | frozen v0.1, SHA-256 `2eebc9b3…cd810`, frozen before the first execution |
| Evidence | M2a run records (not published); `npm run test:conformance` re-runs the frozen vectors |
| Scope | only what the vectors exercise: synthetic accounts; SQS, S3 GetObject, KMS Decrypt, STS AssumeRole, IAM GetUser; IAM users and role sessions as principals |

Counts cover the 112 scored vectors. RES-04, where the documentation is
ambiguous, and UNK-09, which tests an optional capability, are run but not
scored.

| Mapping | PASS | FAIL | MISMATCH | UNSUPPORTED | ERROR |
| --- | --- | --- | --- | --- | --- |
| frozen (section 2 as committed before execution) | 103 | 9 | 0 | 0 | 0 |
| amendment A1 (evaluator adds RCPFullAWSAccess itself) | 107 | 5 | 0 | 0 | 0 |

## 1. Mandatory capabilities (MUST)

| Id | Capability | Vectors (scored) | Result (A1) | Verdict | Required adapter protection |
| --- | --- | --- | --- | --- | --- |
| C1 | Strict concrete decisions with explicit context | 40 | 40 PASS | **Supported** in scope | — |
| C2 | Absent vs unknown context | 19 | 19 PASS | **Supported** through Discovery with explicit knowledge constraints | P1 |
| C3 | Identity policies | 2 (+ used in most others) | PASS | **Supported** | — |
| C3 | Resource policies, including KMS key-policy and role-trust exceptions | 17 | 16 PASS, 1 FAIL (SESS-04) | **Supported, one defect** (see C3 session) | P2 |
| C3 | Permissions boundary, including user, role and session ARN grants | 8 | 8 PASS | **Supported** | — |
| C3 | Session policies | 6 | 5 PASS, 1 FAIL (SESS-04) | **Partially supported**: a resource policy that names the session ARN is wrongly limited by the session policy | P2 |
| C3 | SCPs (every-level Allow, Deny, never grants) | 4 | 4 PASS | **Supported** | P3 (management account) |
| C3 | RCPs | 4 | 4 PASS (A1); 4 FAIL with the frozen mapping (input rejected, no decision) | **Supported** with the evaluator's input contract | P4 |
| C3 | VPC endpoint policies | 4 | 4 PASS | **Supported** | — |
| C4 | Same-account vs cross-account | 18 | 18 PASS | **Supported** in scope | — |
| C5 | Condition operators and set operators | 38 | 38 PASS | **Supported**: String, IfExists, Null, Numeric, Date, IP, Bool, ARN; OR/AND/NOR; ForAnyValue/ForAllValues; absent keys | — |
| C6 | Errors and unsupported input distinguishable | 11 | 7 PASS, 4 FAIL | **Partially supported**: invalid Effect, misspelt element, wrong types, unknown action, Principal in an identity policy and inapplicable context keys are reported. An unknown operator, a malformed principal, a resource statement without Principal and duplicate keys are **not** reported, and two of them are fail-open (D1, D6) | P5, P6 |

## 2. Preferred and optional capabilities

| Id | Capability | Result | Verdict |
| --- | --- | --- | --- |
| C7 | Decisive statement attribution (STRONGLY PREFERRED) | 9 of 9 vectors with an expected decisive statement: correct Sid and policy class through `getGrantReasons` and `getDenialReasons` (A1). With the frozen mapping, RCP-01 has none, because the input was rejected | **Supported** in scope |
| C8 | Discovery residual conditions (OPTIONAL) | UNK-09 (unscored): the residual names `StringEquals aws:PrincipalTag/team ["blue"]` | **Supported** in scope, diagnostic |
| — | iam-lens diversity | not installed; it depends on iam-simulate itself | **Not independent** (`IDENTITY_AND_LICENCE_GATE.md` §5) |

## 3. Failures

| Vector | Expected (AWS docs) | Observed | Direction | Cause |
| --- | --- | --- | --- | --- |
| SESS-04 | Allow: a resource policy naming the session ARN is not limited by the session policy (IAM User Guide, "Session policies") | ImplicitlyDenied | **under-reports access** | the default authorizer returns the session-policy denial before it considers a direct session-ARN grant. Control D3: without the session policy, the same request is allowed |
| ERR-03 | Error (unknown operator) | ImplicitlyDenied | the operator never matches. In a Deny it is **fail-open** (D1: Allow + Deny with `StringEqualsSometimes` → Allowed; control D2 with `StringEquals` → ExplicitlyDenied) | no operator validation |
| ERR-07 | Error (principal `not-an-arn`) | ImplicitlyDenied | an invalid principal is evaluated. D5: `…:usr/alice` with a matching Allow → Allowed | no principal syntax validation |
| ERR-09 | Error (resource statement without Principal) | ImplicitlyDenied | the statement matches no principal. As a Deny it is **fail-open** (D6 → Allowed) | no Principal-required validation for resource policies |
| ERR-10 | Error (duplicate key in a statement) | Allowed | JSON parsing keeps the last duplicate (`Effect: Allow`) | below the evaluator: it receives parsed objects |
| RCP-01–04 (frozen mapping only) | Deny/Allow as documented | `policy.errors` | no decision (fail-safe) | input-model incompatibility; resolved by amendment A1 |

## 4. Adapter protections required before production use

> **Superseded at review** by the acceptance obligations P1–P8 (a review
> record, not published), which sharpen P1, P2, P4, P5, P7 and P8 and
> allocate them to M1 and M2b. The table below is kept as
> the M2a record. It must not be read as implemented protections, nor as a
> claim that the MUST requirements are satisfied.

These are conditions on the future production adapter. M2a does not
implement them; it only records them.

| Id | Protection | Covers |
| --- | --- | --- |
| P1 | Never call Strict mode when any condition key relevant to the request has unknown presence or value. Use Discovery with explicit `discoveryContextKeyConstraints` for **every** referenced key, including known ones, so that no key falls back to the evaluator's unconstrained default. Map a conditional Allow, or any ignored condition, to UNKNOWN (outcome mapping, section 3) | C2 |
| P2 | When a session policy is present and the resource policy has an Allow statement naming the session ARN (or matching the session principal), return UNKNOWN instead of the evaluator's Deny, until upstream fixes the defect and a vector confirms it | SESS-04 |
| P3 | Do not pass SCPs for principals in the management account, and do not pass SCPs for service-linked roles. The evaluator's input cannot express these AWS exemptions | SCP scope |
| P4 | Pass only customer RCPs; the evaluator adds RCPFullAWSAccess. Treat any `policy.errors` as Error (UNKNOWN), never as Deny | RCP input |
| P5 | Validate policies before evaluation, with local syntax checks only: condition operators against the documented operator list (with the `IfExists` suffix and the `ForAnyValue:` / `ForAllValues:` prefixes); Principal required in resource-based policies and forbidden in identity-based policies; principal ARN grammar. Any violation gives Error (UNKNOWN) | ERR-03, ERR-07, ERR-09, D1, D5, D6 |
| P6 | Parse policy JSON with duplicate-key detection, before converting it to objects | ERR-10 |
| P7 | Record `ignoredContextKeys` and report every supplied key that was dropped (it was reported correctly in KEY-01). A dropped key that a policy references must be visible in the result | KEY-01 |
| P8 | Re-run `npm run test:conformance` whenever the evaluator, `iam-policy`, `iam-utils` or `iam-data` changes. The observed baseline fails on any change of behaviour | NFR14 |

## 5. Not covered (no claim)

- anonymous, federated, service and AWS-account-root principals;
- S3 ACLs, Block Public Access, object ownership and access points;
- service-specific authorizers beyond STS, KMS and the default authorizer
  (S3 was exercised only through GetObject);
- RCP applicability per service, AWS-managed KMS keys, and the RCP and SCP
  exemptions listed in section 4;
- malformed values in typed operators (no documented oracle);
- wildcard resources in requests (`resultType: 'wildcard'`);
- policy variables, `Version: 2008-10-17`, NotPrincipal;
- MFA, session tags and transitive tag keys beyond plain string keys;
- performance, resource limits and worker isolation (M-S2, later
  milestones).
