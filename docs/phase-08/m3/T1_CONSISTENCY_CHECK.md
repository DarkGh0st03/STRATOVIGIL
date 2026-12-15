# T1 source and fixture consistency check (M3.1)

8 December 2026. Written and committed **before any run of the M3 engine
(`validate`) or verifier (`verify`)**. Subject: the T1 reference labels v0.1
(a review record, not published; restated in the normative fields of
`test/fixtures/m3/expected-outcomes.v0.1.json`) and the synthetic fixtures
`test/fixtures/m3/t1a`–`t1d`. Labels are not changed by this document; any
contest would go to review as a separate erratum before testing.

The only code run so far on these fixtures is the M1 `ingest` command
(unchanged since M2b), to confirm that the fixtures normalise into the
intended evidence states. No M2b request evaluation, M3 validation or
verification was run.

## 1. Sources re-read (2026-12-08)

The cited pages were re-read on 2026-12-08. Findings, paraphrased:

| # | Source | Statement checked | Result |
|---|---|---|---|
| S1 | STS AssumeRole API reference, request parameters | `RoleSessionName`: length 2–64, pattern `[\w+=,.@-]*`; `DurationSeconds`: 900–43200 | consistent with catalog rule `assume-role/role-session-name`; fixed request uses `t1-target-session` and 900 s |
| S1 | same, role chaining | a session obtained by role chaining is limited to one hour; a larger `DurationSeconds` makes the call fail | the T1 callers are role sessions, so the request is chaining; 900 s is within the bound |
| S1 | same, permissions | cross-account: the role must trust the caller's account and the caller needs an identity policy allowing `sts:AssumeRole` on the role ARN; same account: a resource-based grant to a principal of the same account needs no identity policy | T1a and T1d give the caller an identity grant anyway, so their labels do not depend on the same-account rule (note N1) |
| S2 | IAM cross-account evaluation logic | a cross-account request needs an Allow in the requester's identity policies and in the resource-based policy; allowed only if both evaluations allow; the role trust policy is the resource-based policy for AssumeRole | supports T1b: the trust policy must grant |
| S3 | IAM global condition keys, `aws:PrincipalOrgID` | the key is in the request context only if the principal belongs to an organisation | T1a: present (A is a member of O); T1b: absent (X evidenced standalone); T1c: unknown (membership not collected) |
| S4 | IAM condition operators | a condition on a key absent from the request context does not match (except `...IfExists` and `Null`); `StringEquals` is exact and case-sensitive | T1b: `StringEquals aws:PrincipalOrgID` is false, the only trust statement does not grant |
| S5 | IAM policy evaluation (enforcement code) | an explicit Deny in any applicable policy overrides any Allow | T1d |
| S6 | Organizations RCP overview | AWS STS is in the list of services that support RCPs; RCPs attach to the root, OUs and accounts | RCP class applies to `sts:AssumeRole` on a role of A |
| S6 | Organizations SCP evaluation | SCPs of member accounts filter principals; they do not apply to the management account | A is a member, M is distinct; SCPs of A apply in T1a/T1d; X standalone in T1b has no SCPs |
| S7 | Organizations `Organization` data type | organisation id `o-` followed by 10–32 lowercase letters or digits | `o-lab0001000` conforms |
| S8 | IAM Principal element | `"Principal": "*"` and `{"AWS": "*"}` are equivalent; AWS strongly discourages a wildcard principal, especially in trust policies, unless restricted by conditions; role principals and role session principals are distinct | the T1 trust is a deliberately synthetic lab policy restricted by `aws:PrincipalOrgID` (note N2) |

No statement in the sources contradicts a T1 label.

## 2. Fixture mapping

Common to all four fixtures:

- partition `aws`; A = `111111111111` member of O = `o-lab0001000` under
  OU `ou-lab0-aaaaaaaa` (path root `r-lab0` → OU → A); management account
  M = `333333333333`, distinct from A;
- SCP and RCP policy types enabled (complete policy-type listing);
  `FullAWSAccess` (`p-FullAWSAccess`, AWS managed) and `RCPFullAWSAccess`
  (`p-RCPFullAWSAccess`, AWS managed, content verified by the resolver, P4)
  attached at root, OU and A, each listing complete; no other SCP or RCP;
- target role `arn:aws:iam::111111111111:role/t1-target` (unique id
  `AROAT1TARGET00000001`): trust policy with a single statement `Allow`,
  `Principal {"AWS": "*"}`, `sts:AssumeRole`, `StringEquals
  aws:PrincipalOrgID = o-lab0001000`, no `Resource`; no inline or managed
  policy (complete listings); permissions boundary evidenced absent;
- caller role: inline policy `allow-assume-target` (Allow `sts:AssumeRole` on
  the target ARN), no managed policy (complete listing), boundary evidenced
  absent, trust policy present;
- initial session `t1-initial` of the caller role, evidenced by an STS
  `GetCallerIdentity` observation at 2026-11-30T23:45:00Z; analysis time
  2026-12-01T00:00:00Z; every observation fresh (7-day policy);
- validation specification: initial session descriptor with validity window
  2026-11-30T23:30:00Z – 2026-12-01T00:30:00Z, the caller role's unique id
  (incarnation binding), no session policy, no session tags, no source
  identity (assumption `A-S0-ATTRIBUTES`); possession of the session is the
  explicit threat-model assumption `A-POSSESSION`; the request does not go
  through a VPC endpoint (`A-NETWORK`); fixed request `RoleSessionName =
  t1-target-session`, `DurationSeconds = 900`, no tags, transitive tags,
  source identity, external id, MFA, session policy or policy ARNs; goal: a
  session of the target role.

| Fixture | Caller | Distinguishing evidence | Normalised state checked after M1 ingest |
|---|---|---|---|
| t1a | `role/t1-caller` in A | – | A `org.accountRole = member`, `org.organizationId = o-lab0001000`; all slots and listings current; session current |
| t1b | `role/t1-external-caller` in X = `222222222222` | membership observation `not-member` for X | X `org.accountRole = standalone` |
| t1c | same as t1b | no membership observation for X | X `org.accountRole` unknown (`organization membership not evidenced`), not absent |
| t1d | `role/t1-caller` in A | second inline policy `deny-assume`: `Deny sts:AssumeRole` on `*`, no condition | listing of inline policies complete with both names |

No IAM user is used; group evidence is irrelevant. No service-linked role.
No tag is used by any policy.

## 3. Notes

- **N1 (same account).** For T1a the trust policy alone could grant in the
  same account (S1). The fixture also has the identity grant, as the labels
  require; the label does not depend on which rule applies.
- **N2 (wildcard trust).** AWS discourages a wildcard trust principal. The
  T1 policy is a synthetic lab construct, not configuration advice.
- **N3 (RCPFullAWSAccess placement).** The RCP overview page does not itself
  say that `RCPFullAWSAccess` is attached everywhere; M2b relies on the RCP
  syntax page (ORG-RCPSYN). The fixtures attach it explicitly at every level
  with complete listings, so the labels do not depend on that statement.
- **N4 (management account).** M's own account role is not evidenced (no
  membership observation for M). M is neither caller nor resource owner.
- **N5 (session evidence).** The M1 session observation records only the
  session ARN, role ARN and session name: no expiration and no assumed-role
  id. The validity window and the role incarnation of S0 are therefore
  declared in the validation specification (assumption `A-S0-ATTRIBUTES`)
  and checked against the evidence: the session must be current, observed
  inside the window, the analysis time inside the window, and the declared
  role unique id equal to the unique id of the current role identity. This is
  a declared capability, not derived evidence; extending M1 session evidence
  is a proposal for later milestones.
- **N6 (candidate goal encoding).** Candidate set v0.1 (M1) has only the
  goal kind `action-on-resource`. The T1 candidates encode the goal as
  `sts:AssumeRole` on the target role; the typed M3 goal ("hold a session of
  the target role") is in the validation specification, and the engine
  requires both to name the same role.
- **N7 (developer-declared fields).** The expected outcomes file separates
  the normative fields (reference labels, MC8) from developer-declared
  ones (deny basis, certificate kind, verification status of T1c, exposure
  encoding). T1c has no certificate; with nothing to certify, the expected
  verification status is INCONCLUSIVE and the exposed label stays UNKNOWN.

## 4. Conclusion

The cited sources support the four labels and the fixtures represent the
documented assumptions. No material disagreement: nothing is escalated, the
labels are used as frozen. Freeze record: [T1_FIXTURE_FREEZE.md](T1_FIXTURE_FREEZE.md).
