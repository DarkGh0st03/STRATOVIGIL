# M2b support matrix (production adapter)

What the production pipeline concludes for each kind of input. "Exact" means
a definitive conclusion is possible when the evidence is complete;
"fallback" means a justified conservative UNKNOWN; "error" means a
structured ERROR; "unsupported" means UNKNOWN because the input is outside
the supported scope. Nothing outside this matrix is claimed. Vector ids name
the normative vectors in `test/normative/vectors/`.

## 1. Request contexts (registry `src/transitions/registry.ts`)

| Registry entry | Actions | Resource types | Grant-capable classes | Unmodelled sources | Result |
|---|---|---|---|---|---|
| `sts-assume-role` | `sts:AssumeRole` | IAM role | identity, trust | none | exact (STS-01..04, STS2-01..04) |
| `sqs-queue` | any SQS action | queue | identity, resource | none | exact (CORE, RES, XACCT-01..05, PB, SESS, SCP, RCP, OP, UNK, ORG) |
| `kms-key` | any KMS action | key | identity, key policy | KMS grants (grant) | ALLOW and explicit DENY exact; implicit DENY fallback (KMS-01, KMS-03) unless the key is declared to have no grants; RCP on a member-account key needs `KeyManager` evidence, else fallback (ORG-20) |
| `s3` | `s3:GetObject` | object | identity, bucket policy | S3 ACLs (grant), Block Public Access (deny, another account only) | explicit DENY exact; in one account ALLOW exact when the owner of the object is declared, implicit DENY exact when ACLs are declared disabled; otherwise fallback (XACCT-06..08); see [OBJECT_ACCESS_MODEL.md](../m4d/OBJECT_ACCESS_MODEL.md) |
| `iam-role-write`, `iam-user-write` | the twelve calls of [IDENTITY_CHANGE_MODEL.md](../m4d/IDENTITY_CHANGE_MODEL.md) | IAM role, IAM user | identity | none | exact in one account; another account, a missing target or a role of a service: UNKNOWN |
| `iam-pass-role` | `iam:PassRole` | IAM role | identity | none | exact in one account; conditions on a tag of the role: UNKNOWN |
| `ec2-launch-...` | `ec2:RunInstances` | one resource of a launch, twelve types | identity | none | exact for the one resource; see [LAUNCH_PERMISSIONS_MODEL.md](../m4d/LAUNCH_PERMISSIONS_MODEL.md) |
| none | anything else (SNS, IAM user resources, ...) | – | – | – | unsupported (CORE-13, ORG-21) |

## 2. Policy classes

| Class | Source of the policy set | Complete when | Otherwise |
|---|---|---|---|
| identity (inline, managed) | M1 slots and listings of the current principal or the role of a session; managed policies bound to their evidenced default version | listings currently complete, every document present | fallback (EV2-01, EV2-03, EV2-08) |
| permissions boundary | boundary slot, managed policy | slot observed (present or absent) | fallback (EV2-05) |
| resource / key / bucket policy | resource-policy slot | slot observed | fallback (EV2-04) |
| trust policy | trust slot of the target role | slot observed | fallback (STS2-03) |
| session policy | declaration in the request (`none` or a declared document with raw bytes) | declared | fallback (SES2-02); a declared document missing from the store is an error (SES2-06) |
| SCP | Organizations evidence: membership, account role, policy-type status, path root → OUs → account, attachment listings, policy type and documents | member account with complete path and listings | not applicable for standalone and management accounts and service-linked roles (ORG-04, ORG-05, ORG-19); fallback for unknown membership, status, listings or documents (ORG-06..09) |
| RCP | as SCP, for the resource account; AWS managed `RCPFullAWSAccess` recognised by provenance and verified by content at every level | as SCP, plus the managed RCP at every level | not applicable for unsupported services, management-account resources, service-linked roles, AWS managed KMS keys (ORG-18); fallback for unknown provenance or contradicting content (ORG-16, ORG-17) |
| VPC endpoint | the request, or for a request to read an object that declares its subnet the evidence ([OBJECT_ACCESS_MODEL.md](../m4d/OBJECT_ACCESS_MODEL.md#through-a-vpc-endpoint)) | declared `not-via-vpc-endpoint`; for `s3:GetObject` also a declared endpoint with its policy, or a way that the evidence gives | fallback (VPCE-01..03) |

## 3. Principals

| Principal | Result |
|---|---|
| IAM user | exact |
| IAM role (direct) | exact |
| Role session (`assumed-role`) with session evidence | exact, except P2 cases: a resource or trust policy Allow that can match the session directly while a session policy applies gives fallback (SESS-04, SES2-04) |
| Service-linked role | exact; SCPs and RCPs not applied (ORG-05) |
| Federated principals, anonymous requests, root user requests | unsupported |
| Stale or missing principal or session evidence | fallback (EV2-02, SES2-05) |

## 4. Policy grammar (P5)

| Construct | Result |
|---|---|
| Documented operators, `IfExists`, `ForAnyValue` / `ForAllValues`, `Null` | supported (OP-01..35) |
| Unknown operator, `NullIfExists`, wrong Effect, misspelt or missing elements, Principal in identity, session, boundary or SCP policies, a resource statement without Principal, malformed principal values, Resource in a trust policy, SCP Allow with a specific resource, customer RCP with Allow, non-`*` Principal, NotAction or NotPrincipal | error (ERR-01..05, ERR-08, ERR-09, ORG-14, GR2-03, GR2-04) |
| Case variants of operators, `BinaryEquals`, policy variables, case-duplicate condition keys, Federated or CanonicalUser principals, NotPrincipal with Allow | unsupported (GR2-01, GR2-02, GR2-05) |
| NotPrincipal in a role trust policy (Effect Deny) | unsupported from adapter 0.4.0: AWS documents that a trust policy cannot use it |
| AWS principal that is a unique id, in a resource or trust policy | evaluated when the evidence has another id for the caller; otherwise UNKNOWN from resolver 0.5.0 (`principal-id-not-established`), because the evaluator compares ARNs only |
| AWS principal that is an ARN with the account, type and name of the caller, and another path or other capitals | UNKNOWN from resolver 0.6.0 (`principal-arn-not-established`) |
| NotPrincipal with Deny in a resource policy | evaluated (NP-01, NP-02). From conclusion rules 0.4.0 it never leaves an ALLOW when it does not name the account of the caller, or when the caller has or may have a permissions boundary: whether it denies is then not certain (`notprincipal-not-established`) |
| Duplicate JSON keys | error at the M1 parsing boundary (ERR-10, P6) |
| Malformed request principal | error (request contract, ERR-07) |

## 5. Request context (MC2, MC3)

| Key state | Result |
|---|---|
| Derived from evidence (`aws:PrincipalAccount`, `aws:PrincipalArn`, `aws:PrincipalOrgID`, `aws:ResourceAccount`, ...) when referenced | concrete (D) (ORG-10..13) |
| Declared assumption, present or known absent | concrete (D) (OP, UNK-08) |
| Attacker choice (non-network key) | concrete (A) |
| Attacker choice of a network key, environment | V: not concrete, fallback (CTX2-03) |
| Undeclared, or "present with unknown value" | U: not concrete, fallback (UNK-01..07, UNK-09) |
| Declaration contradicting evidence (from context builder 0.3.0 also `aws:userid`, `aws:username` and what a request without VPC endpoint cannot have), declared twice | blocker, fallback (EV2-06, RCP-01, RCP-03) |
| Key of another service referenced by a policy | known absent by the IAM-KEYS proof (CTX2-01, KEY-01) |
| Key ignored by the evaluator without a proof | fallback (CTX2-02, P7) |

Material keys are all condition keys referenced by a resolved policy (no
statement-level relevance, no partitions: M4), so an unconcrete key blocks a
definitive conclusion even when the statement could not match (UNK-04).

## 6. Operational limits (worker)

| Limit | Value | On breach |
|---|---|---|
| Call size | 4 MiB (UTF-8 JSON) | ERROR `oversize-input`, no evaluation |
| Response size | 1 MiB | ERROR `oversize-response`, worker replaced |
| Deadline | 15 s per call (configurable) | ERROR `timeout`, worker terminated and replaced |
| Heap | old generation 256 MiB, young 32 MiB, code 64 MiB, stack 4 MiB | ERROR `resource-limit` |
| Growth of the process during a call | 512 MiB, checked every 25 ms; for what the heap limits miss | ERROR `resource-limit` |
| Crash, exit, malformed or contract-violating reply | – | ERROR `worker-crash`, `worker-exit`, `malformed-response` (OPS2-01..05) |
| Context entries, policies per class, org levels, statements, patterns | `EVALUATION_LIMITS` in `src/domain/evaluation.ts` | ERROR or UNKNOWN, never a decision |

The worker is not a sandbox: it isolates faults and bounds resources for
synthetic inputs only.
