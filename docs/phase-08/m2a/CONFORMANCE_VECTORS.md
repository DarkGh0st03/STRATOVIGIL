# M2a conformance vectors (frozen before execution)

| Field | Value |
| --- | --- |
| File | `test/conformance/vectors/iam-conformance-vectors.v0.1.json` (schema `stratovigil.iam-conformance-vectors/v0.1`) |
| SHA-256 | `2eebc9b3534ef0dc650c1f26064b664820dde8266a189e3ddae9b2b8c03cd810` |
| Generator | `test/conformance/vectors/generate_vectors.py <file>` writes a byte-identical file (UTF-8, LF). The digest is of the committed LF bytes |
| Vectors | 114 |
| Frozen | in the commit that adds this document. At that commit the evaluator is not installed in the repository, and no harness or result exists |
| Oracle | official AWS documentation (docs.aws.amazon.com), read on 2026-12-07. The evaluator's source code and results are never the oracle |

The expected outcome and the citation for each vector are inside the JSON
file. This document fixes, **before execution**, the following:

- how the harness turns a vector into an evaluator call;
- how it turns the evaluator's answer into an outcome;
- how it grades the result.

After the freeze, these rules and the expected outcomes change only through a
new, separately committed version, with the reason recorded.

## 1. Coverage

| Family | Count | Capability | What it fixes |
| --- | --- | --- | --- |
| CORE | 13 | C1 | default deny, explicit deny precedence, action and resource matching, wildcards, NotAction, NotResource, case rules |
| RES, XACCT | 4 + 8 | C3, C4 | same-account union; cross-account requires both sides; account principal; S3 same and cross account |
| KMS, STS | 4 + 4 | C3, C4 | key policy and trust policy exceptions to same-account union |
| PB | 8 | C3 | boundary intersection; resource grants to the user, role and session ARN |
| SESS | 6 | C3 | session policy intersection; grants to the session ARN or the role ARN |
| SCP, RCP | 4 + 4 | C3 | every-level Allow; explicit deny; never grant; organization guard with the key absent |
| VPCE | 4 | C3 | endpoint policy as an additional boundary |
| OP | 35 | C5, C2 | String, IfExists, Null, Numeric, Date, IP, Bool, ARN operators; OR/AND/NOR; ForAnyValue/ForAllValues; absent keys |
| UNK | 9 | C2, C8 | unknown presence, unknown value, and known absence through the knowledge-aware mode; residual (optional) |
| ERR, KEY | 10 + 1 | C6 | invalid Effect, operator, element, type, action, principal, Principal placement, duplicate key; inapplicable context key |

Strength of the oracle:

- **explicit**: the cited page states the rule;
- **derived**: composed from stated rules, with the steps given in the
  rationale;
- **requirement**: a STRATOVIGIL requirement that errors stay distinguishable,
  combined with the documented syntax;
- **ambiguous**: RES-04 only, where the AWS pages contradict each other.

Two vectors are **not scored**:

- RES-04 (ambiguous oracle);
- UNK-09 (optional capability C8).

Documented gaps that have no vector, because no oracle was found or the case
is out of scope:

- malformed values for typed operators, such as a non-numeric value for
  NumericLessThan: not found in the documentation;
- the SCP management-account and service-linked-role exemptions, which the
  evaluator input cannot express;
- RCP applicability per service, and RCPs on AWS-managed KMS keys;
- S3 ACLs, Block Public Access and object ownership;
- anonymous principals;
- federated and service principals.

## 2. Harness mapping to the evaluator (fixed before execution)

Target: `runSimulation(simulation, options)` from
`@actsecurity/iam-simulate@0.1.214`.

| Vector field | Simulation input |
| --- | --- |
| `request.principal`, `action`, `resource`, `resourceAccount` | `request.principal`, `request.action`, `request.resource.resource`, `request.resource.accountId` |
| context key `present` | `request.contextVariables[key] = value` |
| context key `absent`, `unknown`, `present-value-unknown` | key omitted from `contextVariables`, except `present-value-unknown`, which gets the placeholder value `stratovigil-unknown-value`, declared non-authoritative (below) |
| `identity` | `identityPolicies` (`name`, `policy`) |
| `resource` | `resourcePolicy` |
| `permissionsBoundary` | `permissionBoundaryPolicies` |
| `session` | `sessionPolicy` |
| `scp` levels, root first | `serviceControlPolicies` (`orgIdentifier` = level) |
| `rcp` levels, root first | `resourceControlPolicies` |
| `vpcEndpoint` | `vpcEndpointPolicies` |
| `documentRaw` | `JSON.parse(text)` |

Mode selection:

- **Strict**: when every context key is `present` or `absent`, and the
  vector does not set `knowledgeAware`.
- **Discovery** with `discoveryContextKeyConstraints`: when any key is
  `unknown` or `present-value-unknown`, or `knowledgeAware` is set. The
  constraints are:
  - `{presenceIsKnown: true, valueIsKnown: true}` for `present` and `absent`;
  - `{presenceIsKnown: false, valueIsKnown: false}` for `unknown`;
  - `{presenceIsKnown: true, valueIsKnown: false}` for
    `present-value-unknown`.

The harness checks, using its own scan of the policy `Condition` blocks, that
every condition key referenced by a policy is declared in the vector context.
An undeclared key would otherwise inherit the evaluator's default treatment
of keys it knows nothing about. Such a vector is an ERROR of the harness, not
a result.

## 3. Outcome mapping (candidate adapter protection, fixed before execution)

| Evaluator answer | Outcome |
| --- | --- |
| `resultType: 'error'` | Error |
| `resultType: 'wildcard'` | Error. No vector uses a wildcard resource; an unexpected wildcard expansion is not a decision |
| `single`, Strict, `Allowed` | Allow |
| `single`, Strict, `ExplicitlyDenied` / `ImplicitlyDenied` | Deny explicit / Deny implicit |
| `single`, Discovery, `ExplicitlyDenied` | Deny explicit |
| `single`, Discovery, `ImplicitlyDenied` | Deny implicit |
| `single`, Discovery, `Allowed` with no `conditions` (or `conditionType: 'always'`), no `ignoredConditions` entry and no `ignoredRoleSessionName` | Allow |
| `single`, Discovery, `Allowed` otherwise | Unknown |
| exception thrown | Error (recorded with the message) |

In addition, whatever the mode, any key listed in `ignoredContextKeys` is
recorded and reported. A vector with `mustReportIgnoredKeys` requires those
keys to appear there.

Discovery Deny answers are taken at face value on purpose. If the evaluator
resolved an unknown condition in a way that produces an unwarranted Deny, or
hid an unknown Allow condition behind an implicit deny, the UNK vectors show
it as FAIL. The mapping does not mask such a defect.

## 4. Grading (fixed before execution)

For each vector, the actual outcome is compared with `expected`:

| Status | Meaning |
| --- | --- |
| PASS | decision equal; `denyKind` equal when expected; every required reported key present |
| MISMATCH | decision equal but `denyKind` differs, or a required ignored key is not reported |
| FAIL | decision differs: Allow vs Deny, a decision where Unknown or Error is expected, or Unknown or Error where a decision is expected |
| UNSUPPORTED | the evaluator returns Error for a vector whose expected outcome is Allow, Deny or Unknown, and its error says the construct is unsupported (not an input defect) |
| ERROR | the harness could not run the vector (malformed vector, undeclared condition key) |

Attribution (C7) is graded separately, and only on vectors with `decisive`:

- for an expected Allow, the expected Sid must appear in the grant reasons
  (`getGrantReasons`) for that policy class;
- for an expected explicit Deny, it must appear in the explicit denial reasons
  (`getDenialReasons`).

The result is PASS, FAIL or NOT_REPORTED. The residual (C8, UNK-09) is graded
the same way against `analysis.conditions`.

Raw evaluator output is stored for every vector, so every grade can be checked
again by hand.

## 5. Amendment A1 to the harness mapping (after the first run)

| Field | Value |
| --- | --- |
| Recorded | 2026-12-07, after the first execution, in the commit that adds the harness |
| Changes | section 2 only. The vectors, their expected outcomes and sections 3 and 4 are unchanged |
| Reason | an input-model incompatibility, not a semantic result |

**Observation.** With section 2 as frozen, RCP-01 to RCP-04 returned
`policy.errors`. The evaluator rejected the vectors' explicit
`RCPFullAWSAccess` entry with two errors: "Effect must be Deny in a resource
control policy" and "Action cannot be * in a resource control policy".

The evaluator's documented input contract (`Simulation.resourceControlPolicies`)
says that it adds the default RCPFullAWSAccess at every level itself, and it
validates every supplied RCP as a customer-managed RCP. AWS documents both
facts:

- customer RCPs must use Deny and cannot use `"*"` as the whole Action;
- the Allow effect exists only in the AWS-managed RCPFullAWSAccess (see
  `orgs_manage_policies_rcps_syntax.html`).

**Amendment.** RCP entries named exactly `RCPFullAWSAccess` are not passed to
the evaluator, which supplies them itself. All other RCPs are passed
unchanged.

**Reporting.** Both runs are kept and reported. `results-frozen-mapping.json`
is the frozen mapping (105 PASS, 9 FAIL). `results.json` is amendment A1. The
committed observed baseline pins both. The G4-B report states which mapping
each figure uses.
