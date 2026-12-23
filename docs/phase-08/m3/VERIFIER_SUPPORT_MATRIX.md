# M3 seed verifier: support matrix and limitations

Verifier version `0.1.0` (`src/verification`), path contracts `0.1.0`.
The verifier checks one validate run of the M3 fragment: one candidate,
one `sts:AssumeRole` transition with a fixed concrete request, from a
declared and synthetically evidenced initial role session. It answers
VERIFIED, FAILED or INCONCLUSIVE. PENDING is the state of a result that has
no VerificationRecord bound to it and to the running build (`inspect`).

Decision rule: any failed check → **FAILED**; otherwise any inconclusive
check → **INCONCLUSIVE**; otherwise **VERIFIED**. Nothing outside the table
below can be VERIFIED. "Not established" by the verifier's own reading of
the evidence is INCONCLUSIVE; a contradiction is FAILED (F-M3-03).

## 1. Checks, in order

| Check id | What the verifier does itself | Fails when | Inconclusive when |
|---|---|---|---|
| `binding:manifest` | the validate run manifest names exactly the expected outputs; every artefact's bytes match its reference | an output is missing, extra or does not match | – |
| `structure:<role>` | TB8: bounded decoding (no duplicate keys, depth and size bounds), strict versioned contract, canonical (RFC 8785) bytes | any of these | – |
| `structure:spec` | the stored specification parses under the strict contract (raw bytes, not required to be canonical) | contract violation | – |
| `binding:spec`, `binding:ingest-run`, `binding:snapshot`, `binding:candidate` | result, certificate and states bound to the specification bytes, the ingest run (semantic digest), the snapshot and the candidate the validate run consumed | any binding differs | – |
| `result:references`, `result:label` | the result's records and certificate are the run's outputs; the label is consistent with the certificate kind and the MC8 exposure of a PENDING result | inconsistency | – |
| `certificate:present` | – | – | no certificate (UNKNOWN results: nothing to verify) |
| `versions` | certificate component versions equal those of the running build | – | other versions |
| `state:initial` | rebuilds s0 from the specification and the snapshot (session current, role and session name, observations inside the declared window and not after the analysis time, current role incarnation) and compares digests | the recorded s0 differs from the reconstructed one | s0 not established by the evidence |
| `preconditions` | the shared AssumeRole model (`src/transitions`, approved TCB) on the fixed request | a precondition is `not-satisfied` | – |
| `preconditions:target`, `preconditions:unknown` | target role incarnation current and observed; precondition status | – | not established / status `unknown` |
| `evaluation:record` | request specification equals the fixed request; digests of request and call; conclusion kind consistent with the certificate kind | inconsistency | – |
| `coverage` | builds the policy set itself (below) | – | the set is not established |
| `coverage:network` | network declared `not-via-vpc-endpoint` under its assumption | – | network not declared |
| `evaluation:policy-set` | multiset of class, level and document digest, SCP/RCP levels and request facts equal those of the recorded call | differs | – |
| `context:support`, `evaluation:context` | builds the request context itself from the evidence and the fixed request (supported keys below) | the recorded context differs | a referenced key is unsupported or undetermined |
| `replay` | calls the evaluator through the `Evaluator` port with **its own** call (names `v:…`), same evaluator version | – | another evaluator version, no evaluation (timeout, operational error), residual or ignored conditions or keys |
| `replay:decision` | the replayed decision matches the certificate kind and the deny basis | differs | – |
| `attribution` | witness: decisive statements are Allow statements in the replayed grants; robust explicit deny: Deny statements in the replayed explicit denials; required resource grant absent: no trust grant, `trust` among the denying classes, no decisive statements | differs | – |
| `state:final`, `goal`, `transition` | witness: applies the AssumeRole effect (shared model) to s0, compares s1; S1 (never S0) is a current session of the goal role incarnation at the analysis time; transition record `applied`. Refutation: `not-applied`, no final state | differs | – |
| `refutation` | the refutation kind matches the deny basis | differs | kind `complete-filter` or `complete-grant-sources` (outside the seed) |
| `conditions` | the certificate conditions are exactly the declared assumptions and the fixed parameters | differs | – |

## 2. Policy set the verifier can establish

| Element | Supported | Otherwise |
|---|---|---|
| Identity policies of the caller role | inline policies, listing current and complete, every slot current and present, accepted document | managed attachments, incomplete listing, stale or contradictory slot → not established (INCONCLUSIVE) |
| Permissions boundary | known absent | present or unknown → not established |
| Trust policy of the target role | one current, present slot with an accepted document | otherwise not established |
| SCPs | member caller account: every level of the organisation path (root, OUs, account), complete listings, `SERVICE_CONTROL_POLICY` enabled; standalone or management account: none | unresolved organisation path, incomplete listing, policy type not evidenced → not established |
| RCPs | same rule on the target account; the AWS-managed `RCPFullAWSAccess` is identified by digest and left to the evaluator | as for SCPs |
| Session policy | `none`, under the declared attributes assumption | – |
| VPC endpoint policies | not modelled; network declared `not-via-vpc-endpoint` | INCONCLUSIVE |

Organisation path depth bound: 8 levels.

## 3. Request context keys the verifier can establish

`aws:PrincipalAccount`, `aws:PrincipalArn`, `aws:PrincipalType`
(`AssumedRole`), `aws:PrincipalIsAWSService` (`false`),
`aws:PrincipalOrgID`, `aws:ResourceAccount`, `aws:ResourceOrgID`,
`sts:RoleSessionName` (the fixed session name). A key referenced by any
policy of the set and outside this list, or whose value the evidence does
not determine (for example organisation membership not collected, T1c), is
INCONCLUSIVE.

## 4. Not supported (later milestones)

- more than one step, composition, partitions and omitted regions (M4, M4c);
- `CONDITIONAL` results and guard sufficiency (reserved in contract v0.1; rejected);
- the conclusion rules that classifications rebuild (a permission beside
  `sts:AssumeRole`, lists tested as single values, `NotPrincipal`): for a
  stored path only the engine applies them. A record made before the engine
  had a rule is not found out here; the versions in the certificate say so;
- a trust policy that names a principal by a unique id which is, or may be, the
  one of the caller (INCONCLUSIVE, from verifier 0.1.2), or by an ARN with the
  name of the caller that is not its own (from verifier 0.1.3);
- refutations by complete filter or complete grant sources (INCONCLUSIVE);
- IAM users and groups (separate evidence-backed extension before M4);
- managed identity policies, present permissions boundaries, session policies, session tags, source identity, external id;
- an evaluator independent of the engine's (the replay uses the same approved evaluator through the same port: independence is of reasoning, not of evaluator);
- report rendering (M5) and release certification.

## 5. Shared trusted computing base

The verifier imports only `foundation`, `domain` (contracts), `ports`,
`evidence` (current slot and listing applicability) and `transitions`
(catalog, registry, AssumeRole model). It does not import `validation`
(resolver, context builder, conclusion rules, classifier, proof builder,
path engine), `graph` or `application`: enforced by
`npm run check:boundaries` and by the import-independence test in
`test/verification/path-verifier.test.ts`. Neither engine nor verifier
reads the frozen labels (test "no grading access").
