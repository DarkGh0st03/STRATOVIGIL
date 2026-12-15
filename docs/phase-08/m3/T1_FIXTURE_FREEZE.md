# T1 fixture and expectation freeze (M3.1)

8 December 2026, in the pre-publication history (the freeze commit is not
published; the digests below remain verifiable). The freeze fixed, **before
any run of the M3 engine or verifier**:

- the synthetic fixtures `test/fixtures/m3/t1a`–`t1d` (bundle, ingest
  configuration, candidate set, policy documents, validation specification);
- `test/fixtures/m3/expected-outcomes.v0.1.json`: expected request
  conclusion, deny basis, engine label, certificate kind, verification status
  and exposed label before and after verification, with the normative and
  developer-declared fields separated;
- the format of the validation specification v0.1 (§2), which the
  implementation must accept unchanged;
- the source and fixture check [T1_CONSISTENCY_CHECK.md](T1_CONSISTENCY_CHECK.md).

The digest list is `test/fixtures/m3/SHA256SUMS` (40 files; its own SHA-256
is `3445e1e31a5fe96f732b7e4ebdcc522adfdecf5586325da38ada14424e626457`).
Key digests:

| File | SHA-256 |
|---|---|
| `expected-outcomes.v0.1.json` | `5264dce3c91d7323534925d3ec899f474b4491daf4318a4ca633d34bd52b0150` |
| `t1a/bundle.json` | `a4c282dff0c72b827ffbf3edb5288fe889317fcf28504f13bd8d499d45291958` |
| `t1a/validation-spec.json` | `8820cc47048854fe10efcf39c7a9546910006b636313ba51c57d21e7900c7aa8` |
| `t1b/bundle.json` | `ddbf889eeb25200479bf3ef41dddf91a8b97d6a4820ae7ef5cf5a1faf5be06f4` |
| `t1b/validation-spec.json` | `4a9563ae45e31a5ee8ce9a8ff1945b43766d7f1ffbc8fb001e26e48f4ba927cb` |
| `t1c/bundle.json` | `e615e5deb8d020efeb520a8ea6100962bff89632b8a6d03ac935252003172b02` |
| `t1c/validation-spec.json` | `9515301a78ee1a7b048b79329791cae30e7a11f1e6c4c0ddaec1e84907c20962` |
| `t1d/bundle.json` | `b849c0c8d2e31ba0353467680d3ddc119c36ad72d03911f17529becaa9429f51` |
| `t1d/validation-spec.json` | `343eedfa0e515eb1ecc99542bf3f7a015c571bc552ac9c790d67c5eb824b8910` |

Rules after the freeze: the files are not edited. A disagreement between an
observed result and a frozen expectation is reported in the M3 records; it
is resolved only by a separately reviewed erratum, never by editing the
expectation to match an output. Negative variants used by the tests are
derived from these fixtures in test code.

## 1. Expected results

| ID | Request conclusion | Engine label | Certificate | Verification | Exposed before verification | Exposed after verification |
|---|---|---|---|---|---|---|
| T1a | ALLOW | VALIDATED | witness | VERIFIED | VALIDATED, provisional | VALIDATED |
| T1b | DENY (`implicit-deny-required-resource-grant`) | REJECTED | direct refutation: required resource grant absent | VERIFIED | UNKNOWN (`verification-pending`) | REJECTED |
| T1c | UNKNOWN (`material-unknown-key`) | UNKNOWN | none | INCONCLUSIVE (nothing to certify) | UNKNOWN | UNKNOWN |
| T1d | DENY (`robust-explicit-deny`) | REJECTED | direct refutation: robust explicit Deny | VERIFIED | UNKNOWN (`verification-pending`) | REJECTED |

## 2. Validation specification v0.1 (`stratovigil.validation-spec/v0.1`)

The explicit state and configuration of one `validate` run. Every member is
required; unknown members are rejected.

| Member | Content |
|---|---|
| `specId` | local id |
| `candidateId` | id of a well-formed candidate in the candidate records of the ingest run |
| `initialState.session` | `sessionArn` (STS assumed-role ARN), `roleArn`, `roleUniqueId` (incarnation binding), `sessionName`, `issuedAt`, `expiresAt` (validity window), `sessionPolicy`, `sessionTags`, `sourceIdentity` (each `none` in v0.1), `attributesAssumption` (assumption id covering the declared attributes) |
| `initialState.possession` | `assumptionId` of the explicit possession assumption (abstract capability; no credential) |
| `transition` | `step` 1, `family` `assume-role`, `request` (`action` `sts:AssumeRole`, target `roleArn`, `parameters`: name/value pairs, exactly the AssumeRole request parameters of the fixed request), `network` (`not-via-vpc-endpoint` with an assumption id, or `unknown`) |
| `goal` | `kind` `role-session`, `roleArn`: hold a session of this role, bound to its current incarnation |
| `assumptions` | every assumption id used above, with its statement |
| `bounds` | `maxSteps` 1, `maxEvaluations` 1, `evaluationDeadlineMs` |
