# M1 input bounds and AWS policy quotas

Status: M1 implementation (M1a). Profile: `m1-default`
(`src/domain/input-bounds.ts`). Tests: `test/domain/input-bounds.test.ts`,
`test/foundation/bounded-json.test.ts`, `test/application/ingest.test.ts`.
Measurements: `tools/evidence/m1-resources.mjs` (the M1 measurement record is
not published; rerun the tool to reproduce).

## Principle

Provider quotas and application bounds are different things and are kept apart:

- **Provider quota**: what AWS documents as the maximum for one policy, in the
  unit AWS states (characters or bytes), with its whitespace rule and whether
  it is per document or aggregate.
- **Application bound**: what STRATOVIGIL will decode and retain. It is set at
  or above every per-document provider maximum of the modelled policy classes,
  so that no document AWS would accept is refused for size. It is a resource
  protection (ST01, SEC05), not a validity rule.
- **Scope limit**: what M1 models at all (offline synthetic input; no AWS
  grammar validation, which is P5 in M2b).

Exceeding an application bound is reported as `out-of-bound` (possibly valid
AWS data that is not processed) and the slot becomes `present-content-unknown`
or the input is rejected with a structured error. It is never reported as
`invalid`, never as an empty policy and never as known absence. Aggregate AWS
quotas (for example the sum of a role's inline policies) are not per-file
bounds and are not enforced.

## Provider quotas (official documentation, fetched 2026-12-07)

All pages returned HTTP 200 on 2026-12-07; none showed a "last updated" date.

| Policy class | Quota | Unit | Whitespace | Per document or aggregate | Source (section) |
| --- | --- | --- | --- | --- | --- |
| IAM customer managed policy | 6,144 | characters | not counted | per document | [IAM quotas](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html) ("IAM and STS character limits") |
| IAM inline policies, user | 2,048 | characters | not counted | aggregate per user | same page and section |
| IAM inline policies, role | 10,240 | characters | not counted | aggregate per role | same page and section |
| IAM inline policies, group | 5,120 | characters | not counted | aggregate per group | same page and section |
| IAM role trust policy | 2,048 default, 8,192 maximum (adjustable) | characters | not stated | per document | same page ("IAM object quotas", "Role trust policy length") |
| IAM role session policy | 2,048 | characters (JSON plus managed policy ARNs) | not stated | aggregate per request | same page ("IAM and STS character limits") |
| IAM `CreatePolicy` `PolicyDocument` | 131,072 | characters (length constraint; allowed range U+0009, U+000A, U+000D, U+0020 to U+00FF) | included | per document (API parameter) | [CreatePolicy API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreatePolicy.html) ("Request Parameters") |
| IAM `CreateRole` `AssumeRolePolicyDocument` | 131,072 | characters (same range) | not stated | per document (API parameter) | [CreateRole API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateRole.html) ("Request Parameters") |
| Organizations SCP | 10,240 | characters | console removes extra whitespace; SDK and CLI store the document as provided | per document | [Organizations quotas](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html) ("Maximum and minimum values") |
| Organizations RCP | 5,120 | characters | as for SCP | per document | same page and section |
| Organizations `CreatePolicy` `Content` | no maximum stated; "depends on the policy's type" | n/a | n/a | per document | [Organizations CreatePolicy API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_CreatePolicy.html) |
| S3 bucket policy | 20 KB | KB | not stated | per bucket policy | [Adding a bucket policy](https://docs.aws.amazon.com/AmazonS3/latest/userguide/add-bucket-policy.html) (console procedure, policy box) |
| KMS key policy | 32 KB (32,768 bytes) | bytes | not stated | per document | [Key policy overview](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-overview.html) ("Key policy format"); `PutKeyPolicy` `Policy` maximum length 32,768 in the [API reference](https://docs.aws.amazon.com/kms/latest/APIReference/API_PutKeyPolicy.html) |
| SQS queue policy | 8,192 | bytes | not stated | not stated | [SQS policy quotas](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/quotas-policies.html) |
| VPC endpoint policy | 20,480 | characters | included | per document | [PrivateLink quotas](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-limits-endpoints.html) ("VPC endpoint quotas") |

Related counts on the same pages (not enforced as bounds in M1): managed
policies per role 20 (maximum 25), per user 10 (20), per group 10; SCPs per
root, OU or account 10; RCPs 5 (`RCPFullAWSAccess` counts); OU nesting five
levels under a root. Pages that were checked and did **not** state a size
(recorded so the figures are not attributed to them): S3
`bucket-policies.html` and `access-policy-language-overview.html`; KMS
`resource-limits.html`.

Observations from the sources:

1. Units differ (characters, bytes, KB) and the whitespace rule differs per
   class; IAM's quota excludes whitespace while its API length includes it.
2. Several IAM figures are aggregates per principal, not per file. A per-file
   bound must not be derived from them.
3. The largest per-document figure among the modelled classes is the IAM API
   length of 131,072 characters, whitespace included.

## Application bounds (`m1-default`)

| Bound | Value | Justification |
| --- | --- | --- |
| Policy document bytes | 262,144 | 131,072 characters times 2, the most UTF-8 bytes a character in the IAM API range (up to U+00FF) can take. It exceeds every other per-document maximum: KMS 32,768 bytes; VPC endpoint 20,480 characters (at most 81,920 bytes even at 4 bytes per character); S3 20 KB; SQS 8,192 bytes; SCP 10,240 characters (at most 40,960 bytes); RCP 5,120 characters. |
| Policy nesting depth | 32 | AWS policy grammar nests at most a few levels (statement, condition operator, key, value list); 32 leaves margin and bounds recursion. |
| Policy string length | 131,072 code units | no string can be longer than the whole document's character maximum. |
| Members per object / elements per array / total nodes | 65,536 / 131,072 / 131,072 | defence in depth; with at least 2 bytes per element, the byte bound is reached first for arrays (see measurements). |
| Number literal length | 64 characters | policies use numbers rarely (`Version` is a string); long literals are out-of-bound. Numbers must round-trip exactly (I-JSON); `-0` and precision loss are `unsupported`. |
| Retained document bytes | 262,144 | same as the decoding bound: a document over it is not read beyond the bound and is recorded `not-retained` with its observed size. |
| Retained documents per run | 64 MiB total, 10,000 files | aggregate resource protection; further documents are `not-retained` (aggregate bound reached). |
| Fixture bundle | 16 MiB, depth 16, strings 8,192, 256 members, 100,000 elements, 2,000,000 nodes | the bundle holds observations only, never policy text. |
| Ingest configuration | 1 MiB, depth 8 | operator file. |
| Candidate set | 4 MiB, depth 16 | operator file. |
| Object read back from the store | 64 MiB | canonical artefacts are re-decoded and re-canonicalised on read. |

Every command that reads a snapshot takes it up to that size; the other
artefacts of a run are read up to 8 MiB.

## What fits

Measured with copies of one role of the T1a fixture, each with two listings, a
trust policy and no permissions boundary (Node 26, 4 cores):

| Roles | Bundle | Snapshot | `ingest` | `validate` |
| --- | --- | --- | --- | --- |
| 850 | 2.6 MB | 11.0 MB | 5 s, 0.4 GB of memory | 6 s, 0.5 GB |
| 5,000 | 15.1 MB | 64.2 MB | 33 s, 1.0 GB of memory | 35 s, 1.0 GB |
| 5,600 | 17.0 MB | none | refused at once: the bundle is over its bound | |

A little over 5,000 such roles the snapshot passes the size the store takes,
and `ingest` ends with an error of the store and publishes no run. Group
evidence has a lower bound of its own: its adapter takes a snapshot with up to
1,024 listings, which is about 500 roles, and says so when it refuses one.

The bounds and their profile name are part of the semantic configuration, so
changing a bound changes the semantic configuration digest (ST11).

## Error classes

| Class | Example | Result |
| --- | --- | --- |
| invalid | malformed JSON, invalid UTF-8, BOM, lone surrogate escape | document `rejected` (raw retained), slot `present-content-unknown` |
| duplicate-key | ERR-10 bytes (`Effect` twice), including escaped equivalents and nested objects | document `rejected`, pointer to the object, raw retained |
| unsupported | noncharacter, number not representable, precision loss, `-0` | document `rejected`, not claimed invalid |
| out-of-bound | over any bound above | `rejected` (decoded but over a structural bound) or `not-retained` (over the byte bound); never invalid |
| acquisition error | emulator gap, throttling, transport error | observation status `error`, slot `unknown` |
| evidenced absence | `not-found` for an identified subject, complete listing | `evidenced-absent` / `known-absent` with justification |

## Tests at the boundaries

- `test/domain/input-bounds.test.ts`: documents exactly at the IAM API maximum
  (131,072 characters of U+00FF, 262,144-byte worst case), VPC endpoint, SCP,
  RCP and IAM managed-policy maxima with 4-byte or 2-byte characters, and at the
  KMS, S3 and SQS byte maxima, are accepted; one byte over the application
  bound and one code unit over the string bound are `out-of-bound`.
- `test/foundation/bounded-json.test.ts`: values exactly at each bound accepted;
  one over rejected per bound; adversarial nesting terminates without stack
  exhaustion; the byte bound is checked before decoding.
- `test/application/ingest.test.ts`: an oversized document becomes
  `not-retained` with its observed size and the slot `present-content-unknown`.

## Limits of this analysis

- AWS may change quotas; the table records what the pages said on 2026-12-07.
  A later change is detected only by re-reading the sources.
- AWS character counting is not specified as UTF-16 code units or code points;
  the tests count code points and use the worst-case UTF-8 width.
- No claim of AWS grammar or character-set validation is made (P5, M2b).
