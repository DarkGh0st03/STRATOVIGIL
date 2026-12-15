# Fixture `m1/basic` (synthetic, M1)

Offline synthetic input for the M1 ingestion pipeline. No real AWS account was
contacted; the account ids `111111111111` and `222222222222`, the organization
`o-exampleorg1` and every ARN are invented. Provenance: `origin: "synthetic"`;
sources `api` (`synthetic-api`) and `emu` (`emulator`, declared gap
`iam:ListRolePolicies`).

| File | Purpose |
| --- | --- |
| `bundle.json` | Fixture bundle (`stratovigil.fixture-bundle/v0.1`): 38 observations |
| `ingest-config.json` | Ingest configuration (`stratovigil.ingest-config/v0.1`), analysis time 2026-12-01T00:00:00Z |
| `candidates.json` | Candidate set: one well-formed, one with an unsupported family, one malformed, one with an unresolved reference |
| `policies/*.json` | Policy documents referenced by `documentFile` |

Deliberate edge cases:

- account display names that contradict roles (`222222222222` is named
  `management` but is a member; the management account is identified from
  `DescribeOrganization` evidence only, P3);
- two RCPs with the same display name `RCPFullAWSAccess`, different policy ids
  and different `awsManaged` flags (identity never from display names, P4);
- a role `legacy` deleted and recreated with a new unique id;
- an emulator gap (error, never absence) and a collection `AccessDenied`
  (not an IAM deny);
- a stale managed-policy attachment (freshness against the analysis time);
- `policies/dup-statement.json`: the exact bytes of the frozen conformance
  vector ERR-10 (duplicate `Effect`), retained and rejected, never normalised;
- an S3 bucket with a resource policy and a VPC endpoint with a network
  association (structural edges only).

Run: `npm run demo:ingest` (workspace `.stratovigil/demo`, ignored by Git).
