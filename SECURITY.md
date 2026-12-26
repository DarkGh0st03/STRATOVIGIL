# Security policy

## Supported versions

STRATOVIGIL is pre-release (version 0.1.0-alpha.1). Only the latest commit of `main`
is supported; there are no maintained release branches yet.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately**, through GitHub's
private vulnerability reporting: open the repository's **Security** tab and
choose **Report a vulnerability**. Do not open a public issue, pull request or
discussion for a suspected vulnerability.

A useful report says which commit you tested, what you did, what you expected
and what happened. Use synthetic data only: never include real credentials,
real account identifiers or configuration exported from a real AWS account.

Reports are reviewed on a best-effort basis; this is a small project without
a guaranteed response time. You will be told whether the report is accepted,
and credited in the fix if you wish.

## Scope

In scope: this repository's code, build configuration and CI workflow, for
example:

- a malformed or hostile fixture, configuration or candidate that crashes the
  tool, escapes its input limits or writes outside its workspace;
- an outcome that is more permissive than the evidence supports (for example
  `VALIDATED` or a verified `REJECTED` where the documented model requires
  `UNKNOWN`);
- tampering with stored artefacts or evidence that the integrity checks do not
  detect;
- a secret or personal data committed to the repository.

Out of scope: vulnerabilities in dependencies (report them upstream; tell us
if this project is affected), and the behaviour of AWS itself.

## Safe use

STRATOVIGIL works offline on synthetic input and never executes the actions it
models. Do not use it, or anything derived from it, against systems you are
not authorised to assess.
