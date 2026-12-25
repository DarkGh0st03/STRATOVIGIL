# Known limitations

What this pre-release does not do, and what an outcome does not say. The
documents named here have the details; each of them ends with its own limits.

## Maturity

- The version is 0.0.0. File formats and commands can change, and a result of
  one build is not accepted by another: verify it again.
- The data and expected outcomes of the tests were written by the developers.
  No independent benchmark was run, so nothing is known about how often a
  conclusion agrees with AWS. The public requirements are `NOT_RUN`
  ([TRACEABILITY.md](TRACEABILITY.md)).
- Engine and verifier are separate code, and share the evaluator, the parsers
  and the normalised evidence. An error in what they share can pass both
  ([VERIFIER_SUPPORT_MATRIX.md](phase-08/m3/VERIFIER_SUPPORT_MATRIX.md)).

## What an outcome does not say

- `VALIDATED` does not say that a call would succeed in an account.
  `REJECTED` refutes one candidate, not every way to the same goal.
- An outcome is as good as the evidence. A bundle that is false or that calls
  itself complete when it is not gives a false outcome.
- Two ingests of the same evidence give the same conclusion, and not always the
  same digests: compare two results without their provenance
  ([READING_REPORTS.md](phase-08/m5/READING_REPORTS.md#the-same-again)).
- Digests show that nothing changed. Nothing is signed, so they do not show who
  wrote it.

## Input

- Synthetic bundles in the format of the project. No collection from AWS and no
  reader for the output format of another tool ([INFORMATION_MODEL.md](phase-08/m1/INFORMATION_MODEL.md)).
- One request, or one declared path without branches. Nothing is searched for,
  completed or proposed.
- Bounds on every size, with a refusal above them
  ([INPUT_BOUNDS.md](phase-08/m1/INPUT_BOUNDS.md)).

## What can be concluded

- **Steps:** the assumption of a role, the calls that write, attach or
  remove an inline policy, a managed policy or the boundary of one role or user
  ([IDENTITY_CHANGE_MODEL.md](phase-08/m4d/IDENTITY_CHANGE_MODEL.md)), the
  launch of an instance, and the reading of an object, with the permission on the
  KMS key that encrypts it.
  Every other family stays `UNKNOWN`.
- **Services of a single request:** these calls, `iam:PassRole`,
  `ec2:RunInstances` on one resource
  ([LAUNCH_PERMISSIONS_MODEL.md](phase-08/m4d/LAUNCH_PERMISSIONS_MODEL.md)),
  `s3:GetObject` in one account, where the request declares who owns the object
  ([OBJECT_ACCESS_MODEL.md](phase-08/m4d/OBJECT_ACCESS_MODEL.md)), and
  `kms:Decrypt` with a key of the account
  ([KEY_USE_MODEL.md](phase-08/m4d/KEY_USE_MODEL.md)). The engine also reads
  the policies of SQS ([SUPPORT_MATRIX.md](phase-08/m2b/SUPPORT_MATRIX.md)), but
  the verifier does not rebuild those requests, so their outcome is `UNKNOWN`.
- **Principals:** IAM users, roles and role sessions. No federated principal, no
  root user, no anonymous request. A request by a user needs evidence about its
  groups.
- **Conditions:** policy variables, operators that ignore case and
  `BinaryEquals` are not read
  ([EVALUATOR_CONDITION_LIMITS.md](phase-08/m2b/EVALUATOR_CONDITION_LIMITS.md)).
  `CONDITIONAL` names one key; more than one gives `UNKNOWN`.
- **Declared context values** are compared with the evidence, and with what AWS
  documents of the key, only as
  [REQUEST_CLASSIFICATION_MODEL.md](phase-08/m4c/REQUEST_CLASSIFICATION_MODEL.md#states-of-the-context)
  says. A value that cannot be true gives `UNKNOWN`. One that can is an
  assumption, and an outcome is as good as that assumption.
- **VPC endpoints:** a request has to declare that it does not pass through
  one or, for `s3:GetObject` only, which one and with what policy. For that
  action it can declare its subnet instead: the evidence then gives a gateway
  endpoint or a way out by an internet gateway, or the outcome is `UNKNOWN`
  ([OBJECT_ACCESS_MODEL.md](phase-08/m4d/OBJECT_ACCESS_MODEL.md#from-a-subnet)).
  An interface endpoint is never derived. That the caller is in that subnet
  stays an assumption, and that the lists of routes, endpoints and DNS overrides
  are complete is what the evidence says of itself.
- **Network:** beyond the route table of that one subnet no path through a
  network is followed. Whether security groups, network ACLs or a firewall let a
  request pass is not evaluated.
- **Internet exposure** is not analysed. What another tool reported can be
  imported and repeated in a report. It is not validated and changes no outcome
  ([IMPORTED_EXPOSURE_MODEL.md](phase-08/network/IMPORTED_EXPOSURE_MODEL.md)).

What is outside these lines gives `UNKNOWN` or a refusal. It is not guessed.

## Running it

- The evaluator runs in a worker with bounds on time and memory. The worker is
  no sandbox. For input that you do not trust use the confined profile, which
  needs Docker and has limits of its own
  ([CONFINED_PROFILE.md](phase-08/m6/CONFINED_PROFILE.md)).
- A report names accounts, ARNs and policies, and can name parts of a network
  when they are why an outcome is `UNKNOWN`. A workspace holds the policy
  documents. Treat both as confidential when the data is
  ([READING_REPORTS.md](phase-08/m5/READING_REPORTS.md)).
- The checks run on Linux. Windows and macOS are not tested in the public
  checks.
