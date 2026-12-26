# Known limitations

What this pre-release does not do, and what an outcome does not say. The
documents named here have the details; each of them ends with its own limits.

## Maturity

- The version is 0.1.0-alpha.1. File formats and commands can change, and a result of
  one build is not accepted by another: verify it again.
- The data and expected outcomes of the tests were written by the developers.
- The product was compared with labels from outside for 19 cases. An AI assistant
  that already knew the project wrote them, so they are not independent, and none
  of them says `VALIDATED` or `CONDITIONAL`. No outcome contradicted a label. The
  last comparison was of a build shortly before this one, with the same rules.
  - Of the 13 labelled `UNKNOWN` 11 agree. The other two have no outcome: their
    path begins with a role that the evidence does not show, and is refused. They
    were let through as a written exception and do not count as agreement.
  - Of the 6 labelled `REJECTED` the first three comparisons recognised none.
    The rules for denials were changed afterwards, with the labels and that
    result known. Since then 5 are recognised, and the sixth is `UNKNOWN`. That
    is no blind test and does not show that the rules are right.

  In the first three comparisons no case got a definite outcome: a tool that
  always answers `UNKNOWN` would have done as well. Nothing here shows that a path
  that holds is recognised.
- No independent benchmark was run, so nothing is known about how often a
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
  `CONDITIONAL` names one key; more than one gives `UNKNOWN`. So does a policy
  with a condition key that has a space or a letter outside ASCII, such as the
  key of a tag may have, or that is longer than 256 characters.
- **Declared context values** are compared with the evidence, and with what AWS
  documents of the key, only as
  [REQUEST_CLASSIFICATION_MODEL.md](phase-08/m4c/REQUEST_CLASSIFICATION_MODEL.md#states-of-the-context)
  says. A value that cannot be true gives `UNKNOWN`. One that can is an
  assumption, and an outcome is as good as that assumption.
- **Values that are not filled in:** a key that a condition reads and that the
  evidence does not fix has to be declared, also where the rest of the input
  leaves it one value. A step that passes a source identity has it in
  `sts:SourceIdentity`; as long as the request does not say so too, an outcome
  that depends on the key is `UNKNOWN`. The keys of a VPC endpoint are the
  exception: a request that is declared to use none does not have them.
- **Denials with a source not known:** a denial is confirmed also when a policy
  that can only limit is not known, such as a permissions boundary or a policy of
  the organization. It stays `UNKNOWN`
  - when a policy that can grant is not known: one of the caller, of its groups or
    of the resource;
  - when the request does not say how it reaches AWS, and declares `aws:SourceIp`
    or a key of a VPC endpoint;
  - when a policy names `aws:PrincipalOrgID` or `aws:ResourceOrgID`, and the
    evidence does not say whether the account is in an organization;
  - when a session policy is declared: it is not read
    ([REQUEST_CLASSIFICATION_MODEL.md](phase-08/m4c/REQUEST_CLASSIFICATION_MODEL.md#from-regions-to-a-decision)).

  It can stay `UNKNOWN` too when the policies of an organization were read only in
  part, for example because the list of one level is missing or not complete.
- **Where a path begins:** a principal that the evidence does not show as one
  current identity is refused. Such a path has no outcome, not `UNKNOWN`.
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
- A file made for the purpose can keep the product busy for minutes, or stop it
  without an outcome. The size of every input is bounded, and so is the work on
  the values of its conditions, but one request may need up to 256 questions to
  the evaluator, each with up to 15 seconds, and a record of evidence can become
  much larger than the file it comes from. Give a run over files that you do not
  trust a limit of time; the confined profile has one.
- A report names accounts, ARNs and policies, and can name parts of a network
  when they are why an outcome is `UNKNOWN`. A workspace holds the policy
  documents. Treat both as confidential when the data is
  ([READING_REPORTS.md](phase-08/m5/READING_REPORTS.md)).
- The checks run on Linux. Windows and macOS are not tested in the public
  checks.
