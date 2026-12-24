# Binding a candidate path to a supplied history

**Status:** implemented (`src/domain/path-binding.ts`,
`src/validation/path-binding.ts`, `src/verification/path-binding-verifier.ts`,
`src/application/path-exposure.ts`). `classify-path` is the command that uses
it ([PATH_COMMAND.md](../m5/PATH_COMMAND.md)).

## What it is for

A candidate path of several steps is a claim by somebody else: these
principals, these steps, in this order, reach this goal. A supplied history is
what this tool can check: each step with its state, its overlays and its
constraints. A set of requests says which call is made at each step.

The binding answers one question: are the three about the same path? It is a
check. It does not propose a candidate, a step, a parameter or a request, it
does not complete one from another, and it does not look for another path to
the same goal.

## The outcome

| the path is bound | the history is classified as | outcome of the path |
| --- | --- | --- |
| yes | `VALIDATED`, `REJECTED`, `CONDITIONAL` or `UNKNOWN` | the same |
| no | anything | `UNKNOWN` |

The classification is the one of the whole history, as verified over the
state before each step. Outcomes of single steps are never combined here. The
history, its classification and the binding are all verified at the time the
outcome is exposed, by code that does not import the engine.

`authorization` stays `not-established`. An outcome is about the declared path
under the stated model and assumptions. `REJECTED` says that this path does
not hold as declared; it does not say that the goal cannot be reached.

## What has to be the same

Everything that one side says has to be said by the other. A difference is an
issue with a code, the step it is about and a subject. Nothing is repaired.

| code | what is compared |
| --- | --- |
| `initial-state` | the history starts from the state of the snapshot, unchanged; the abstract state of the candidate is what the session of the start carries, and empty for a user |
| `foothold` | the first principal, and one capability: `long-term-credentials`, or `role-session` when the history begins in a session |
| `steps` | the number of steps, numbered from 1 |
| `family` | `assume-role`, `pass-role-run-instances`, `s3-get-object`, `modify-iam-policy`, `remove-permissions-boundary`; every other family has no step |
| `actor` | the principal whose session or credentials act at the step, by the ARN of the user or role |
| `target` | the principal the step is on, by ARN |
| `parameter` | every parameter once, with the same text |
| `free-parameter` | the candidate leaves no parameter open |
| `request` | exactly one readable request for each step, for each [permission beside a role assumption](../m4c/HISTORY_CLASSIFICATION_MODEL.md#the-permissions-beside-a-role-assumption), for each [resource of a launch](../m4c/HISTORY_CLASSIFICATION_MODEL.md#the-requests-of-a-launch) and for the [key of an object](../m4c/HISTORY_CLASSIFICATION_MODEL.md#the-request-of-a-reading), and no other |
| `goal` | the action and the resource of the last step; for a launch, `iam:PassRole` on the role; for a reading, `s3:GetObject` on the object, as a `resource` |
| `assumption` | every assumption of a request, of a declared key domain, of an instance profile or of the encryption of an object is declared by the candidate, by identifier, and no identifier twice |
| `domain` | the accounts and services of the path, the account that the request of a reading names for the bucket, the account and the region of its key, and the regions its requests and launches name, are inside the domain of the candidate, and the steps inside its bound |

A candidate may declare more assumptions, accounts, services or steps than the
path uses.

### The session of the start

When the history begins in a session, the abstract state of the candidate has
to be `RoleSessionName`, `InstanceArn` when it is the session of an instance,
and `SourceIdentity` when it has one, each once and with the same text. A
candidate has no words for its transitive tag keys or its session policy: a
session that has one of them gives an `initial-state` issue.

### Parameters

For a role assumption: `RoleSessionName`, `SourceIdentity` when the history
passes one, and `ExternalId` when the request states `sts:ExternalId`. For an
operation: the parameters of its claim, such as `PolicyName` or `PolicyArn`,
and `PolicyDocument` for a call that writes one.

For a launch: `InstanceProfileArn`, and `Resource.1`, `Resource.2` and so on in
the order of the step. The use of the credentials of the instance is no
transition of its own, so the family `instance-credentials` has no step.

For the reading of an object: `KmsKeyArn` when the history says that a key
encrypts it, and nothing otherwise. The target is the object.

A document is compared by its text. The step holds a digest of the content it
writes, and the document with that content is supplied beside the history. The
`PolicyDocument` of the candidate has to be that document byte for byte: the
same policy with other spaces is a `parameter` issue, and so is a step whose
document is not supplied.

The request of an operation may state `iam:PolicyARN` once, as the text of
`PolicyArn` of its step. Whatever else it states of a key of IAM, such as the
tags or the boundary of the target, is a `parameter` issue: a candidate has no
word for it.

`ExternalId` is compared only when the request declares it once, as one text,
in any letters of the key. A request that gives it as a list or through a
domain of values speaks of an identifier without saying which: that is a
`parameter` issue, whether or not the candidate names one. A request that
declares it absent has no such parameter.

Three things have no text in a history and cannot be compared: session tags,
transitive tag keys and a session policy. A step that has one of them gives a
`parameter` issue, whatever the candidate says of it.

## How it is verified

The engine compares the steps of the history and the transitions of the
candidate side by side. The verifier writes down the one path the history and
its requests describe, and asks whether the candidate is that path. Two facts
are established in different ways on the two sides:

- who acts: the engine reads the actor each step names; the verifier follows
  the target of the last role assumption;
- where the history starts: the engine reads the generation of the first
  overlay; the verifier compares its digest with the one of the adapter.

The verifier also rebuilds the digests of the candidate, the snapshot and the
requests. The issues have to be the same, by code and step. A binding that
says less, more or something else is `FAILED`, and the outcome is `UNKNOWN`.
A list of 256 issues is cut there; its content is then not compared, and the
path is not bound anyway.

## Limits

- One path at a time. A candidate with branches or open parameters is not
  bound.
- The goal is an action of the last step on a user, a role or an object of
  Amazon S3. Other services, resources and data are outside.
- A request may justify a fixed value as one the caller chooses. The outcome is
  about that value, and the choice stays among what the classification lists as
  not discharged.
- Of an assumption only the identifier is compared. A request has no text for
  it, so a candidate may describe it in words that do not fit.
- The subject of an issue is in the words of whoever made the binding. The
  verifier rebuilds its code and its step. The outcome is `UNKNOWN` whatever it
  says.
- `DurationSeconds` is not modelled; a candidate that states it is not bound.
- The tests are synthetic and written with the code. They are not an
  independent evaluation.
