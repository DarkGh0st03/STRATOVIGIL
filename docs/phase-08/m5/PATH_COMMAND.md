# One declared path of several steps

**Status:** implemented (`src/domain/path-spec.ts`,
`src/application/classify-path.ts`, `src/application/path-history.ts`; the
check is in `src/application/verify-classification-run.ts`).

```text
stratovigil classify-path --workspace <dir> --run <ingest-run-id> --path <file>
            [--group-fixture <dir> --group-config <file>]
stratovigil verify --workspace <dir> --run <run-id>
stratovigil report --workspace <dir> --run <run-id> --verification <verify-run-id> --format html --output <file>
```

The command says whether a path that somebody already wrote down holds in the
model. It looks for no path, step or request, proposes none, and completes none
that is missing. It performs nothing.

## The file

`path-spec/v0.1` is one JSON object. An unknown field is refused.

| field | content |
| --- | --- |
| `historyId` | a name for the history |
| `candidate` | the declared path, by the `CandidatePath` contract |
| `start` | ARN of who acts first: a user with its long-term credentials, or a role in the session of `startSession` |
| `startSession` | only for a role: the session it has already, by its origin (`assume-role`, or `ec2-instance` with the ARN of the instance), name, source identity, transitive tag keys and whether it has a session policy |
| `steps` | 1 to 16 steps, in order: `assume-role` with the role and the parameters of the call, `launch-instance` with the role, the instance profile and its assumption, and the resources, `read-object` with the ARN of the object and the assumption that no key of AWS KMS encrypts it, or that a named one does, or `operation` with a documented IAM operation, its target, its identifying parameters and, for a call that writes a policy document, the exact text of the document as `PolicyDocument`, up to 4,096 characters |
| `requests` | one request for each step, for each [permission beside a role assumption](../m4c/HISTORY_CLASSIFICATION_MODEL.md#the-permissions-beside-a-role-assumption) and for each [resource of a launch](../m4c/HISTORY_CLASSIFICATION_MODEL.md#the-requests-of-a-launch), with their declared key domains |

The candidate and the steps say the same path twice. This is on purpose:
neither is made from the other, and a difference between them leaves the path
`UNKNOWN`. After a role is assumed, the request of the next step names the
session, `arn:aws:sts::<account>:assumed-role/<role>/<session name>`. After a launch the
session name is `i-00000000000000000`, because the id of the instance is not
known.

What the requests declare of their context is compared with the evidence and
with the step. Between steps only the times, that of a request and that of the
issue of the credentials of a session, and the second factor of one session are
[compared](../m4c/HISTORY_CLASSIFICATION_MODEL.md#the-request-of-a-position):
a tag of the caller declared with one value at one step and with another at the
next is accepted. Each declaration is listed as an assumption of its own step.

A principal is named by ARN and has to be one current identity of the
evidence. An ARN of a deleted principal, or of none, is refused.

## What happens

1. The state after each declared operation is computed from the documented
   catalog. It is hypothetical.
2. The history over these states is stored and verified. If the verifier does
   not obtain it again, nothing is published.
3. Each request is classified on the state before its step, and the claim is
   verified.
4. The candidate is bound to the history and the requests, and the binding is
   verified ([PATH_BINDING_MODEL.md](../m4d/PATH_BINDING_MODEL.md)).
5. A `classify` run is published. Besides what every such run names it has the
   candidate as an input, and the binding and its verification as outputs. Its
   outcome is the one of the path.

`verify` repeats steps 3 and 4 from the store, with the check of the history
that they rest on. The check `path` fails when the candidate, the binding, its
verification or the outcome is not the one obtained now. A run that names only
a part of these objects is refused.

## Outcomes

| outcome | when |
| --- | --- |
| `VALIDATED` | the path is bound and every request is granted at its step |
| `REJECTED` | the path is bound, and a step is denied or violates a constraint that its session carries. The one candidate is refuted, not every way to the same goal |
| `CONDITIONAL` | the path is bound and one step depends on one key of its context |
| `UNKNOWN` | the path is not bound, or something about a step is not established |

The summary lists the differences that leave a path unbound. The report shows
them under what is missing. They name a part of the path, such as
`RoleSessionName`, and never its value.

`UNKNOWN` is a completed command and ends with 0. `authorization` is always
`not-established`.

## What is refused

| code | reason |
| --- | --- |
| `malformed-path` | the file does not follow the contract |
| `unknown-principal` | an ARN does not name one current identity |
| `unsupported-operation` | the catalog has no documented effect for the operation |
| `parameters` | the parameters are not exactly the identifying ones and the written document, in their documented form |
| `policy-document` | the text that a step writes is not a JSON document within the bounds |

## Limits

- A written document that is JSON and not a policy that can be read is not
  refused. The steps that depend on it are `UNKNOWN`.
- The size that AWS allows for a policy is not checked.
- The request of an IAM operation is decided by the policies of the caller
  ([IDENTITY_CHANGE_MODEL.md](../m4d/IDENTITY_CHANGE_MODEL.md)). Whether the
  call would succeed is not asked.
- What the session of the start carries is taken as declared, and nothing asks
  how somebody came to it. A role as `start` without a session is not refused,
  and the path is `UNKNOWN`.
- A path that begins with a user needs the group evidence for that user. Without
  it the first step is `UNKNOWN`.
- The states of the history use one maximum age: the shortest one that the
  configuration of the ingest run allows for any class of evidence.
- The history and its verification are stored before the run is published. When
  a later part is refused they stay in the workspace, and no run names them.
- The tests are synthetic and written with the code. They are not an
  independent evaluation.
