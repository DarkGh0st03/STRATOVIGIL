# The view of a result

**Status:** implemented (`src/domain/result-view.ts`,
`src/application/result-view.ts`, `src/application/path-record-binding.ts`,
`src/application/classification-record-binding.ts`). `report` and
`explain` give it to a reader ([REPORT_FORMATS.md](REPORT_FORMATS.md)).

`result-view/v0.2` is one bounded document about one stored run: a validate
run, or a classify run of a supplied request or history. Every form of a
report is made from it, so that they cannot say different things.

**A view repeats a result and never makes one.** The label comes from the
exposing function of that artefact. A view that cannot be built completely is
refused; there is no partial one.

## Whether a verification counts

The caller may name the run that published a verification record. The record
counts only when it is about exactly this run and was made by the running
build. Otherwise the status is `PENDING` and `notBound` says why, from a
closed list:

| reason | meaning |
| --- | --- |
| `no-record` | none was named, or the named run has none |
| `other-result`, `other-certificate` | it is about another run, result or certificate |
| `other-snapshot`, `other-specification` | it is about other evidence, or another request or candidate |
| `other-configuration`, `other-profile` | it was made under another configuration or semantic profile |
| `other-components`, `other-build` | other versions, in the record or in the run it is about, or another build |
| `malformed-record`, `unsupported-version` | it does not follow from its own checks or from the claim it is about, or not the contract this build reads |

A record of a classification follows from its claim when the claim, the stored
verification of it and, in a history, every step can have the outcome it says.
A claim that denies in every state has no `VALIDATED`, whoever wrote the record.

For paths these are the rules `inspect` already had, now in one place.

A record in the store shows integrity and context, not who wrote it. Whoever
can write the workspace can write one. `verification: 'stored-record'` says
that a stored record was used and that nothing was verified again.

A classification that is `unknown` has no verified content, also when its
status is `VERIFIED`: only its inputs and its rules were verified. Its reasons
are what the engine says, and `content` is `claimed`.

The two exposure rules stay as they are. A path that was not verified is shown
as `UNKNOWN` when the engine says `REJECTED`, and as provisional when it says
`VALIDATED`. A classification that was not verified is always `UNKNOWN`.

## Sections

All are always present, except `exposure`.

| section | content |
| --- | --- |
| `subject` | kind, ids, account ids, ARNs, IAM unique ids of the current identities |
| `outcome` | the claim of the engine, the verification status, the exposed label, why a record does not count, the checks that did not pass, and whether the other sections are `verified` or only `claimed` |
| `scope` | what the result is about and its limits; `authorization` is always `not-established` |
| `assumptions` | id, the words of whoever declared it, and its use; possession of the initial session is marked |
| `configuration` | digests, analysis time, semantic profile, freshness policy, declared domains, bounds, and each value that differs from its default |
| `transitions` | for each step the actor, the action, the resource, the preconditions with their status, the effect and the digests of the states |
| `rules` | the deciding statements by policy, document digest and place, and the registry and catalog entries with what they cite |
| `coverage` | acquisition, freshness and completeness by class of evidence, what is missing, the policy sources of each request, and its [network](#the-network-of-a-request) |
| `uncertainty` | why there is no stronger outcome |
| `conditional` | the `conditional-statement` of a verified CONDITIONAL request, or null |
| `exposure` | only when the reader names an import: what [another tool reported](../network/IMPORTED_EXPOSURE_MODEL.md) about internet exposure. It is not part of the result, and a verification says nothing about it. Without it the view has the bytes it had before this section existed |
| `provenance` | run ids, digests, versions and the build that shows the result |
| `omitted` | how many entries were left out of the lists that may be shortened |

`INPUT_ERROR` is marked with `inputError`. It is none of the four labels.

## The network of a request

`coverage.network` has one entry for each step, or one for a single request:

- `state` and `assumptionId`: the network path that the input declares, and the
  assumption that it rests on. `state` is null for a step without a request.
- `keys`: each of the condition keys about the network, `aws:SourceIp`,
  `aws:SourceVpc`, `aws:SourceVpcArn`, `aws:SourceVpce`, `aws:VpcSourceIp`,
  `aws:VpceAccount`, `aws:VpceOrgID` and `aws:VpceOrgPaths`, with its status.

| status | meaning |
| --- | --- |
| `absent`, `present` | the request has one known state of the key, which the declared path, or a declared key, gives |
| `derived` | the request declares the subnet it comes from (`from-vpc-subnet`), and the evidence about the network gives the key one state, which may be its absence. A key that the request declares as well has the row above |
| `declared` | the key varies over what the caller declared |
| `unknown` | a policy may compare it, and nothing says what it is |
| `not-referenced` | the claim has a conclusion, every class of policies that may apply is complete, every condition was read, and none compares it |

Without a verification that counts and passes every key is `unknown`. Where a
policy may be missing, was not read whole or was refused by the evaluator, a key
that no other policy compares is `unknown` as well. For a verified claim
without a conclusion the other statuses are what the claim says, and
`outcome.content` is `claimed`. No value is shown, no outcome depends on this
section, and nothing is contacted.

## What a view leaves out

- Policy documents, condition values, values of the request context and
  parameter values. A declared domain is given as a number of values and a
  digest. A digest of few or guessable values does not hide them.
- The text of an uncertainty, unless its code is on a closed list of codes
  whose text names only classes, places, keys, statements and bounds. The text
  of any other code may repeat a value, so only the code is shown. One code on
  the list names more: for a request [from a subnet](../m4d/OBJECT_ACCESS_MODEL.md#from-a-subnet)
  `source-not-complete` says why its way or the policy of its endpoint is not
  established. It can name ids of the network, an address block or a DNS name,
  and such an id can be equal to a value of a condition or of the context.
- The details of preconditions and checks. They are in the records that the
  provenance names.
- For a decision that depends on the context, which statements decide. Their
  number is in `omitted.rules`. Naming them would tell the states apart, and
  the conditional statement does not.
- The statement id (Sid) of a deciding statement of a classification: the
  classification records places, not ids.

In a history the preconditions of a step are that the principal the step before
it left makes the request, that the role it obtains exists, that the request is
authorised, and that the call succeeds, which is never known here. For a launch
they are also that the service can assume the role and that the instance profile
holds it, which the path declares and nothing shows. Without a verification that
passes all of them are `unknown`. The state is that of the policies: a role
assumption, a launch and a read leave it as it was, and both digests are the
same. A permission that a step needs beside its action has the authorisation
alone. A single request has neither.

Identifiers are shown: ARNs, names of policies, keys, ids and the words of
declared assumptions. A session name is part of an ARN.

## Limits

- The view trusts the workspace for nothing but its bytes, and reads the
  ingest run with its full integrity check.
- Without a verification that counts, every section is what the run says of
  itself.
- A declared path of several steps is shown with the kind `declared-path`, over
  the view of its history. Each difference that leaves it unbound is an entry
  of `uncertainty` with the stage `path`; it names a part of the path and not
  its value.
- A `CONDITIONAL` history names no key. The summary of `verify` does, and the
  report says that a history has no statement about it.
- Sizes are bounded, and a view over the bound is refused.
