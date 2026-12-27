# Classification of one supplied request

Contracts: `stratovigil.request-classification/v0.2` and
`stratovigil.classification-verification/v0.2`. Classifier 0.14.0, context
builder 0.12.0, rules of the conclusion 0.11.0, verifier 0.24.0.

## What it answers

The input is one supplied synthetic request, an evidence snapshot, the stored
policy documents and, optionally, declared domains for context keys and
[evidence about the groups of a user](GROUP_POLICIES_MODEL.md). The
question is whether the decision of the policies is the same for every state
the request context may be in.

The answer is about the model. It does not say that AWS authorizes the
request, that the request would succeed, or that a configuration is safe.
Every artefact carries `authorization: not-established`. No request is
executed, and none is generated: only the supplied one is classified. A
`CONDITIONAL` outcome names the key the decision depends on. It gives no value
that would obtain access.

## States of the context

| Class | Key | States |
| --- | --- | --- |
| D | fixed by the evidence, by a documented absence or by a declared assumption | one |
| A | chosen by the caller of the operation, under a catalogue rule | the declared choice |
| V | environmental, or with a declared domain | every state of its type, or the domain |
| U | nothing is known | every state of its type |

A declared domain is an assumption with an identifier. A domain for a key that
is already determined is refused, and so is a declaration that contradicts the
evidence.

The evidence does not always give the value of a key, but can still exclude
some. A declared value has to be one the request can have, and so has every
state of a domain. If not, the request is `unknown`, with
`context-inconsistent-with-evidence` or `domain-against-evidence`. One
impossible state is enough: it could be the only one that is allowed, and the
outcome would be `CONDITIONAL` on something that cannot happen. Classifier
0.4.0 accepted a domain with one possible state.

| Key | What a request can have, from context builder 0.3.0 |
| --- | --- |
| `aws:userid` | the unique id of the user; for a role, its unique id and the name of the session. One state when both are known. A role without a named session leaves the name open, and evidence without the unique id leaves the id open; the key is never absent |
| `aws:username` | the name of the user; absent for a role |
| `aws:PrincipalType` | `User` or `AssumedRole` |
| `aws:PrincipalServiceName`, `aws:PrincipalServiceNamesList`, `aws:AssumedRoot` | absent: the caller is a user or a role |
| `aws:TokenIssueTime` | present for a role; in a supplied history, absent for a user that begins with long-term credentials |
| `aws:MultiFactorAuthPresent`, `aws:MultiFactorAuthAge` | for a role, absent, or `false` for the first one (from context builder 0.4.3): the credentials of [`sts:AssumeRole`](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_configure-api-require.html) hold nothing about a second factor, and the keys are [not there for a federated identity](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html) |
| `aws:PrincipalOrgPaths`, `aws:ResourceOrgPaths` | absent for an account outside every organisation; for a member, paths that begin with its organisation |
| `aws:SourceVpc`, `aws:SourceVpce`, `aws:SourceVpcArn`, `aws:VpcSourceIp`, `aws:VpceAccount`, `aws:VpceOrgID`, `aws:VpceOrgPaths` | absent when the request is declared to use no VPC endpoint: one state, and nothing else has to be declared (from context builder 0.11.0; before, a condition on such a key left the outcome open). For a request [through one](../m4d/OBJECT_ACCESS_MODEL.md#through-a-vpc-endpoint), or [made by Amazon S3](../m4d/KEY_USE_MODEL.md#a-call-that-amazon-s3-makes), see its own table |
| `aws:RequestedRegion` | for a change of a policy in the partition `aws`, `us-east-1`, where [every request to IAM is made](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_examples_aws_deny-requested-region.html). For `iam:PassRole` and in other partitions AWS does not say it, and a request that declares it is unknown |
| `aws:SourceIp` | present when the request is declared to use no VPC endpoint, absent when it is declared to go through one. For a request [from a subnet](../m4d/OBJECT_ACCESS_MODEL.md#from-a-subnet), as the evidence has it |

Some keys are about one thing, and a request cannot say it in two ways (from
classifier 0.6.1):

- `aws:CurrentTime` and `aws:EpochTime` are the same second.
- `aws:CalledViaFirst` and `aws:CalledViaLast` are the first and the last value
  of `aws:CalledVia`. The three are there together or not at all.
- `iam:ResourceTag/<key>` and `aws:ResourceTag/<key>` of a role or a user are
  one tag.
- `aws:SourceVpcArn` ends with the VPC that `aws:SourceVpc` names. AWS gives the
  ARN for some services only, so it may be absent. The account in the ARN is not
  compared with `aws:VpceAccount`: an AWS service can create an endpoint in a
  subnet that another account shares, and AWS does not say whose it is.
- `kms:EncryptionContextKeys` lists the names of the `kms:EncryptionContext:`
  keys that are there.
- The three `aws:CalledVia` keys are there only in a request that a service
  makes for the caller, where `aws:ViaAWSService` is
  [`true`](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_forward_access_sessions.html).
- `aws:MultiFactorAuthAge` is there only when a second factor was used, so with
  `aws:MultiFactorAuthPresent` `true`.

The last two hold in one direction: AWS does not say in those words that the
first key is there whenever the other is `true`, and such a request is accepted.

A declared time that names no zone agrees with nothing. Where the request
declares one of them, the other has to agree, and does not vary. Where a condition reads both, and one has a domain while the other has one
too or varies, the request is `unknown` with `domain-against-evidence`: the
pairs of their values would hold some that no request has. So it is for a domain
of `aws:CalledVia` beside a declared first or last value.

The source is the AWS page on
[global condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html).

### Values that no such request has

From classifier 0.7.0 every declared value, every value of a domain and every
key that is said to vary goes through one place, which says whether the key can
be missing and what it can hold for this caller and this action. The verifier
has a place of its own for it. What cannot be true leaves the request
`unknown`.

| Key | What a request can have |
| --- | --- |
| `aws:CurrentTime`, `aws:EpochTime`, `aws:RequestedRegion`, `aws:SecureTransport`, `aws:ViaAWSService`, `aws:UserAgent`; `sts:RoleSessionName` in `sts:AssumeRole` | never absent |
| `aws:SecureTransport` | `true` for every action of [AWS STS](https://docs.aws.amazon.com/general/latest/gr/sts.html), [IAM](https://docs.aws.amazon.com/general/latest/gr/iam-service.html) and [AWS KMS](https://docs.aws.amazon.com/general/latest/gr/kms.html), whose endpoints are HTTPS only. The rule is by action: other services take HTTP too. `iam:PassRole` is left out, because the service that gets the role checks it in a request of its own |
| `aws:TokenIssueTime` | not after the time of the request, in whole seconds, and not more than 12 hours before it for a role, 36 for a user |
| keys of a role session: those that EC2, Lambda, Systems Manager, CodeBuild, Glue, a chat application, SAML or a web identity adds, `aws:SourceIdentity`, the keys of the identity store and `aws:OriginIdentity/` | absent for a user |
| the same keys, for a role | those of one origin. `ec2:SourceInstanceArn` and `ec2:RoleDelivery` are there together or not at all |
| `aws:MultiFactorAuthPresent` | for a user whose `aws:TokenIssueTime` is declared absent, not `false`: with long-term credentials the key [is not there](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_configure-api-require.html) |

A key that AWS documents with one value has no list, not even of one value. A
declared list and a domain of lists are refused for it, and where the policies
compare it only with set operators it does not vary. This holds for every key of
`aws:`, `sts:`, `iam:`, `ec2:`, `lambda:`, `ssm:`, `codebuild:`, `glue:`,
`identitystore:`, `saml:`, `kms:` and `s3:` that is not
[listed as holding several](#lists-tested-as-single-values). The list is complete
for `kms:`, `iam:`, `ec2:`, `s3:` and `sts:`. Lambda, Systems Manager, CodeBuild,
Glue and the identity store have more such keys, for example `lambda:SubnetIds`,
that no request decided here has. A list declared for one of them gives
`UNKNOWN`.

The form of these values is checked too, as AWS writes them:

- `aws:CurrentTime`, `aws:EpochTime` and `aws:TokenIssueTime` are an ISO 8601
  date with its zone, a day alone or a whole number of seconds;
- booleans are `true` or `false`, in lower case;
- `aws:RequestedRegion` looks like the code of a Region;
- `sts:RoleSessionName` has 2 to 64 characters and `sts:ExternalId` 2 to 1224,
  among those of the
  [API](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html);
- `aws:MultiFactorAuthAge` is a whole number of seconds, at most 129600, the
  [longest session of a user](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html);
- `ec2:RoleDelivery` is `1.0` or `2.0`;
- a tag has a key of 1 to 128 characters and a value of at most 256;
- `aws:SourceIp` is one public address, and no block: the request is declared to use no VPC
  endpoint.

Some of this is a reading of the project and no sentence of AWS. A request
that it excludes is not said to be impossible, only not concluded:

- The 12 hours are the longest duration of an `sts:AssumeRole`. For
  credentials that a service gives, those of an EC2 instance among them, AWS
  documents
  [no such limit](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_manage-assume.html).
  A single request does not say where its credentials come from, so an older
  issue is not established for any role.
- AWS excludes in so many words only an instance that is a managed one too.
  That two other origins do not go together is a reading.
- Private addresses are refused in every request without a VPC endpoint.

A value that a request can have is not checked against the rest of it. Two
examples: a request for `iam:PassRole` can lack `iam:PassedToService`, because
[some services do not support the key](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html),
and the values of the keys of EC2, KMS and S3 are not compared with the form
that the service gives them.

Any other key is taken as declared, an assumption that nothing here compares
with the evidence:

- `aws:SourceArn` and its companions for the account and the organization;
- the time as such, and a Region that has the right form and does not exist;
- the second factor of a user. `true` is accepted with long-term credentials
  too, because the call of `sts:AssumeRole` can bring the code itself;
- the text of an ARN, an agent or another identifier;
- a list for a key of a web identity, such as `accounts.google.com:amr`: some
  of them hold several values, and no list here says which;
- the age of a second factor beside long-term credentials, though the code then
  comes with the call itself.

In a history the origin of the credentials is known, and
more declarations are refused ([HISTORY_CLASSIFICATION_MODEL.md](HISTORY_CLASSIFICATION_MODEL.md#the-request-of-a-position)).

An environmental variable makes no claim about its value, and takes every
state of its type. Where a table says that the key is always present, its
absence is not one of them. Where a table or another declared key leaves only
some values, or says that the key is absent, the key counts as unknown (class
U): the outcome is not `CONDITIONAL` on it. Two keys that limit each other, such
as the issue time and the time of the request, do not both vary or have a
domain.

## From regions to a decision

Each key is split into regions on which every condition that names it has one
truth value ([INDEPENDENT_PARTITION_MODEL.md](INDEPENDENT_PARTITION_MODEL.md)).
A **cell** takes one region of each key. On a cell every condition of every
participating policy is constant, so one evaluation decides it.

| Decisions of the cells | Status of the engine |
| --- | --- |
| all allow | `allowed-in-every-region` |
| all deny | `denied-in-every-region` |
| both | `depends-on-context` |
| one or more not established | `unknown` |

The number of cells is bounded (`maxCells`, at most 256). Over the bound no
cell is evaluated and the status is `unknown`. A lower bound can only remove a
conclusion.

An explicit Deny that was read stands in the engine even when another source
is incomplete or another condition was not read. Every other decision needs
all of them, with one exception. A permissions boundary, a session policy, an
SCP, an RCP and the policy of a VPC endpoint grant nothing by themselves: they
[limit what other policies grant, and an explicit Deny in any policy stands](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html).
When one of them is not known, a request that the known policies deny is
denied all the same, for either reason: an explicit Deny, or no Allow.

From version 0.22.0 the verifier confirms such a denial too. It rebuilds the
table of sources with the unknown class in it, asks that the claim names that
class as not complete and uses no policy of it, and decides every cell from
the other policies. It never confirms an Allow, nor an outcome that depends on
a key, while such a class is unknown. What can grant has to be known: the
policies of the caller and of its groups, and the policy of the resource. A
session policy that is declared, but not read, still makes it `INCONCLUSIVE`,
and so does anything that a statement leaves open. Two more things do:

- the request does not say how it goes through the network, and declares
  `aws:SourceIp` or a key of a VPC endpoint. Which of these can be there
  together depends on the way, so the way has to be declared too;
- a policy names `aws:PrincipalOrgID` or `aws:ResourceOrgID`, and it is not
  known whether that account is in an organisation. An explicit Deny would
  stand here as well; the verifier does not look for that.

Then the denial is exposed as `UNKNOWN`.

## Permissions beside the action

A role assumption that carries certain elements needs a second permission, in
the policies of the caller and in the trust policy. Only the action of the
request is evaluated, so an Allow of it does not establish the second one.

| Passed with the call | Context keys that say so | Also needed |
| --- | --- | --- |
| session tags | `aws:TagKeys`, `aws:RequestTag/…`, `sts:TransitiveTagKeys` | `sts:TagSession` |
| a source identity, also one the session of the caller already has | `sts:SourceIdentity`, `aws:SourceIdentity` | `sts:SetSourceIdentity` |
| provided contexts | `sts:RequestContextProviders`, `sts:RequestContext/…` | `sts:SetContext` |

Sources:
[session tags](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html),
[source identity](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html)
and the
[service authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_sts.html).

- A cell in which one of these keys is present is never an Allow. Its reason
  is `additional-permission-not-modelled`. A key that is absent, or a list
  that is empty, passes nothing.
- A declared domain with a value for one of these keys, or a declaration of the
  environment, says that the key may be there. It counts also when no policy
  names the key: such a request is never an Allow. When a condition does name
  the key, each region says for itself whether the key is there. Before
  classifier 0.3.0 a key that no condition named was not looked at.
- A denial is not affected: a second permission cannot undo it.
- A key that nobody declared may still have been passed. Every classification
  with an allowed cell lists the assumption
  `model-no-undeclared-session-elements`, and the verifier requires it.
- The policies are not searched for the second permission. Even a policy that
  grants both gives `UNKNOWN` for this request alone. `sts:SetSourceIdentity`
  and `sts:TagSession` can be asked as requests of their own, and in a history
  each has a position, so that the step can be allowed
  ([history model](HISTORY_CLASSIFICATION_MODEL.md#the-permissions-beside-a-role-assumption)).
  `sts:SetContext` cannot.
- Asked alone, each of the two has to be allowed in a policy of the caller,
  within its permissions boundary, and in the trust policy. AWS says that
  `sts:SetSourceIdentity` is
  [required in both](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html);
  of `sts:TagSession` it is less explicit, and the same is asked. An Allow
  that rests on less is no conclusion: its reason is
  `permission-in-one-policy`, and the outcome is `UNKNOWN`. Before the rules
  0.11.0 a trust policy that named the role, the session or everyone was taken
  as enough. Requests for these two permissions classified as `VALIDATED` or
  `CONDITIONAL` before are to be classified again.

## Lists tested as single values

Some keys hold a list (`aws:TagKeys`, `aws:PrincipalOrgPaths`,
`aws:CalledVia` and others, `MULTIVALUED_KEYS`). A condition on one of them
without `ForAllValues` or `ForAnyValue` has
[no documented result](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html).
Such a condition is not read, also when the request declares the key: the
reason is `set-operator-missing`. An Allow needs every condition, so there is
none. A Deny without such a condition still stands.

The opposite case is not read either, from classifier 0.3.0: a set operator on
a key with one value, also when the value is known (`key-not-split`,
`valuedness`). AWS advises against it and does not say what it gives.

## Keys compared with what they never hold

AWS documents the form of some values: an address, a date, a number, `true` or
`false`. A policy can compare such a key as something else, for example
`StringEquals` on `aws:SourceIp` with `10.0.0.0/8`. No request has an address
written so. If the request only says that the key varies, its states would be
split by a value that cannot occur, and the key would seem to decide. From
classifier 0.6.0 such a key counts as unknown. The outcome is `UNKNOWN`, unless
it is the same in every state.

- The one exception is a boolean compared as text with one of its two values,
  and only with that one.
- From classifier 0.7.0 it is the same for a value that has the right type and
  that no request has by the rules above: a session name of one character, a
  block of private addresses, an age over the longest session. It is so also
  when the policies name both versions of `ec2:RoleDelivery`, as nothing else is
  left.
- A declared value and a declared domain are used as they are written, once they
  have passed those rules.
- Whether a condition holds always, or never, over the values that can occur is
  not asked, and such a key still appears as the one that decides. Examples are
  a date that has passed, a pattern with a wildcard that no value of the right
  form matches, `aws:MultiFactorAuthAge` below 0 or from 0 on,
  `ec2:RoleDelivery` below 1 or from 1 on, and blocks of `aws:SourceIp` that
  together cover every address.
- The list of forms was copied from the
  [global keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html)
  and the
  [service authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_sts.html)
  by hand, once in the engine and once in the verifier. A key that is not in it,
  or one with an ARN or another identifier, is taken to hold whatever the policy
  compares it with.

## Principals named by a unique id

AWS stores the principals of a policy as
[unique ids](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)
and shows the ARN while the principal exists. A policy can therefore name a
user or a role by an id such as `AROA…`. The evaluator compares ARNs only, and
would take the caller for somebody else: a Deny would be missed, and a grant
too. Each reader looks for these ids itself. An id is about somebody else only
when the evidence records the id of the caller, or of the role of the session
that asks, and it is a different one. Otherwise nothing is concluded
(`principal-id-not-established`), whatever the other statements say. The same
holds for the resource policies of the other services and for the trust policy
of a path.

An ARN can miss the caller too. `role/app` in the account of `role/team/app`
names no other role, because
[a name is unique in its account and is not distinguished by case](https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateRole.html).
AWS should not store such a policy, and evidence written by hand can hold one.
The evaluator takes it for somebody else in a request of the role, and for the
role in a request of its session, whose ARN has no path. An ARN with the
account, the type and the name of the caller, and another path or other
capitals, therefore leaves the request open (`principal-arn-not-established`).

When a claim names a Deny that the evaluator does not name, the verifier asks
again with that one as the only Deny. If it denies, the cell is not confirmed
and not refuted. If it does not, the claim is false.

## NotPrincipal

AWS documents that a role trust policy
[cannot use `NotPrincipal`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html).
A trust policy in the evidence that does gives `UNKNOWN`, whoever it names.
The adapter does not ask the evaluator, and the verifier looks for the element
itself. The case of a resource policy is in the
[support matrix](../m2b/SUPPORT_MATRIX.md).

## Independent verification

The verifier covers `sts:AssumeRole` on a role, asked by a user, a role or a
role session, without VPC endpoint policy, session policy or service-linked
role (when the request does not say whether there is one of the first two, only
a [denial](#from-regions-to-a-decision) is confirmed), and the calls of the pages about one family. A read of an object can go
through a VPC endpoint, declared or derived from the evidence.
A permissions boundary and managed policies of the caller are read as
[CALLER_POLICIES_MODEL.md](CALLER_POLICIES_MODEL.md) says.
From the inputs, and without the resolver, context builder, partition builder
or classifier of the engine, it rebuilds:

1. the bindings to request, snapshot, domains, group evidence and semantic
   profile;
2. the participating policies, all of them and each under its name in the
   evidence, and the table of sources with what is known of each. The policies
   of groups carry a number too, as two groups may each have one of the same
   name; it only has to be the number of no other;
3. the states of every key, and the regions;
4. the cells: every combination, once, in order;
5. the decision of every cell, the statements that decide it, and for a
   denial its basis: an explicit Deny, a filter or a trust policy without an
   Allow, or no Allow in all sources together;
6. the status, the list of assumptions with what each is about, and for a
   conclusion everything it leaves open: conditions that were not read and
   keys that were not split. An entry in other words, or listed twice, fails.

For step 5 it does not leave conditions to the evaluator. It decides each
condition by its own reading, and asks the pinned evaluator about the policies
reduced to the statements that apply, without conditions. The evaluator then
decides only actions, resources, principals and the combination of policies.
This matters: the evaluator compares some values otherwise than IAM
([EVALUATOR_CONDITION_LIMITS.md](../m2b/EVALUATOR_CONDITION_LIMITS.md)).

`FAILED`: something rebuilt differs. `INCONCLUSIVE`: something could not be
rebuilt. Shared with the engine, and trusted: the contracts, canonical
encoding, the operation catalogue and key rules, the evidence queries, the
evaluator and its adapter.

## Exposed outcome

| Classification, when `VERIFIED` | Outcome |
| --- | --- |
| allowed in every region | `VALIDATED` |
| denied in every region | `REJECTED` |
| depends on context, and exactly one environmental key decides | `CONDITIONAL` |
| anything else | `UNKNOWN` |

A key decides if two cells that differ only in it have different decisions.
With two deciding keys the outcome is `UNKNOWN`: a correlation between them
that nobody declared could make a combination impossible. With an unknown key
it is `UNKNOWN` as well: that is missing evidence, not a condition.

A classification that is not `VERIFIED` for the present inputs is exposed as
`UNKNOWN`. The engine's status stays visible as such. A stored verification
record does not replace the verification.

## Reasons

Every result that is not definite lists reasons with a code, a subject, a
source and the stage: `input`, `sources`, `context`, `regions`, `budget`, `evaluation` or
`verification`.

The reasons of a conclusion are rebuilt: what is open, and where. The text
beside a source that is not complete is the engine's and is not verified. Those of an `unknown` are not: such
a claim is exposed as `UNKNOWN` whatever it says, and `VERIFIED` then means
only that it is of these inputs and made by known rules. Its cells and
reasons explain the engine and are no verified finding.

## Limits

- A declared value that passes the checks is still an assumption: they exclude
  what AWS documents as impossible, and do not show that the rest is true. The
  list is written by hand from the pages named above.
- Requests: `sts:AssumeRole`, and the calls of
  [IDENTITY_CHANGE_MODEL.md](../m4d/IDENTITY_CHANGE_MODEL.md). The verifier
  rebuilds no other request, and its outcome is `UNKNOWN`.
- IAM users: without complete
  [evidence about their groups](GROUP_POLICIES_MODEL.md) only an explicit Deny
  gives a conclusion in the engine, and the outcome is `UNKNOWN`.
- Values are assumed to be of the type of the operator that tests them. The
  assumption is listed as `model-typed-values` when it is used.
- A key tested by operators of two types is not split.
- Operators that ignore case and policy variables are not read.
- The list of keys that hold a list was copied from the AWS pages by hand, in
  the engine and in the verifier. A key that AWS adds later, or one of a
  service that is not in it, is taken as a single value unless a domain says
  otherwise.
- Whether tags a chained session inherits need `sts:TagSession` again is not
  documented. They are treated as passed, and a denial of that permission alone
  concludes nothing.

## Earlier versions

Classifier 0.1.0 with verifier 0.1.0 gave `VALIDATED` in the three situations
above. Do not rely on a conclusion of those versions: classify the request
again. Classifiers before 0.7.0 accepted the values that
[no such request has](#values-that-no-such-request-has), and could conclude on
them. The verifier knows only its own version of the classifier and answers
`INCONCLUSIVE` to claims of an earlier one.
