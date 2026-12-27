# Classification of a supplied history

Contracts: `stratovigil.history-classification/v0.2` and
`stratovigil.history-classification-verification/v0.1`. Classifier 0.14.0,
verifier 0.14.0.

## What it answers

The input is a stored supplied history, the record of its verification, and
one supplied request for each step, for each
[permission beside it](#the-permissions-beside-a-role-assumption) and for each
[resource of a launch](#the-requests-of-a-launch). The question for each step is the one of
[REQUEST_CLASSIFICATION_MODEL.md](REQUEST_CLASSIFICATION_MODEL.md), asked in
the state **before** that step: with the effects of the earlier steps, and
without those of the step itself or of later ones.

The state is hypothetical. The answer does not say that a step is authorized
in AWS, would succeed or was performed; every artefact carries
`authorization: not-established`. The history is taken as it was supplied. It
is never created, extended, reordered or searched, and a request is never
derived from its step. A step without a request is an unknown position.

## What it rests on

`classifySuppliedHistory` opens the history through `requireVerifiedHistory`
([STORED_HISTORY_MODEL.md](STORED_HISTORY_MODEL.md)): the record must be of
this history and VERIFIED again now, in this context, by this build. The
order of the steps, the continuity of identities and sessions, and the
constraints that persist are settled there.

| Verified record of the history | Classification |
| --- | --- |
| consistent | the positions are classified |
| constraint violated | `constraint-violated`, no positions |
| anything else | `unknown`, no positions |

## The state of a position

The overlay before the step is turned into an evidence snapshot:

- A written slot replaces the observed one, or is added.
- A written inline policy is used only when its document is supplied and has
  the digest that was written. Otherwise the slot has unknown content.
- An attachment and a boundary name their policy, whose document must be in
  the evidence.
- A listing gains or loses the name. No write makes a listing complete.
- When an earlier step opened the session of the caller, or the history begins
  in it, that session is added.

There is no state, and the position is unknown, when a write is about an
identity that is not current, a slot that neither the evidence nor a step
names, or a value its slot does not take, and when the evidence already holds
a session with the same role and name.

## The request of a position

The request must be the act of the step: the caller of that position, the
action of the step, and its target. What it declares about the session policy,
the source identity, the session name and the tag keys must agree with the
history. A user that begins has long-term credentials, so no issue time of a
token (`aws:TokenIssueTime`) can be declared for its request, and no second
factor for a change of policies. A role assumption can pass a code of its own.
If the request does not agree, the position is unknown and names the
difference. So does a declared value of a tag against the tags of the step, and
a domain or an environmental variable for a key that the history already fixes.
The request of a step that attaches, detaches or sets a policy as a boundary
can declare `iam:PolicyARN` or `iam:PermissionsBoundary` only as that policy.

Requests of different steps are compared in what cannot differ between them:

- `aws:TokenIssueTime` and `aws:MultiFactorAuthPresent` in the same session:
  its credentials were issued once. Where two requests declare one of them, the
  value or the domain is the same. For the credentials of an instance this holds
  for `aws:MultiFactorAuthPresent` alone, because it gets new ones.
- The times, in the order described below. Two steps with the same domain of
  several times are refused.

Nothing else is compared between steps. A tag of the caller
(`aws:PrincipalTag/`) that is declared with two values is accepted: somebody
may have changed it, and the history does not say so.

The credentials of a history are those of that user, come from an
`sts:AssumeRole`, or are those of the instance it begins on. No other request
can therefore have a key that is there only for role credentials given by a
service or an identity provider:

- `aws:FederatedProvider`, `aws:Ec2InstanceSourceVpc`,
  `aws:Ec2InstanceSourcePrivateIPv4`, `aws:ChatbotSourceArn`,
  `aws:SignInSessionArn`, `aws:CrossPartitionSourceRegion`;
- `ec2:SourceInstanceArn`, `ec2:RoleDelivery`, `lambda:SourceFunctionArn`,
  `ssm:SourceInstanceArn`, `codebuild:BuildArn`, `codebuild:ProjectArn`,
  `glue:RoleAssumedBy`, `glue:CredentialIssuingService`, `identitystore:UserId`,
  `identitystore:IdentityStoreArn`;
- every key that begins with `saml:`, with `aws:OriginIdentity/`, or with the
  host name of a provider, such as `accounts.google.com:`.

A request in the session of an instance is different for some of them. What it
can declare:

| Key | With the credentials of an instance |
| --- | --- |
| `ec2:SourceInstanceArn` | the instance of the history, and nothing else |
| `aws:Ec2InstanceSourceVpc`, `aws:Ec2InstanceSourcePrivateIPv4` | one value, which the history does not know |
| `ec2:RoleDelivery` | `1.0` or `2.0` |
| `aws:MultiFactorAuthPresent` | absent or `false`: nobody signed in for it |
| `aws:MultiFactorAuthAge` | absent |

Nothing is filled in. A policy that asks for one of these keys leaves the
position unknown until the request declares it. After the instance assumes
another role, its keys are absent again.

The credentials of a role assumption
[hold nothing about a second factor](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_configure-api-require.html),
also when the call that gave them had one. In a request that they make
`aws:MultiFactorAuthPresent` is absent or `false`, and `aws:MultiFactorAuthAge`
is absent. A user that assumes a role can declare a second factor that the call
itself brings, or that the key is absent. It cannot declare `false`, nor that the key
varies: long-term credentials do not carry it. A domain with `true` and the
absence of the key holds the two states that are left.

A user or a session makes each call, and no service. `aws:SourceArn`,
`aws:SourceAccount`, `aws:SourceOrgID` and `aws:SourceOrgPaths` are absent. In a
role assumption `aws:ViaAWSService` is `false` and the
`aws:CalledVia` keys are absent: AWS STS would give the credentials to the
service that calls. This last rule is a reading of the project, not a sentence
of AWS.

The times that the requests declare have an order. They are those of
`aws:CurrentTime`, `aws:EpochTime` and `aws:TokenIssueTime`, with every value of
a domain for them.

- The time of a request is not before a time that an earlier step declares.
- The credentials of a session are issued not before the times of the steps up
  to the one that gives them, and not after a request that they make. This is
  compared in whole seconds, because an issue time has no more.
- They are issued in the second of the request that gives them, where that
  request declares its time: the call and its answer are one operation. AWS
  documents no tolerance, so the second is a choice of the project. All the
  requests of one session have the same issue time.
- A request is made at most 12 hours after the issue of its credentials, or one
  hour when a role session asked for them
  ([role chaining](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles.html)).
  A step that declares no time adds its own limit to the one before: if the
  first step is at noon and the second says nothing, the third is at most 13
  hours after noon.
  Without any earlier time nothing is compared.
- The credentials of an instance are
  [renewed while it runs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html).
  Two steps can have those of two issues, and what one step declares gives no
  limit to the next. The requests of one step have those of one issue, and are
  made at most 12 hours after it. That number is a choice of the project: AWS
  documents none for them. A role that the applications of an instance ask for
  is not under the
  [limit of one hour](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_manage-assume.html),
  and its credentials are used for 12 hours at most.
- The session that a history begins in has credentials that were issued before
  the first step, once, and are used for 12 hours at most.
- A session that made a request had its credentials then. Its later requests are
  within 12 hours, or one, of the first one that says a time, also when nothing
  says when the credentials were issued.
- Two requests of one step that say one instant, one with `aws:CurrentTime` and
  the other with `aws:EpochTime`, are not compared as instants: what they say is
  not the same text, and the position is unknown.
- A text that is no ISO 8601 date with its zone, no day alone and no whole number
  of seconds is not read as a time.

Otherwise the position is unknown: it is not established that the credentials
are valid then. Two times may be the same. A time that is
said to vary is not compared.

A session hands its source identity on. A request to assume another role from
it has `sts:SourceIdentity` with that value, also when the step does not repeat
it ([IAM guide](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html)),
so it cannot be declared absent. Transitive tags are handed on too, but AWS
does not document how such a request shows them. Whatever it declares of
`aws:TagKeys`, `sts:TransitiveTagKeys` and `aws:RequestTag/` for a tag that is
handed on leaves the position unknown.

## The permissions beside a role assumption

A role assumption that carries a source identity or tags is one call that needs
more than one permission. Each has a request of its own, with the identifier of
the step and a suffix, and a position of its own of kind `part`:

| The step, or the session that acts | Request | Action |
| --- | --- | --- |
| passes or hands on a source identity | `<step>.set-source-identity` | `sts:SetSourceIdentity` |
| passes tags | `<step>.tag-session` | `sts:TagSession` |
| only hands on transitive tags | `<step>.tag-session` | `sts:TagSession`, if AWS asks for it |

The step is allowed when all its positions are, and denied when one is.

- The engine and the verifier derive the parts from the steps, not from what a
  request declares. A part without a request is unknown (`no-request`), so the
  history is unknown too, unless another position is denied. A request for a
  permission that the step does not need is refused, and so is a step whose
  identifier is the one of a part.
- The requests of one step are about one call. They have the same caller,
  target, network and session policy. A key that both declare has the same value
  or domain in both, also a key of the role, such as `aws:ResourceTag/`, which
  `iam:ResourceTag/` names too. Otherwise the part is unknown
  (`request-mismatch`).
- Keys that need one another, or that say one thing, are compared too when one
  request declares one of them and another request the other. The rules are
  those of [one request](REQUEST_CLASSIFICATION_MODEL.md): the names of the
  services that call only with `aws:ViaAWSService` `true`, the first and the last
  of them as in the list, and the age of a second factor only with one. The
  credentials are issued before every request of the step.
- An Allow needs a statement in a policy of the caller **and** one in the trust
  policy, because AWS says that the call fails when either is missing. When only
  one of them allows it the part is unknown (`permission-in-one-policy`), also
  where the rules for the action itself would take one as enough.
- A permissions boundary of the caller has to allow it too. A trust policy that
  names a role session or a user
  [is not limited by an implicit deny](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
  in the boundary, but AWS does not say so of the permission that the caller
  needs on its own side. The part is then unknown for the same reason. Before
  classifier 0.14.0 it was allowed.
- AWS does not say whether tags that are only handed on need the permission
  again. An Allow settles both readings. Any other answer leaves the part
  unknown (`permission-not-documented`).
- The two actions do not have every key of `sts:AssumeRole`. The
  [service authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_sts.html)
  does not list `sts:ExternalId` and `sts:RoleSessionName` for them. A policy
  that tests one of these leaves the part unknown.

## The requests of a launch

A step that launches an instance with a role
([TRANSITION_HISTORY_MODEL.md](../m4a/TRANSITION_HISTORY_MODEL.md), section 2.2)
is one call that needs `iam:PassRole` on the role and `ec2:RunInstances` on
every resource:

| Request | Action | Resource |
| --- | --- | --- |
| `<step>` | `iam:PassRole` | the role |
| `<step>.resource-1`, `<step>.resource-2`, … | `ec2:RunInstances` | the resources, in the order of the step |

- All have to be allowed, and one denial is enough. As above, a missing request
  leaves the history unknown and one too many is refused.
- The requests are about one call: the same caller, network and session policy,
  and the same value for a key that two of them declare. The keys of one
  resource are the exception: its id, name, owner and tags. The id of an
  availability zone is not one of them. What two requests say with different
  keys has to fit as for a role assumption.
- `aws:RequestedRegion` is the region of the resources in the requests for them,
  and leaves the one for `iam:PassRole` unknown when it is declared.
- `iam:PassedToService` can be declared only as `ec2.amazonaws.com`, and
  `ec2:InstanceProfile` only as the profile of the step. The step has no launch
  template and no tags, so `ec2:LaunchTemplate`, `aws:RequestTag/` and
  `aws:TagKeys` can be declared absent and nothing else.
- Amazon EC2 has to be able to assume the role, or no credentials reach the
  instance. An Allow of `iam:PassRole` therefore also needs a trust policy with
  an Allow of `sts:AssumeRole` for `ec2.amazonaws.com` without a condition, no
  Deny that may be about that call, and no resource control policy of the
  customer, because AWS does not say how one applies to it. Otherwise the
  position is unknown (`service-trust-not-established`).

The next step is made with the credentials of the instance. Its id is not known
before the launch. The model writes the name of the session as
`i-00000000000000000`, and what depends on that name is never decided: a
condition on `aws:userid` or `ec2:SourceInstanceArn`, and a policy that names a
session of the role. The rest is as for
[a history that begins on an instance](#the-request-of-a-position).

## The request of a reading

A step that reads an object
([TRANSITION_HISTORY_MODEL.md](../m4a/TRANSITION_HISTORY_MODEL.md), section 2.3)
has one request, `s3:GetObject` on that object, made by the caller that the
steps before it leave. It is decided as
[every request of this kind](../m4d/OBJECT_ACCESS_MODEL.md): it declares who
owns the object, and the policy of the bucket is the one of the evidence, which
no step can change. Where a key of AWS KMS encrypts the object, the request is
made over TLS, as Amazon S3
[asks for such an object](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html):
`aws:SecureTransport` is `true`, and is neither said to vary nor given a domain.

The caller asks Amazon S3 itself: when a key of AWS KMS is used too, a first
request that says that a service makes it (`aws:ViaAWSService`,
`aws:CalledVia...`) leaves the history `UNKNOWN`.

When the step says that a key of AWS KMS encrypts the object, a second request
belongs to it, `step.decrypt`: `kms:Decrypt` with that key, by the same caller,
decided as [every request with a key](../m4d/KEY_USE_MODEL.md). Without it the
history is `UNKNOWN`. A denial of either decides.

| What the request for the key says | Condition |
| --- | --- |
| `network` | `by-amazon-s3`: Amazon S3 makes the call for the caller |
| session policy, and the keys of the caller and of the time | as in the request for the object; an issue time in one is not after the time of the other |
| `aws:RequestedRegion` | in both requests, the region of the key: an object is encrypted with a key of the [region of its bucket](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html) |
| `aws:SourceIp` | after a request that goes through no VPC endpoint, the same: a value that both declare is one, and it is neither absent nor said to vary. After one through an endpoint, its own |
| endpoint, `aws:SecureTransport`, `aws:UserAgent`, `aws:Referer`, `aws:CalledVia...` | its own: the call reaches AWS KMS in another way than the first one reached Amazon S3 |
| `kms:EncryptionContext:aws:s3:arn`, when declared | the ARN of the object, or that of its bucket. A domain can hold both |

## What the positions give together

| Positions | Status of the engine | Outcome when verified |
| --- | --- | --- |
| one is denied in every region | `denied-at-a-position` | `REJECTED` |
| the verified record has a violated constraint | `constraint-violated` | `REJECTED` |
| all are allowed in every region | `allowed-at-every-position` | `VALIDATED` |
| all are allowed but one, which depends on one key | `depends-on-context` | `CONDITIONAL` |
| anything else | `unknown` | `UNKNOWN` |

A denial needs only its own position. Two positions that depend on context
give `unknown`: their keys may be correlated, and nothing declares how.

`maxCells` bounds the cells of all positions together (at most 4096, and at
most 256 for one position). When it is used up the remaining positions are
unknown. A lower bound can only remove a conclusion.

## Independent verification

The verifier walks the history again and imports no engine code. The engine
applies the write sets one after another; the verifier looks up every written
slot once in the final view of the overlay. Both snapshots must have the same
digest. It then checks that each request is the act of its step, verifies each
classification by the request verifier on its own state, and derives the
status. The reasons of a conclusion are checked; those of an `unknown` are
not, and explain the engine only.

A wrong position makes the whole `FAILED`, also when the conclusion does not
need it. A position that cannot be verified makes the whole `INCONCLUSIVE`
only when the conclusion needs it, and is reported in any case.

Shared with the engine, and trusted: the contracts, the form of a projected
slot and session, canonical encoding, the operation catalogue, the overlay
views and the content digest of the adapter.

## Limits

- AWS does not say which `aws:RequestedRegion` the check of `iam:PassRole` has in
  a launch, so nothing that depends on it is decided.
- What two keys of a launch say of one thing is not compared: `ec2:Subnet` of
  the network interface with the subnet of the step; and
  `aws:Ec2InstanceSourceVpc`, in a request of the instance, with the VPC
  declared for that subnet.
- A history that begins with a user needs complete
  [evidence about the groups](GROUP_POLICIES_MODEL.md) of that user. Without it
  its first position is unknown unless it is denied, and so the history is neither
  `VALIDATED` nor `CONDITIONAL`.
- A step that changes a policy or a boundary is asked in the state before it
  ([IDENTITY_CHANGE_MODEL.md](../m4d/IDENTITY_CHANGE_MODEL.md)). That it is
  allowed does not say that it would succeed: quotas, and whether a policy can
  be attached, are not evaluated.
- The longest durations are used, not those of the role: what the evidence says of
  `MaxSessionDuration`, and a shorter duration asked for in the call, are not
  compared with the times.
- A session policy that a chained session inherits leaves the history itself
  unknown.
- Histories classified by a version before 0.7.0 with declared times are to be
  classified again: it did not ask how long the credentials last.
- Histories classified as `VALIDATED` or `CONDITIONAL` before version 0.14.0
  with a permission beside a role assumption, by a caller that has a boundary,
  are to be classified again.
- Histories classified as `VALIDATED` or `CONDITIONAL` by version 0.1.0 are to
  be classified again: that version did not ask for the permission beside the
  action.
- A history that begins in a session needs no such evidence. What the session
  carries is declared, and that somebody holds it is not questioned. When the
  evidence already has a session with that role and name, the position is
  unknown.
- Without the evidence about groups `REJECTED` is reached by a violated constraint, or by a
  denied role assumption after the first one.
