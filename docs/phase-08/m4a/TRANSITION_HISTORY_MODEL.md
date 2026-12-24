# Transition histories

A **transition history** is a supplied, ordered list of steps over one
variable environment, starting from one user with its long-term credentials,
or from one role in a session that somebody holds already (checker 0.4.0).
A step is an operation claim
([OPERATIONAL_TRANSITION_MODEL.md](OPERATIONAL_TRANSITION_MODEL.md)), a role
assumption, the launch of an instance with a role (checker 0.5.0) or the
reading of an object (checker 0.6.0). The checker checks the structure of a history. It never builds, extends, orders or
searches one, and it has no notion of a goal.

## 1. What is checked

`checkTransitionHistory(history, { environment, support, m1 })` and
`readTransitionHistory(bytes, context)` in `src/validation/transition-history.ts`.

1. **Form, version, bounds.** At most 64 steps, 50 session tags and 50
   transitive tag keys a role assumption; a session name of 2 to 64 and a
   source identity of 2 to 256 characters of `[\w+=,.@-]`, the source identity
   not beginning with `aws:`. Step ids are unique.
2. **Environment.** The history names the environment its claims are checked
   in; it must be a validated environment with that digest. From checker
   0.2.0, the M1 adapter output must be over the evidence state of that
   environment, and the history must start at an overlay the environment
   names (its root overlay or the overlay of one of its requests), whether or
   not the history has operations; otherwise it is refused (`pre-mismatch`).
   Checker 0.1.0 checked both only through the operations of a history, so a
   history of role assumptions alone could name any starting overlay, which
   became its final overlay, and could read identities from the M1 output of
   another evidence state. From checker 0.3.0, the M1 adapter output, the
   evidence state, every overlay the environment names and the assessment, if
   any, must have been validated by their modules, whether or not a step reads
   them; otherwise the history is refused (`unvalidated-support`).
3. **Principal and session.** The initial principal is a user of the M1
   adapter output, or a role of it when the history says which session it
   begins in (section 2.1); a role acts only in a session. Every step names the
   principal and session it acts as, which must be the current ones. A role
   assumption makes a new session of its target current.
4. **Bindings.** The first operation starts from the overlay the history
   names; every later operation starts from the post-state of the operation
   before it. A dropped, reordered or substituted step breaks a binding or is
   refused by the claim checker. Requests follow: the environment opens a
   request over the overlay of the request before it or over a child of it.
5. **Variables.** Every operation is checked at its own request: a
   per-request value of one request is not in force at another, a value shared
   by a cited rule is, and a value of an open domain is never determined.

## 2. Persistent constraints of sessions

From the STS `AssumeRole` page and the IAM page on source identity, read on
2026-12-22:

| Constraint | Model |
| --- | --- |
| Source identity | Set once, inherited by chained sessions. A chained assumption with another value is `constraint-violated`. Values differing only by case are `unknown`: the pages do not say how they compare. |
| Transitive session tags | Their keys are inherited by chained sessions. A chained assumption passing a session tag with an inherited key, whatever its case, is `constraint-violated`. |
| Session policies | Whether they persist into chained sessions is not documented: a chained assumption from a session with session policies is `unknown`. |

A first assumption from long-term credentials inherits nothing.

### 2.1 The session a history begins in

`initial.session` declares the session of a role that is there before the
first step. No evidence says what such a session carries, so all of it is
declared: its name, its source identity, the keys of its transitive tags and
whether it has session policies. Steps name it `initial-session`, and no step
of such a history can take that name. The constraints above hold for it as for
a session that a step opened, and a role assumed from it is chained.

| origin | what it says |
| --- | --- |
| `assume-role` | a session of an `sts:AssumeRole` that the history does not contain. That it was allowed is not asked |
| `ec2-instance` | the session that Amazon EC2 gives to an instance through its instance profile. Its name is the id of the instance, and it has no source identity, no tags and no session policy; anything else is refused |

The history does not say that the instance is there, that its profile holds
the role, or how somebody came to the credentials.

### 2.2 The launch of an instance

A step `launch-instance` passes a role to Amazon EC2 with `RunInstances`. After
it the instance acts, in a session of that role. The step names:

| field | content |
| --- | --- |
| `target` | the role, a current one of the evidence |
| `instanceProfile` | the ARN of the profile, and the assumption that it holds the role: no evidence says it |
| `resources` | the ARN of each resource of the launch, 16 at most |

An image, an instance, a network interface, a security group, a subnet and a
volume are required, because the
[EC2 guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ExamplePolicies_EC2.html)
asks for them in every launch. There is one image and one new instance, all
resources are of one region, and the instance is of the account of the profile.
A launch template or a Spot request is refused: with a template, part of the
launch is said somewhere else.

The session of the instance has no source identity, no tags and no session
policy, whatever the caller had. The checker does not ask whether the launch is
allowed. How somebody comes to use the credentials of the instance is not
modelled either.

### 2.3 The reading of an object

A step `read-object` is one call of `s3:GetObject`. It names the object by its
ARN, `arn:aws:s3:::bucket/key`, without a pattern, and says as an assumption
how the object is encrypted:

| `encryption.state` | Meaning |
| --- | --- |
| `without-kms` | no key of AWS KMS encrypts it |
| `kms`, with `keyArn` | that key does, named by its ARN and not by an alias. The caller then needs `kms:Decrypt` on it too, which has a request of its own |

The assumption is not compared with anything. AWS asks for the key to be in the
region of the bucket, which is not checked either. Nothing changes: the same caller makes the next step, and what
the object holds is not modelled.

## 3. Outcomes

| Outcome | When |
| --- | --- |
| `consistent` | Every step is checked: bindings hold, every operation is modelled, every principal is established and no constraint is violated |
| `constraint-violated` | A role assumption breaks a persistent constraint; the steps after it are listed as unchecked |
| `unknown` | An operation is unknown or unsupported, a principal is not established, or a constraint cannot be decided; the steps after the first stop are listed as unchecked |

Each outcome lists the steps checked, with the overlays of every operation
and the principal after every role assumption and every launch, and the digest of the history.
`consistent` lists the preconditions no step discharges and is always
`hypothetical`: it never says that the history is authorized, possible or
executed.

## 4. Not done

- No authorization of any step: trust policies, session tags in conditions
  and permissions are not evaluated.
- No search, extension or completion of histories, and no goal.
- No role tags, session duration, MFA or external id.
