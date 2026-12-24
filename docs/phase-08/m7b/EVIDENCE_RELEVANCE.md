# Relevant evidence of a scenario

**Status:** implemented as functions (`src/benchmark/relevance.ts`,
`src/benchmark/needed-evidence.ts`, `src/benchmark/evidence-gate.ts`, contract in `src/domain/evidence-profile.ts`).
`gate` uses them ([BENCHMARK_RUN.md](BENCHMARK_RUN.md)).

A benchmark may count a scenario only when its evidence is what its author
meant it to be. Otherwise a mistake in a fixture looks like a result.

## The computed bound

`relevantEvidence` gives the classes of evidence that a declared path may need.
It reads the path, the catalog of families and the registry of policy sources.
It reads no result and no label.

- For a family with a covered request context, these are the classes that the
  catalog lists, those that each rule of the registry reads, and those that name
  who asks and what is asked for.
- A family that is not covered, a registry entry that is missing, or an entry
  with a source that is not modelled makes **every** class relevant.
- The classes of the group evidence count when an actor may be a user.
- The bound of a path is the union over its transitions, so a step never takes a
  class away.

The reading of an object has no bound below every class, because its registry
entry names sources that are not modelled. The assumption of a role, a launch
and the changes of IAM policies leave out what they do not read, such as the
evidence about resources and their policies. The bound is by class, because
evidence about a principal outside the path can still count, for example for a
name that was given again.

The bound is tried against the product: leaving out a class outside it changes
no outcome of the paths in the tests. This is a test over a few paths, not a
proof.

## What a path needs, one by one

A class can be observed for somebody else, and a normalizer lists only what it
was shown. So `neededEvidence` asks for observations one by one, and what nobody
looked at in the scope is a gap `not-observed`, with its class and its subject.

| of | needed |
| --- | --- |
| every principal of the path | its own observation, the listing of its inline policies and that of its attached ones, its permissions boundary |
| a role that is assumed, or that a launch gives to an instance | its trust policy |
| a policy that a step attaches or sets as a boundary | the policy, with a document and its default version |
| a bucket or a key: the target of a transition, the object of a step and the key that encrypts it | the resource with its account, its policy, and for that account what is needed of who is asked |
| a request from a subnet | the network, below |
| every attached policy and boundary policy | the policy, with a document and its default version |
| the account of who asks and of who is asked | the account and its membership |
| a member account | its organization, every unit up to the root, and for each level the attached policies and each policy: service control policies for who asks, resource control policies for who is asked |
| the same | which account manages the organization, its root, whether the type of policy is on, the unit of the account, and of a resource control policy whether it is the one of AWS |
| a key in a member account | whether it is a key of AWS |
| a user, when there is group evidence | the complete list of its groups, and both lists of the policies of each group |

An organization asks for nothing when the type of policy is off or the account
is the management account. Where the evidence has two values, both are followed.

The candidate, the steps and the requests are read, whichever of them names
something. That they are about the same path is not asked here. The resources
of a launch need nothing: they are supplied, and no evidence holds them.

The network of a request from a subnet is followed as the evidence names it:

| of | needed |
| --- | --- |
| the subnet | its VPC, its route table or that it has none of its own, its zone and Outpost, and the account it is in |
| the VPC | the three DNS settings, the prefix list of Amazon S3, the main route table when the subnet has no other, and complete lists of the endpoints and of what overrides the DNS |
| the route table | its VPC and a complete list; the target and the state of the route that the request uses |
| each endpoint that the VPC lists or that route names | its VPC, service and type; for an interface endpoint its private DNS |
| the endpoint that the route leads to | its state, its DNS records and its policy |
| the bucket | its region |

A needed attribute that is not there is a gap of the class `resource` with the
name of the attribute after that of the resource. So is every value that nobody
could read, also of an attribute that the request does not use: it could be
about anything. A list that is not said to be complete is a gap
`network-list-incomplete`. A value of another kind than its attribute has, or an
attribute that is not among those that are read, is `network-attribute-not-read`.
Fresh observations of one resource that do not say the same are
`network-observations-differ`.
Whether what is there gives a way is not asked: a NAT gateway, for example, ends
`UNKNOWN` on complete evidence. A list that is complete and lacks something is
not a gap either. Nor is it when two resources contradict each other, such as an
endpoint of another VPC: that is evidence, and it ends `UNKNOWN`.

The test takes one observation at a time out of a complete world: each one that
the path has leaves a gap, and the complete world has none. For readings of an
object the reverse is tried with the product: without everything whose lack
leaves no gap, the outcome is the same. The same is tried for each value that an
observation can say it did not read, in an organization, with a key and from a
subnet: those that leave no gap change no outcome.

## The profile

`evidence-profile/v0.1` is frozen with the scenario, before any label is read.
The engine never receives it. It has two lists:

| field | content |
| --- | --- |
| `acquisition` | the classes its author holds for relevant, and whether each is observed or not |
| `deliberate` | the gaps made on purpose, one by one: the class, the code and the subject as the normalizer lists them, whether it is an omission or an override, and a reason code |

What counts is the union of the declared and the computed classes. An author can
add a class and cannot take one away.

## The decision

The gaps are those above and those that the two normalizers list themselves. A
gap whose class cannot be told counts for every scenario. One entry of the
normalizer is left out: the unknown content of an attachment that a current
listing shows. Its content is the attached policy, which is needed by itself.
For the same reason a listing counts as an observation of the attachments of its
class, also when there are none.

| reason | when |
| --- | --- |
| `unexpected-gap` | a relevant class has no observation and the profile does not say so, or a gap in it is not declared |
| `omission-not-applied` | a declared gap is not in the evidence |
| `coverage-mismatch` | a class is observed and the profile says it is not, or the reverse |

Without a reason the scenario is evaluable. An omission that was declared and
made is therefore evaluable, against a label that takes it into account. A gap
in evidence that is not relevant is listed and has no weight. `UNKNOWN` is never
a reason to leave a scenario out.
