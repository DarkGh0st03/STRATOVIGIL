# Requests of a launch: pass a role, start an instance

This page says how two kinds of request are decided: `iam:PassRole` on a role,
and `ec2:RunInstances` on one resource. A launch needs several of them. The
engine answers for the one that is supplied.

## The requests

| Call | Resource | Its ARN |
| --- | --- | --- |
| `iam:PassRole` | a role | of a role that is current in the evidence |
| `ec2:RunInstances` | image, snapshot, subnet, security group, key pair, placement group, launch template, capacity reservation, network interface that exists | with its region and id |
| `ec2:RunInstances` | instance, volume, spot request, new network interface | ends in `/*` |

A resource of the third row does not exist when the call is authorized. The
model takes its ARN to end in `/*`, and every outcome lists that as the
assumption `model-created-resource-name`. A policy that names new resources by
a pattern of their id, such as `instance/i-*`, does not reach them.

The [EC2 guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ExamplePolicies_EC2.html)
lists the resources of a launch. The engine does not work them out and does
not say which are missing.

## Who decides

The policies of the caller and of its groups grant and deny. Its boundary, a
session policy and the SCPs limit and deny. No RCP takes part, as neither IAM
nor Amazon EC2 is among the
[services that support them](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html).
The trust policy of a passed role says who can assume it, not who can pass it.

Role and caller are in one account:
[a role cannot be passed across accounts](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html).
A resource of a launch has to be of the account of the caller too. A subnet
that another account shares stays `UNKNOWN`.

## Keys

| Key | What is known |
| --- | --- |
| `iam:PassedToService`, `iam:AssociatedResourceArn` | nothing: to be declared |
| `aws:ResourceTag/...`, `iam:ResourceTag/...` for `iam:PassRole` | AWS calls a condition on them [not reliable](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html): no declaration is used, and where one decides the outcome is `UNKNOWN` |
| `aws:RequestedRegion` for a launch | the region of the ARN |
| `ec2:Region`, and the key that holds the id of the resource | a declared value has to agree with the ARN |
| `aws:ResourceAccount`, `aws:ResourceOrgID`, `aws:ResourceOrgPaths` for an image or a snapshot | nothing: the ARN has no account, and the owner may be another |
| every other key that the [reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html) lists for the resource | nothing: to be declared |

For an image or a snapshot, the account in the request is that of the caller.

## Limits

- Two outcomes on two resources do not say that a launch works. It also needs
  `iam:PassRole` when an instance profile is given, and `ec2:CreateTags` for
  the tags it gives, which is not modelled.
- For one request, whether the trust policy of the role lets the service assume
  it is not asked. A [launch in a declared path](../m4c/HISTORY_CLASSIFICATION_MODEL.md#the-requests-of-a-launch)
  asks for every request, and for that trust policy.
- Whether an image, a snapshot or a key can be used, quotas and capacity are
  not evaluated.
- The verifier reads the ARN and the keys with code of its own. The registry
  of sources and the rules for keys are shared with the engine.
- The evaluator takes `*` in a request for a set of resources. It is asked
  with one other character there, which `*` and `?` in a policy match. A
  policy that names that character leaves the request `UNKNOWN`.
- The tests are synthetic and written with the code. They are not an
  independent evaluation.
