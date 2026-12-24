# Requests that change the policies of a role or a user

This page says how the request of a call that changes the policies or the
boundary of one identity is decided. What the call then changes is in
[OPERATIONAL_TRANSITION_MODEL.md](../m4a/OPERATIONAL_TRANSITION_MODEL.md).

## The calls

| On a role | On a user |
| --- | --- |
| `iam:PutRolePolicy`, `iam:DeleteRolePolicy` | `iam:PutUserPolicy`, `iam:DeleteUserPolicy` |
| `iam:AttachRolePolicy`, `iam:DetachRolePolicy` | `iam:AttachUserPolicy`, `iam:DetachUserPolicy` |
| `iam:PutRolePermissionsBoundary`, `iam:DeleteRolePermissionsBoundary` | `iam:PutUserPermissionsBoundary`, `iam:DeleteUserPermissionsBoundary` |

Of the other calls of IAM only `iam:PassRole` has an entry
([LAUNCH_PERMISSIONS_MODEL.md](LAUNCH_PERMISSIONS_MODEL.md)). The change of a
trust policy and every change of a managed policy or of a group have none.

## Who decides

| Policies | Part |
| --- | --- |
| of the caller, inline and managed, and of its groups | grant and deny |
| the boundary of the caller | limits and denies |
| a session policy | limits and denies |
| SCPs of the account | limit and deny |
| the trust policy of the changed role | none: it says who may assume the role |
| RCPs | none: IAM is not among the [services that support them](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html) |

The boundary and the policies of the changed identity do not decide, unless it
is also the caller. A role may ask about itself.

The caller and the target are in one account. These calls name a role or a
user by its name alone, so they cannot reach another account.

## Keys

The keys come from the
[service authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html):

| Key | Calls |
| --- | --- |
| `iam:PermissionsBoundary`, `iam:ResourceTag/...` | all twelve |
| `iam:PolicyARN` | attach and detach |
| `iam:RoleTemplateARN` | attach and put on a role |

A value has to be declared in the request. Without it a condition on the key
leaves the outcome open where it decides. No other key of the service is taken
as absent. In a declared path the policy ARN of the request has to be the one
the step names ([PATH_BINDING_MODEL.md](PATH_BINDING_MODEL.md)).

What is known already bounds two of them. A declaration that says otherwise
leaves the outcome `UNKNOWN`, and neither key can be said to vary then:

- `iam:PermissionsBoundary` is the boundary that the evidence has for the role
  or the user, or absent when it has none. For the two calls that set a boundary
  it is the new one, which the request declares.
- `iam:ResourceTag/<key>` and `aws:ResourceTag/<key>` are one tag. Where the
  request declares one, the other cannot say another thing.

## What stays UNKNOWN

| Reason | Code |
| --- | --- |
| the target is in another account | `target-in-another-account` |
| the target is not one current identity of the evidence | `target-not-current` |
| the target is under `/aws-service-role/` or `/aws-reserved/`: its service decides about changes | `target-not-modifiable` |

## Limits

- An outcome is about the authorization of the call. Quotas, the form of a
  document, and whether a policy exists or can be attached are not evaluated.
- The verifier knows the twelve calls from a table of its own, and which
  policies take part. The registry of sources and the rules for keys are shared
  with the engine.
- The tests are synthetic and written with the code. They are not an
  independent evaluation.
