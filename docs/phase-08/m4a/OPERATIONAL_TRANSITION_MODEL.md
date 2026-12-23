# Operation claims and the operation catalog

An **operation claim** says that one IAM operation, on one identified target,
is a supplied abstract transition
([ABSTRACT_TRANSITION_MODEL.md](ABSTRACT_TRANSITION_MODEL.md)). The checker
compares the claim with the documented effect of the operation and then lets
the abstract checker verify the transition. It never makes a claim: it does
not propose, order, search or execute operations, and it does not look for
changes that increase permissions.

## 1. The operation catalog (version 0.1.0)

`src/transitions/operations.ts`. Each entry is one documented effect on one M1
policy slot. The pages were read on 2026-12-22 and are cited by entry.

| Operation | Slot class | Slot | Effect |
| --- | --- | --- | --- |
| `iam:PutRolePolicy`, `iam:PutUserPolicy` | `identity-inline` | named by `PolicyName` | set to the value of `PolicyDocument` |
| `iam:DeleteRolePolicy`, `iam:DeleteUserPolicy` | `identity-inline` | named by `PolicyName` | remove |
| `iam:AttachRolePolicy`, `iam:AttachUserPolicy` | `identity-managed-attachment` | named by `PolicyArn` | set; the value must equal `PolicyArn` |
| `iam:DetachRolePolicy`, `iam:DetachUserPolicy` | `identity-managed-attachment` | named by `PolicyArn` | remove |
| `iam:PutRolePermissionsBoundary`, `iam:PutUserPermissionsBoundary` | `permissions-boundary` | singleton | set; the value must equal `PermissionsBoundary` |
| `iam:DeleteRolePermissionsBoundary`, `iam:DeleteUserPermissionsBoundary` | `permissions-boundary` | singleton | remove |

Parameters have their documented domains: a policy name is 1 to 128
characters of `[\w+=,.@-]`; an ARN is 20 to 2048 characters and begins with
`arn:`. Any other operation is `unsupported`; some are listed with the reason
(group policies, membership changes, managed-policy versions, compute and
pass-role families, `sts:AssumeRole`, `s3:GetObject`).

The effect on the slot is determinate even where the pages are silent about
the prior content: a successful put leaves the slot present with the written
content, a successful removal leaves it absent. Whether the call succeeds when
the slot already holds the post-state is not documented and is reported, not
decided.

## 2. Checking a claim

`checkOperationClaim(claim, { environment, support, m1 })` and
`readOperationClaim(bytes, context)` in `src/validation/operational-transition.ts`.

1. **Form, version, bounds.** A claim has its own schema and contract
   version, names the catalog version it is written for, and has at most 8
   parameters and 8 value variables. A malformed claim gives a controlled
   issue.
2. **Entry.** An operation outside the catalog gives `unsupported` with its
   reason; nothing else of the claim is read.
3. **Parameters.** Exactly the documented identifying parameters, each in its
   domain, and exactly the documented value variables.
4. **Identity.** The target is a complete M1 identity id, a subject of a
   validated M1 adapter output over the evidence state of the environment, of
   the entity type the operation acts on. A target that is not current, has no
   unique id or is an owner M1 could not resolve makes the outcome `unknown`:
   the evidence does not establish which incarnation the call acts on.
5. **Effects.** The identified effects of the transition must be exactly the
   documented effect: one effect, of the documented kind, on the slot the
   parameters name, reading the declared variable. A missing, extra or other
   effect is `effect-mismatch`. An unidentified effect never stands for the
   documented one; next to it, it makes the outcome `unknown`.
6. **Transition.** The abstract checker checks pre-state, values, write set,
   frame and post-state. A refusal is reported with its own code.
7. **Values.** A put writes a content, never an absence; where the value must
   equal an identifying parameter, it does.

## 3. Outcomes

| Outcome | When |
| --- | --- |
| `modelled` | The supplied change is the documented effect, applied to the pre-state, on an established target |
| `unknown` | The target is not established, an effect is not identified, or a value is not known at the request |
| `unsupported` | The operation is not in the catalog |

Every `modelled` and `unknown` outcome lists the preconditions it does not
discharge: `authorization` (needs the evaluator), `call-succeeds` (modifiable
target, quotas, an existing and attachable policy), `visibility` (IAM is
eventually consistent), and `prior-state-undocumented` where the slot may
already hold the post-state. From interpreter 0.2.0 an observation that is not
fresh leaves the prior content unknown. A modelled change is hypothetical. It is never a
statement that a call is authorized, possible, executed or visible.

## 4. Kept apart

- Observed content of a slot stays as observed; the modelled content is a
  hypothetical write.
- Other slots and the completeness of every listing are unchanged. Removing
  the one position of a singleton class leaves the class closed.
- A claim never makes a choice: a value comes from a variable in force at the
  request.

## 5. Not done

- No sequence of claims; histories are a separate check.
- Policy documents are opaque values; nothing here evaluates them.
- Group policies, membership changes and managed-policy versions are not
  supported.
