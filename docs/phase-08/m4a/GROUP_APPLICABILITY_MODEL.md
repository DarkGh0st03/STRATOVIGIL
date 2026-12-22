# Group policy applicability

IAM gives a user the policies of the groups it is a member of; a group is
not a principal and groups do not nest. `assessGroupPolicyApplicability` in
`src/evidence/group-applicability.ts` reads what the group evidence says of
this for one user and keeps three statements apart. It concludes nothing
about authorization.

## 1. Input

A validated group adapter output, the group evidence bound to it
(`bindGroupMembershipEvidence`), a freshness assessment of its state, and the
identity id or `unresolved:` key of a user. Observed evidence only:
hypothetical writes are not an input. No command uses it, and the access
review is unchanged.

## 2. Membership evidence and finding

For every group the output knows (the group owners and the groups the
user's own listing and slots name), the two time-bound membership views
([M1_GROUP_ADAPTER_MODEL.md](M1_GROUP_ADAPTER_MODEL.md)) are kept
unchanged and combined:

| Finding | When |
| --- | --- |
| `indeterminate` (`membership-contradicted`) | One direction observes the membership and the complete listing of the other omits it, or one view is present and the other known absent |
| `indeterminate` (`membership-conflicting`) | A view is conflicting |
| `member` | A view is present |
| `not-member` | A view is known absent: a complete, current and fresh listing, with both parties identified, current and described no later than the listing |
| `indeterminate` (`membership-unknown`) | Otherwise |

A renamed identity, a listed member without a unique id, a party described
after the listing, a stale listing and a missing listing never give
`not-member`.

## 3. Policy applicability

For each observed policy of a group that is not known absent at the analysis
time: `applies` when the user is a member and the policy is present;
`does-not-apply` when the user is not a member; otherwise `indeterminate`.
The policy inventories of each group are reported as `closed` or `open` with
the reason.

## 4. Completeness

The set of applicable policies is `complete` only when the user's own group
inventory is closed at the analysis time, every membership is determinate,
and every policy inventory of a group that is not a non-member is closed
with no indeterminate policy of a member. Otherwise it is `incomplete`, with
every reason. An incomplete set is never read as a negative.

## 5. Not done

- `authorization` is always `not-evaluated`: applicability says which
  documents take part in an evaluation, not what they allow.
- Changes after a listing was observed are not covered, and groups the
  output does not know cannot be enumerated.
- Policy documents, boundaries, SCPs and conditions are not read here.
