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
hypothetical writes are not an input. `classify` and `classify-path` use it for a
request by a user ([GROUP_POLICIES_MODEL.md](../m4c/GROUP_POLICIES_MODEL.md));
the access review does not.

From version 0.2.0 the binding of the group evidence is checked before
anything is read. Before, it was checked only while a candidate group was
read: for an output that knows no group, evidence that was never bound was
accepted and its date reported.

**Two times.** `analysisAsOf` is the time at which the assessment judged
freshness; `evidenceAsOf` is the time for which the group evidence was
normalized. Version 0.1.0 reported the second under the name of the first. The
result also names the digests of the evidence, the assessment and its policy.
An assessment at another time is accepted, but identities and inventories were
judged current at `evidenceAsOf`, so the set is then never `complete`
(`analysis-time-differs`). To conclude for another time, normalize the
evidence again for it.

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

**Guards no adapter output reaches.** The adapter writes only presences for
the entries of a membership inventory, and keeps no presence in an inventory
that is not current. For what it writes, a membership view is therefore never
conflicting, and a presence against a known absence is always a recorded
contradiction. The contract of a stored output does not say either thing: an
output edited and sealed again can hold an absent record for a listed member,
or a presence in an inventory recorded as not current, and is accepted by
`validateGroupAdapterOutput`. Both rules of the table are reached that way and
tested. Rebuilding the output from its evidence (the lineage verifier) finds
such an edit; this module does not.

The groups the user's listing names are read from its slots alone: the
contract makes the members of a listing exactly the keys of its slots, and
allows one listing for each owner and class.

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
inventory is closed at the analysis time, that time is the one the evidence
was normalized for, every membership is determinate,
and every policy inventory of a group that is not a non-member is closed
with no indeterminate policy of a member. Otherwise it is `incomplete`, with
every reason. An incomplete set is never read as a negative.

## 5. Not done

- `authorization` is always `not-evaluated`: applicability says which
  documents take part in an evaluation, not what they allow.
- Changes after a listing was observed are not covered, and groups the
  output does not know cannot be enumerated.
- Policy documents, boundaries, SCPs and conditions are not read here.
