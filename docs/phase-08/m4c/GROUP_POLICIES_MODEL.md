# Policies of the groups of an IAM user

An IAM user has the policies of the groups it is in. This page says when a
classification uses them. Code: `src/evidence/group-supply.ts` for the check
of the input, `src/validation/group-sources.ts` for the engine,
`src/verification/group-policies.ts` for the verifier. A role and a role
session have no groups, and nothing here changes for them.

## Input

`groupEvidence` has two parts, and both are needed: the normalised
[group evidence](../iam-group/IAM_GROUP_EVIDENCE_MODEL.md) and the output of
the [group adapter](../m4a/M1_GROUP_ADAPTER_MODEL.md) that joins it to the
snapshot. Before anything is read:

- the output must be a valid adapter output, made from this evidence and this
  snapshot;
- the snapshot and the evidence must have the same analysis time.

An input that is not so is an error, not an `UNKNOWN`. The classification
records the digest of the evidence (`groupEvidenceDigest`), or null when there
was none. Without group evidence the class `identity-group` is applicable and
not complete for a user, as before.

## When the set is complete

Every line has to hold. Otherwise the class is not complete, with a reason for
each gap.

| | Condition |
| --- | --- |
| user | the evidence is about the same user: same ARN and same unique identifier, known on both sides |
| own listing | the listing of the user's groups is complete, current and not contradicted |
| groups | each listed group is one current group with a unique identifier |
| members | no listing of members contradicts the user's own listing, in either direction |
| other groups | every other group in the evidence is current and was already described when the user's listing was made: a listing says nothing of a later group |
| policies | for each group of the user both listings, inline and managed, are complete and current |
| documents | each policy has an accepted document, and a managed policy a known default version |
| agreement | a managed policy that the snapshot knows too has the same identifier, default version and document there |

A missing listing of members is no contradiction. A name alone never joins two
users or two groups: a user made again under the same name has another
identifier.

## What is concluded

With a complete set the group policies take part as the user's own identity
policies do: an Allow of a group grants, an explicit Deny of a group denies.
The deciding statement is reported with the class `identity-group`.

With an incomplete set only one conclusion is left in the engine: a known
policy of a known group that explicitly denies still denies. The verifier does
not confirm it, because it rebuilds only complete sets, and the outcome is
`UNKNOWN`. No Allow, no denial for want of a grant, and no dependence on
context is concluded.

In a history the evidence about groups holds at every position. No operation
of the catalogue writes a membership, a policy of a group or the document of a
managed policy, and a test fails if one is added.

## Two readings

The engine reads the output of the adapter through the overlay views. The
verifier never opens that output. It reads the normalised evidence with code
of its own, and derives every condition of the table again. A property test
compares both on generated memberships: the verifier must not take a set for
complete that the engine does not, and complete sets must hold the same
policies.

Shared, and trusted: the normaliser of group evidence, which also judges
freshness, and the contracts.

## Limits

- Synthetic evidence only.
- The completeness of the evidence is what its listings state. A group that
  no listing names is not found.
- A permissions boundary on the user limits what its groups grant, as
  [CALLER_POLICIES_MODEL.md](CALLER_POLICIES_MODEL.md) says.
