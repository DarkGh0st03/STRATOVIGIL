# Managed policies and permissions boundary of the caller

A user or a role can have managed policies attached, and one managed policy
as its permissions boundary. This page says how both take part in the
[classification of a request](REQUEST_CLASSIFICATION_MODEL.md). For a role
session they are those of its role. Code: `src/validation/resolver.ts` for the
engine, `src/verification/reconstruct.ts` and
`src/verification/request-verifier.ts` for the verifier.

## What has to be known

| | Condition |
| --- | --- |
| attached policies | the listing of the caller is complete and current, and so is every attachment |
| boundary | its slot is current: absent, or naming one managed policy |
| policy | the managed policy is one current identity with a known default version and an accepted document |
| agreement | [group evidence](GROUP_POLICIES_MODEL.md), when it is supplied, says nothing else of the same policy: identifier, default version, document |

A boundary that was not collected is not an absent one. When a line does not
hold, the source is not complete and the outcome is `UNKNOWN`. Observations of
one policy that disagree are a conflict in the snapshot, so a version is never
joined to the document of another one.

## What a boundary does

The rules are those of the AWS pages on
[permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
and on
[policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html).

- It never grants.
- An explicit Deny in it denies.
- Without an Allow in it, what the identity and group policies grant is
  denied. The basis is `complete-grant-sources`.
- In one account it does not limit what a trust policy grants to the caller
  itself:

| The trust policy names | A silent boundary |
| --- | --- |
| the account | denies |
| the role | denies, also for a session of the role |
| the session that asks | does not limit |
| the user that asks | does not limit |
| everyone (`*`) | does not limit |

- Between two accounts it always limits.
- The conditions of its statements are read as those of any other policy, so
  an outcome can depend on them.

## Two readings

The verifier reads the policies from the snapshot with code of its own. The
evaluator combines them. For the boundary its word is not enough: an Allow is
accepted only if a statement of the boundary allows as well, or if, in one
account, the verifier itself finds the caller named in the trust policy.

A test classifies every combination of identity policy, boundary and trust
policy for a role and a session, in one account and in two, and compares the
outcomes with the rules above, written out without the evaluator.

## Limits

- Synthetic evidence only.
- The [verification of a path](../m3/VERIFIER_SUPPORT_MATRIX.md) does not read
  managed policies or a boundary that is set, and stays `INCONCLUSIVE`.
- A denial by a silent boundary rests on the evaluator, which could miss that
  the trust policy names the caller. The combinations above are tested.
- In a history a step can attach or detach a policy, and set, replace or remove
  a boundary. The positions after it are asked with what it left. The document
  of the policy must be in the evidence. No step changes a document. The
  request of such a step has no entry in the registry of policy sources, so a
  history with one can be `REJECTED` at another position and is never
  `VALIDATED`.
- Group evidence that has a version of the policy with its document, and does
  not know which version is the default, keeps no document of it. A document
  that differs from the one the snapshot has for the same version is then not
  noticed.
