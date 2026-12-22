# Condition residuals, environments and bindings (M4b)

What the conditions of a policy statement leave open for one request context,
where that context comes from, and what a result is bound to. The atoms,
fragments and partitions used here are in
[FRAGMENT_ALGEBRA_MODEL.md](FRAGMENT_ALGEBRA_MODEL.md).

Modules: `src/validation/residual.ts`,
`src/validation/environment-partition.ts`,
`src/validation/condition-binding.ts`; document contracts in
`src/domain/fragment-profile.ts`. Tests: `test/validation/residual.test.ts`,
`test/validation/environment-partition.test.ts`,
`test/validation/condition-binding.test.ts`.

**Nothing here decides a request.** Action, resource, principal, the other
statements and the other policies are not read, and every residual says so in
`notEvaluated`. No command of the tool uses these modules yet.

## 1. Residuals

`residualsOf(policy, context, limits)` gives one residual for each statement.

| Applicability | Meaning |
| --- | --- |
| `does-not-apply` | in every state the context leaves possible, some condition that was read is false |
| `undetermined` | not the above, and something is missing |
| `applies` | nothing is missing, and every condition is true in every state |
| `depends` | nothing is missing, and the states differ |

A condition block is a conjunction, so one false condition is enough for
`does-not-apply`, also beside conditions that could not be read; those stay
listed in `missing`. Whether that is favorable depends on the effect, which
is repeated as written; no consequence is drawn from it.

**Missing information** is an unsupported construct, a reached budget or a
truncated extraction, each with its pointer, key and reason. It can never make
a block `applies` or `depends`. After a truncation no statement of the policy
is taken as fully read. An operator block without keys, whose meaning the
pages do not give, and a key without any possible state also count as missing.

A key the context does not give may be in any state; it is never read as
absent. When its value decides a condition it is listed in `unknownFacts`.
The conditions of one key are read together, on the same states.

Different keys are taken as independent. When they are not, a `depends` may
stand for states that cannot occur together; no conclusion is affected.

## 2. The context of a verified environment

`partitionEnvironment(input)` takes the context from a validated variable
environment at one request, through a supplied map from condition keys to
subjects of the environment.

| Reading of the subject | Class of the key |
| --- | --- |
| determined, chosen, conditioned | D, with the value or the absence |
| choice open | A, over the declared domain |
| environmental | V, over the declared domain |
| unknown, not mapped, not representable | U, with the reason |

- An open domain, or a list nobody declares complete, bounds nothing.
- The declared assumptions a context rests on are listed with the key.
- An environment declares scalars. A multivalued key is therefore U, and so
  is a null, a fraction or a number that is not a safe integer.
- Each request is read alone. That one variable holds at two requests is not
  carried from one partition to the other.

**Post-states.** A supplied history can be given with one of its operation
steps. It is checked first and must be `consistent`, and the request must be
over the overlay after that step. No history is built, extended or searched.

**Binding.** A result carries the digests of the evidence state, environment,
overlay, request, freshness assessment, profile, policies and key map, and of
the history with its step. `reuseEnvironmentPartition` recomputes them from
the present inputs and refuses the result when one differs, naming it. Two
branches of an environment differ in its digest, so neither takes the result
of the other.

## 3. Profile versions and result bindings

The semantic profile has version 0.2, which names the residual and environment
partition versions and the fixed budgets. A stored 0.1 profile is read and
checked under its own schema; it is never converted and never current.

`stratovigil.condition-result-binding/v0.1` names a result by its digest, with
the schema and digest of its profile and, when there is one, the digest of the
environment binding. It holds no label, expectation or score.

| Check | Meaning |
| --- | --- |
| `bound` | every digest was recomputed and agrees; `current` says whether the profile is the one of this version |
| `mismatch` | the components that differ |
| `unsupported-version` | a record or profile of a later schema, not read |
| `malformed` | a part that is not what it should be |

These are statements of identity. An unsupported condition or an undetermined
residual is a result, bound like any other.

## 4. Verification

- Applicability is compared with an oracle over every state of two keys.
  Removing what is known of a key leaves the conclusion as it was or turns it
  into `depends`.
- For every kind of missing information, a block that would apply becomes
  `undetermined`, and one that fails still fails.
- Every component of the environment binding is changed in turn; the check
  names exactly that component.

## 5. Not done

Run manifests do not record a profile. Residuals are not attributed to
classes, not combined across statements or policies, and not followed along a
path.
