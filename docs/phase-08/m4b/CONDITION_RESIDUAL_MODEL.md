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
`notEvaluated`. The classification of a request
([REQUEST_CLASSIFICATION_MODEL.md](../m4c/REQUEST_CLASSIFICATION_MODEL.md))
uses the partitions and the profile of this stage, not the residuals, and asks
the evaluator for the decision.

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
- The declared assumptions a context rests on are listed with the key. From
  version 0.3.0 a value declared from evidence lists one too,
  `evidence-correspondence:<variable>`: that the value is what the cited
  records mean is declared and not checked.
- An environment declares scalars. A multivalued key is therefore U, and so
  is a null, a fraction or a number that is not a safe integer.
- Each request is read alone. That one variable holds at two requests is not
  carried from one partition to the other.

**Post-states.** A supplied history can be given with one of its operation
steps. It is checked first and must be `consistent`, and the request must be
over the overlay after that step. No history is built, extended or searched.
The check is the engine's own, and the binding says so (`basis:
structurally-checked`): it is not an independent verification. A consumer that
needs a verified history uses `partitionVerifiedPostState`, which requires the
record of the history and its verification and binds both
([HISTORY_VERIFICATION_MODEL.md](../m4a/HISTORY_VERIFICATION_MODEL.md)).

**Support.** The state, the overlays and the assessment must have been
validated by their modules, also when no condition reads them.

**The key map is a claim.** That a condition key stands for a subject of the
environment is said by the caller and established by nothing here. The map is
bound by its digest, and every reading made through it says `caller-supplied`.
A wrong map gives a right answer to another question. A consumer may not
present the map as evidence.

**Condition keys** are compared without case for ASCII letters only. A key
with any other letter is unsupported (`key-form`): Unicode lower case maps,
for instance, the Kelvin sign to `k` and would join two keys, so that
conditions on different keys could seem to contradict each other.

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

## 4. The profile in an execution manifest

`ingest`, `validate` and `verify` compute nothing by fragments: the pinned
evaluator decides their conditions. Their manifests name no profile, keep
their schemas, and their stored runs keep their ids and digests.

A condition run (`stratovigil.condition-run-manifest/v0.1`) computes the
partition and the residuals of stored policies at one request of a verified
environment. The environment comes from the derivation verifier and the
policies from the store.

| Place | What it holds |
| --- | --- |
| semantic part of the manifest | schema and digest of the profile |
| configuration | the whole profile, its digest, the request, the key map, the versions |
| outputs | the profile, the result, the binding of the result |

Any change of a version, budget, domain or assumption of the profile therefore
changes the configuration digest and the semantic digest of the run. The
outcome is `complete` or `incomplete`; it says nothing about authorization.

| Check of a stored run | Meaning |
| --- | --- |
| `verified` | one profile everywhere, every digest agrees, and computing the run again gives the same bytes |
| `intact-not-current` | the same, except that the profile or the versions are not those of this build, so nothing was computed |
| `profile-mismatch` | the run is intact, under another profile than the one the caller expects |
| `inconsistent`, `insufficient-evidence`, `unsupported`, `bounds` | the run or one of its inputs does not hold, is missing, has a version that is not read, or is too large |

The check uses the code of the run. It shows integrity and reproducibility; it
is not an independent verification.

## 5. Verification

- Applicability is compared with an oracle over every state of two keys.
  Removing what is known of a key leaves the conclusion as it was or turns it
  into `depends`.
- For every kind of missing information, a block that would apply becomes
  `undetermined`, and one that fails still fails.
- Every component of the environment binding is changed in turn; the check
  names exactly that component.

- Each part of a stored condition run is replaced and the manifest sealed
  again; the check names the part. A forged result with a binding made for it
  is found by computing the run again.

## 6. Limits a consumer must handle

- **Correlated keys.** Different keys are read as independent. Two keys mapped
  to one subject are not known to be equal here: `depends` may stand for
  states that cannot occur together. `applies` and `does-not-apply` hold for
  every combination and are not affected.
- **Domains** are taken as declared. The assumptions a reading rests on are
  listed with it; nothing here checks them.
- **Several policies** are read one by one. Their residuals are not combined.
- **Work** is bounded for each key and each policy, and a condition run bounds
  the number of policies. There is no bound on the total: it grows with the
  number of statements (about 35 ms for a statement with three wildcard
  patterns on one key, on one machine). A consumer over many requests needs a
  total budget of its own.
- **Computing a run again** shows that it is intact and reproducible. It is
  the same code, so it shows nothing about correctness.

## 7. Not done

No command starts a condition run, and a run does not name a transition
history. No benchmark configuration names a profile yet. Residuals are not attributed to
classes, not combined across statements or policies, and not followed along a
path.
