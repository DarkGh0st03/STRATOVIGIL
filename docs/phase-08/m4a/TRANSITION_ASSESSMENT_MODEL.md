# Read-only assessment of stored transitions

This module joins two checks that already exist, without adding any of its
own judgement: the derivation of a variable environment
([ENVIRONMENT_DERIVATION_MODEL.md](ENVIRONMENT_DERIVATION_MODEL.md)) and the
check of a supplied abstract transition
([ABSTRACT_TRANSITION_MODEL.md](ABSTRACT_TRANSITION_MODEL.md)). It is a
minimal integration: the engine, the path validator and the independent
verifier do not use it, and it chains no transitions.

## 1. Interface

`assessStoredTransition({ store, derivation, transition, allowUnavailableDocuments? })`
takes two canonical references and reads only.

1. **Environment.** The derivation is verified from the store. The evidence
   state of the verified seed, the overlays rebuilt from the stored write sets
   and the assessment computed from the named policy are kept; the caller
   supplies none of them.
2. **Transition.** The transition document is read by its reference, checked
   against its hash and size and bounded, then checked against the environment
   and support of step 1. The post-state digest is the one `applyWriteSet`
   gives, compared with the claim.
3. **Report.** The derivation result (its four statements, the seed coverage
   and the unresolved information of the environment) and the transition
   outcome with its lists, unchanged.

## 2. Conclusion

| Conclusion | When |
| --- | --- |
| `modelled-change` | The transition is applied, over a seed of complete coverage |
| `modelled-change-partial-coverage` | The transition is applied, over a seed whose documents were not all retained, accepted by the caller |
| `unknown` | An effect is not identified, or a value is not known |
| `unsupported` | An effect has a kind this version does not support |

A modelled change is a consistent model of a change of slots in a hypothetical
history. It is never a statement that the change is possible, authorized or
executed, and `authority` is always `hypothetical`.

## 3. Failures

`inconsistent`, `insufficient-evidence`, `unsupported` and `bounds`, with one
issue that names the failing component (`request`, `derivation` or
`transition`), its code and, when that component reports one, the code of its
own failing part. The status of the component is kept.

## 4. Not done

- No catalog of supported operations; an effect names a slot, never an
  operation.
- No sequence of transitions; the post-state is not added to any environment.
- No integration with the engine, the path validator or the independent
  verifier.
