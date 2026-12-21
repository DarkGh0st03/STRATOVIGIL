# Abstract transitions

An abstract transition is a claim supplied by a caller: at one request of a
variable environment ([VARIABLE_ENVIRONMENT_MODEL.md](VARIABLE_ENVIRONMENT_MODEL.md)),
some effects on slots of the overlay of that request give a write set and a
post-state overlay. This module checks such a claim. It never makes one: it
does not propose, search, order or chain transitions, has no catalog of
operations, and infers no effect from anything.

## 1. Contract

`stratovigil.abstract-transition/v0.1` (contract 0.1.0). No existing contract
changes.

| Field | Content |
| --- | --- |
| `transitionId` | Local id |
| `pre` | The environment digest, the request id, and the overlay point of that request |
| `effects[]` | One to 256 effects, each with an `effectId` unique in the transition |
| `writeSet` | The write-set document the effects give (`stratovigil.state-write-set/v0.1`, unchanged), or `null` |
| `post` | The overlay digest after the write set, or `null` |

| Effect kind | Meaning | Write |
| --- | --- | --- |
| `set` | The target slot takes the value of a variable of the environment, read at the request | `put` of that value; `remove` for the absent member |
| `remove` | The target slot becomes known-absent | `remove` |
| `unidentified` | An effect is known to exist; what it changes is not identified. A reason is required; a target is informative only | none |
| any other kind | Not supported by this version | none |

An effect names a slot, never an operation, an API or a permission.

## 2. Checks

`checkAbstractTransition(transition, { environment, support })` and
`readAbstractTransition(bytes, context)` are pure.

1. **Form and version.** Bounded decode, schema and contract version (another
   version is `unsupported-version`), unique effect ids, at most 256 effects.
2. **Pre-state.** The environment was validated by its module, on the
   validated evidence state of the support; its digest, the request and the
   request's overlay point are those claimed; that overlay is supplied and
   validated.
3. **Effects that stop the check.** If an effect is `unidentified`, the outcome
   is `unknown-effect`, listing it (and any unsupported effect). Otherwise, if
   a kind is not supported, the outcome is `unsupported-effect`. Neither has a
   post-state, and claiming one is refused (`post-mismatch`).
4. **Targets.** Every target is a slot of the pre-state overlay and is named by
   one effect only.
5. **Values.** A `set` names a variable. It must exist and be the variable in
   force for its subject at the request. The value is what the environment
   reads for it there, only when the reading is `determined`, `chosen` or
   `conditioned`. An open choice, an environmental value without a condition,
   an unknown, or a state reference without known content gives the outcome
   `value-undetermined`, listing each such effect with the reading. A
   transition never makes a choice or adds a condition.
6. **Write set and frame.** The write set is prepared against the pre-state
   overlay and holds exactly one write per effect, equal to the write the
   effect gives. A write on a slot no effect names is a `frame-violation`; an
   effect without its write is a `missing-write`; any other difference is a
   `write-set-mismatch`.
7. **Post-state.** `applyWriteSet`, the one interpreter of write sets, applies
   it; its own checks (writer and slot classes in the overlay scope) apply. The
   result must have the claimed digest.

The outcome `applied` returns the post-state overlay, the number of writes and
the variables read.

## 3. What is preserved

- The environment, the overlays and the evidence state are not changed. The
  post-state is not added to any environment.
- Two transitions from one pre-state are checked independently.
- Every write set stays `hypothetical`: a checked transition is a consistent
  model of a change, not evidence that it is possible, authorized or executed.

## 4. Not done

No effect is inferred, and no unidentified effect is resolved. No action
sequence, route or path is built. No engine, verifier or command uses this
module.
