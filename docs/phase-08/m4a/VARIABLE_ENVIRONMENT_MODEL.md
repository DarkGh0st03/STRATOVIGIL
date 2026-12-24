# Abstract variable environments

Modules: `src/domain/variable-environment.ts` (contracts, version `0.1.0`),
`src/evidence/variable-environment.ts` (interpreter, validation, views),
`src/evidence/entity-domain.ts` (coverage of entity domains, domain of group
memberships).
Tests: `test/evidence/variable-environment.test.ts`,
`test/evidence/variable-environment-integrity.test.ts`,
`test/evidence/entity-domain.test.ts`,
`test/evidence/variable-environment-properties.test.ts`.

A state overlay records hypothetical content. It does not say which facts of a
modelled request are fixed, which can be chosen, which belong to the
surroundings and which are unknown. A **variable environment** records that,
for one abstract history: what was declared about each fact, what was chosen,
and for which requests each statement holds.

It says what was declared and whether the declarations are consistent. It
never says that a declaration is true. It assigns no effect and no parameter
to any operation, and it models no IAM behaviour.

## 1. The artifact

`stratovigil.variable-environment/v0.1` is a separate artifact. Overlays,
write sets, overlay ancestry and evidence states do not change.

It is a **log**: a root and an ordered list of steps. Identities, classes in
effect and views are derived from the log by one interpreter, when an
environment is built and when it is read back.

**Root.** `{ historyId, base { stateDigest, observedDigest }, overlay {
overlayDigest, parent, generation } }`.

**Step.** `{ open, overlay, declarations, choices, conditions }`. A step applies
to its base environment. Its overlay is the overlay of the base or a **direct
child** of it (the child names the base overlay as parent and has the next
generation). No step skips an overlay. A step is applied entirely or not at
all.

**Digest chain.** `d0 = H(schema, contractVersion, root)` and `dn =
H(schema, contractVersion, d(n-1), n, step n)`, over RFC 8785 bytes. The last
digest is `environmentDigest`. Changing a label, the root or an earlier step
changes every later digest.

The overlay points of the steps are checked as a chain, and against the
overlays supplied by the caller when they are supplied. The write sets between
them are not replayed: an environment is no evidence that its overlay ancestry
was verified. That is the task of the ancestry verifier.

## 2. Requests

A step may **open** one request. A request has an ordinal, a display label and
the overlay of its step. Its identity is `H("request", digest of the base
environment, label)`. The last opened request is the current one. Declarations
always concern the current request, so a declaration cannot reach back.

## 3. Declarations

| Class | Content | Holds |
| --- | --- | --- |
| **D** determined | a value (a scalar or the absence) or a state reference | its request, or later ones too with a cited sharing rule |
| **A** choice | a domain, optionally the variable it replaces | from its request on, until replaced |
| **V** surroundings | a domain and a scope | according to the scope (§6) |
| **U** unknown | a reason | its request |

The classes are those of `ContextClassification`. Justifications: D takes
`evidence`, `declared-assumption` or `state`; A `attacker-choice`; V
`environment`; U `blocker`.

**Subject.** A declaration is about an external fact with an opaque name, or a
slot of the overlay. The display `name` identifies nothing and may repeat.

**Rules.**
1. One statement for each subject and request. A second one is
   `conflicting-declaration`, whatever its class. Nothing is merged.
2. A justification that does not fit the class is
   `contradictory-classification`.
3. A missing justification (`null`) is not an error. The declaration is kept
   as written and **read as U** (`missing-justification`).
4. `transition-effect` is `unsupported-justification`: there is no transition
   law.
5. A subject without a declaration reads `unknown` (`not-declared`).
6. D by `evidence` cites observed records of the evidence state and a freshness
   assessment. A record that does not exist or reports no value is refused. If
   a cited record is not fresh, the value reads `unknown`
   (`evidence-not-fresh`). That the value follows from the records is declared,
   not verified.

**Variable identity.** `H("variable", digest of the base environment,
declaration)`. The point of introduction is part of it. In two branches of one
parent the same declaration has the same identifier; an identifier is always
read within one environment.

## 4. Choices

A choice names a variable **of the base environment** and a value. It is
accepted only when:
- the variable is read as A (`not-a-choice` otherwise, also for an A read as U);
- it is not replaced (`variable-replaced`) and has no choice
  (`already-chosen`);
- the value is a member of its domain (§5).

Every request for which the variable holds then reads the same value, in every
descendant. The declaration stays as written, next to the choice.

**Choosing again** needs a new A declaration on the same subject at a **later**
request, with `replaces { variableId, rule }`. Without it the declaration is
`choice-in-force`. The old variable keeps its value for its own requests. The
rule is cited; whether a catalog admits it is outside this contract.

## 5. Domains

| Domain | Meaning | A value outside the listed ones |
| --- | --- | --- |
| `finite`, with a justified completeness | these values and no other, as declared | `out-of-domain` |
| `finite`, without it | read as open | `domain-undetermined` |
| `open` | some known values, possibly none | `domain-undetermined` |
| `unsupported` | values the contract cannot represent | `domain-unsupported`, for every value |
| `entities` | derived from a slot class (§7) | `out-of-domain` only with supported coverage and `others: excluded`; otherwise `domain-undetermined` |

A member is a scalar or the explicit absence. "Unknown" is not a member and
cannot be written as one.

## 6. Scopes of V

| Scope | Instances | Rule |
| --- | --- | --- |
| `per-request`, default (`null`) | one, for its request | another request needs its own declaration; equal names or subjects relate nothing |
| `history-scoped` | one, shared by its request and every later one | needs a cited sharing rule; without it, read as `per-request` |
| `monotone` | one for each request from its own on | ordered by an evolution constraint |

**Conditions.** A V has no chosen value. A step may state the *condition* that
one instance has a value of its domain, citing an assumption. It restricts the
histories the environment speaks of; it is not a choice and is shown apart. An
instance takes one condition (`already-conditioned`).

**Evolution.** `non-decreasing` and `non-increasing`, over numbers or UTC
timestamps; `unsupported` can be declared.
- A condition that makes a comparable pair break the order is refused
  (`evolution-violated`).
- `satisfied` needs a condition on every instance up to the last request, all
  comparable and in order.
- Anything else is `undetermined`, with the reason. There is no solver.

## 7. Entity domains and coverage

An entity domain names an owner and a slot class, a **correspondence** (for each
position, the entity it stands for, `content` when the content of the slot is
the entity, or `unidentified`), a justification of the correspondence, the
state, overlay and assessment it is bound to, and whether entities that no row
names are excluded (`others`).

`assessEntityCoverage` answers `structurally-supported` only when all of these
hold:

1. the state, overlay and assessment are those the domain names;
2. the class is declared for the owner and `viewSlotClassAsOf` answers
   `closed`;
3. every listed position has exactly one row, and no row names another
   position;
4. every position is identified;
5. the content of every position is present or known absent at the analysis
   time;
6. no two rows name the same entity;
7. the correspondence has a justification.

Otherwise it is `not-established`, with every reason. Position completeness
(2) and value completeness (3 to 6) are reported apart. Members that come from
hypothetical writes are marked. The answer always says that the
correspondence was not verified.

Coverage says that the listed positions are all the positions of the class,
and which entity each one stands for. Whether an entity that no row names is
excluded is a further declaration, `others`.

`groupMembershipDomain` builds the domain of the memberships listed for one
group or user by a validated group adapter output: the entity of a position is
the recorded unique id of the other party; a key without one is
`unidentified`. It always declares `others: not-excluded`. A complete listing
says nothing of an identity created after it or never described, so a value
outside the members is `domain-undetermined`, never `out-of-domain`. No
unresolved membership conclusion becomes a definite one here.

## 8. State references

A subject that is a slot takes only D with justification `state`. Any other
class or justification is `modelled-position`: a position of the modelled
state is state, not a free variable.

The value is read, at the analysis time of the assessment, from the overlay of
the request that **asks**. A reference shared by a history therefore follows
the writes of its steps; it was read at the declaring request before. It is never copied into the artifact. The view
says whether it is observed or hypothetical. Unknown or conflicting content
reads `unknown` (`state-unknown`).

## 9. Reading

`readSubject` gives, for one request and one subject, exactly one status:

| Status | Value | Basis |
| --- | --- | --- |
| `determined` | yes | evidence, assumption, observed state, hypothetical state |
| `choice-open` | no | — |
| `chosen` | yes | choice |
| `environmental` | no | — |
| `conditioned` | yes | condition |
| `unknown` | no | a reason |

`evidence` means that the cited records are fresh and that no other fresh
record says something else of the same key (`evidence-in-conflict`). It does
not mean that the records say the declared value: the subject is a fact of the
caller, and how it follows from the records is declared, not checked. A reader
that draws a conclusion from such a value has to name that as an assumption;
[partitions](../m4b/CONDITION_RESIDUAL_MODEL.md) do.

`viewVariable` gives the declaration as written, its point of introduction,
the class and scope in effect, the replacing variable, the choice, the
conditions, the coverage of an entity domain and the evolution status.
`listRequests` lists the requests.

## 10. Validation and support

`validateVariableEnvironment` and `readVariableEnvironment` replay every step
with the interpreter that builds environments, then compare the last digest.
Steps and readings that use evidence need the caller's **support**: the
evidence state of the root (validated), the overlays (validated, on that
state) and a freshness assessment of that state (computed). A missing piece is
`support-missing`: nothing is accepted on the word of the artifact. Another
schema or contract version of the family is `unsupported-version`.

A recomputed digest gives a well-formed environment with another identity. It
does not make it legitimate: whoever relies on an environment compares its
digest with one obtained elsewhere.

## 11. Uncertainty

Malformed, contradictory or unsupported input is refused with a typed issue.
Well-formed input that cannot be decided is kept and reads `unknown`,
`not-established` or `undetermined`. No path turns one of them into a stronger
statement.

## 12. Bounds

| Bound | Value |
| --- | --- |
| Steps | 1024 |
| Requests | 256 |
| Variables | 1024 |
| Declarations, choices, conditions in one step | 64 each |
| Conditions in one environment | 4096 |
| Listed members of a domain | 256 |
| Correspondence rows: one domain, one environment | 1024, 4096 |
| Cited records | 64 |
| Serialized environment | 8 MiB |
| Issues in one answer | 64, the last one an explicit overflow issue |

Replaying a log is linear in its steps; a reading looks at the declarations
of one subject.

## 13. What this does not do

- It does not verify a declaration, a rule, a correspondence or an assumption.
- It derives no permission, transition effect, action sequence or path.
- It replays no write set and verifies no overlay ancestry.
- `validate`, the evaluator and the path verifier do not use it. `classify-path`
  and the verification of its runs do.
