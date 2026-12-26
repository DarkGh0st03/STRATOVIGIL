# Condition atoms, fragment algebra and request partitions (M4b)

This document describes, for milestone M4b: the extraction of
one-variable condition atoms from IAM policies, an exact algebra of the value
sets those atoms describe, and the partition of the context keys of one
request into regions. It covers one request only. Nothing here evaluates a
policy, decides a request, explores a path or uses transitions.

Modules: `src/validation/atoms.ts`, `src/validation/fragment-algebra.ts`,
`src/validation/string-automata.ts`, `src/validation/multivalued.ts`,
`src/validation/partitions.ts`, `src/validation/fragment-profile.ts`, with their
constants and the current profile in `src/domain/condition-semantics.ts`; the
profile document contract is in `src/domain/fragment-profile.ts`.

## Readings of the condition operators

The operators are read as the AWS documentation describes them (IAM JSON
policy elements: condition operators, `...IfExists`, `Null`, set operators):

| Case | Reading |
| --- | --- |
| Key absent, plain operator | false |
| Key absent, negated operator (`StringNotEquals`, `NumericNotEquals`, `DateNotEquals`, `StringNotLike`, `ArnNotLike`, `ArnNotEquals`) | true |
| Key absent, `...IfExists` | true (`IfExists` does not apply to `Null`) |
| `Null: true` / `Null: false` | the key is absent / present |
| `Bool` | `true` or `false` |
| Numbers | integer or decimal |
| Dates | ISO 8601; epoch values are not supported, because their unit is not stated |
| IP addresses | CIDR v4 or v6; an address without a prefix is a single host |
| Several values for one key | any value matches; for a negated operator, none matches |
| `StringLike`, `StringNotLike` | `*` matches any sequence of characters, the empty one included, and `?` one character, anywhere in the string; case sensitive |
| `Arn*` operators | the six colon-delimited components are matched separately, each with `*` and `?`; a wildcard never matches `:`; `ArnEquals` behaves as `ArnLike` |

| `ForAnyValue:` | some value of the request satisfies the operator; false when the key is absent or empty |
| `ForAllValues:` | every value of the request satisfies the operator; true when the key is absent or empty |
| Set operator over a negated operator | a value satisfies it when it matches none of the listed values |

The pages call `*` a multi-character and `?` a single-character match
wildcard. They do not say that `*` matches the empty sequence, that `?`
matches exactly one character, or how a literal `*` is written. The glob
reading above, without an escape, is an assumption of the profile. They also
say nothing of an ARN with more or fewer than six components (a colon inside
the resource part): that case is `unsupported`, never decided.

## Atoms

`extractAtoms(policy, limits)` returns one atom per statement, operator and
key, in document order, with the statement index, effect, operator, family,
negation, `IfExists`, the key with ASCII letters in lower case, the normalized values and a JSON
pointer. Every construct outside the fragment is listed with a reason and
produces no atom:

| Reason | Construct |
| --- | --- |
| `set-operator-ifexists` | `ForAllValues:` or `ForAnyValue:` with `IfExists`, a combination the pages do not describe |
| `set-operator-missing` | from extraction 0.6.0: a key documented as a list, tested without `ForAllValues` or `ForAnyValue` (`Null` excepted) |
| `set-operator` | extraction before 0.3.0 only: any set operator; from 0.3.0 they are atoms with a quantifier |
| `ignore-case` | `StringEqualsIgnoreCase`, `StringNotEqualsIgnoreCase` |
| `binary` | `BinaryEquals` |
| `unknown-operator` | any other operator, `NullIfExists` |
| `arn-components` | a wildcard pattern of an `Arn` operator that does not have six colon-delimited components; from extraction 0.7.0 also an exact value that is no ARN: `arn:` and at least six components |
| `pattern` | extraction 0.1.0 only: any wildcard pattern; from 0.2.0 patterns are atoms |
| `policy-variable` | a `${...}` value |
| `absent-key-undocumented` | extraction before 0.8.0 only: `NotIpAddress` without `IfExists` or a set operator. The documentation says that a condition that requires the key not to match is true when the key is absent, for every operator but `IfExists` and `Null`; from 0.8.0 it is an atom |
| `key-form` | from extraction 0.4.0: a key with a character outside printable ASCII; keys are compared without case, and the pages do not say how other letters compare |
| `epoch-date` | a date given as a number |
| `value-type` | a value that is not of the family, or too many values; from extraction 0.5.0 also a date that names no day of the calendar (`2026-02-30`), the hour 24, or a value finer than a millisecond, which the platform would read as another instant |
| `malformed` | a statement, condition block or value that is not of the policy grammar |

Bounds: at most 256 statements, 1024 atoms and 256 values per atom by default.
A statement or atom past a bound is not read and the result says `truncated`.

## Fragment algebra

A fragment is a pair: whether the absent state is included, and the set of
present values. Present sets are `all`, `none`, finite or cofinite sets of
strings, automata of sets of strings described by patterns, or unions of closed integer intervals for numbers (scaled by 10^30,
exact), dates (milliseconds), booleans (0 and 1) and IP addresses (IPv4, then
IPv6). Complement, intersection, union, emptiness, inclusion, equivalence,
membership and a witness of every non-empty fragment are exact. Combining
two different interval families, or strings with intervals, is refused.

An automaton is complete, deterministic and minimal, over the characters the
patterns name and one symbol for every other character, with its states
numbered canonically: two patterns of one language over the same named
characters give the same automaton. A set without wildcards keeps the finite
or cofinite form of version 0.1.0, and its results are unchanged. No
construction is approximated: past 4096 states it stops.

## Partitions of one request

`partitionRequest(extractions, context, limits)` splits, for each key tested by
the atoms, the states the key may take into regions on which every atom of the
key has one truth value. Absence is its own region. The states the key may
take come from its classification at the request:

| Class | States |
| --- | --- |
| `D` | one known state: a value, or known absent |
| `A` | a supplied domain of choices; its regions are `selectable` |
| `V` | a supplied domain the environment picks from |
| `U` | anything |

Every region carries its provenance (the truth value of every atom of the
key) and a witness state. The regions of a key are disjoint and cover the
states the key may take. Nothing is chosen.

### Multivalued keys

A key is multivalued when the caller says so, and from extraction 0.6.0 also
when it is one that AWS documents as a list (`MULTIVALUED_KEYS`): an operator
without a set operator on such a key is unsupported (`set-operator-missing`)
whatever the caller says. The states of a multivalued key are three
different things: **absent**, **present and empty**, and **a non-empty set of
values**; unknown is a classification (`U`), and unsupported a status. The
context gives a known set (`D`), or the values elements may have and whether
the key may be absent or empty (`A`, `V`), or nothing (`U`).

The values are first split into cells on which every operator of the key has
one truth value. The truth of a set operator depends only on the cells a set
touches, so the regions are absence, the empty set, and the combinations of
touched cells, joined when their truth values are the same. This is exact: no
set is sampled. Every region has a witness.

Reported as `unsupported`, because the pages do not decide them or advise
against them: `Null` on a key that may be the empty set (`null-empty-set`), a
set operator on a key not declared multivalued, and an operator without a set
operator on a multivalued key (both `valuedness`).

Completeness is stated per key and for the request:

| Status | When |
| --- | --- |
| `unsupported` | a construct on the key is outside the fragment, the atoms of the key mix families, a known value is not of the family, an ARN pattern tests a key that may take a value of other than six components, an exact ARN tests a key that may take a value that is no ARN (from partitions 0.4.0), or a construct names no key |
| `incomplete` | a budget stops the enumeration (atoms per key, regions per key, keys, automaton states: 4096 for one construction, 8192 kept while one key is split; from partitions 0.5.0 the work on the automata of one request or policy: 32,000,000 table entries and pattern positions; 10 cells of values of a multivalued key; 256 values of a known set), or the extraction was truncated |
| `complete` | otherwise |

An incomplete or unsupported key lists no regions; it is never read as a key
without regions.

## Bounds and the semantic profile

A bounded result is the unbounded result, or it says that it is not complete.
`fragmentProfile(limits)` names the versions of the components, every
budget, the domains of the interval families, the numeric scale and the
readings above; `fragmentProfileDigest` is the RFC 8785 SHA-256 of the
profile, so a change of any of them changes the digest.
`checkFragmentProfile(profile, expectedDigest)` recomputes the digest and
reports a profile that does not parse or does not match as `invalid`, and one
of a later schema as `unsupported-version`. The
profile is separate from every existing manifest and configuration; no
existing digest changes.

## Verification

- An independent reading of each operator decides every state of a small
  universe per family; membership and every operation of the algebra must
  agree with it, and emptiness is checked in both directions through the
  witness (property tests).
- The pinned evaluator, in strict mode, allows a one-statement policy whose
  only condition is an atom exactly when the state is in the fragment of that
  atom, on a fixed table of 192 cases. The evaluator is not an oracle: an
  agreement is evidence of a common reading, not a proof.
- The wildcard algebra is compared with a recursive matcher that shares
  nothing with the automata: membership of every string of a small universe,
  every operation, and emptiness, inclusion and equivalence through
  witnesses. The pinned evaluator agrees on 210 further cases with wildcard
  patterns of string and ARN operators, absence included.
- Set operators are compared with an oracle over absence, the empty set and
  every subset of a small universe, for pairs and triples of atoms. The
  pinned evaluator agrees on 340 cases of set operators, the empty set
  included.
- Partitions are compared with brute force: every state the key may take lies
  in exactly one region, with the provenance computed atom by atom.

## Not done

`IgnoreCase`, policy variables, binding of the profile into run manifests, and
any decision about a request. Residuals and the partitions of a declared
environment are in [CONDITION_RESIDUAL_MODEL.md](CONDITION_RESIDUAL_MODEL.md).
