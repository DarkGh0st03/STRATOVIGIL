# Condition atoms, fragment algebra and request partitions (M4b, first part)

This document describes the first part of milestone M4b: the extraction of
one-variable condition atoms from IAM policies, an exact algebra of the value
sets those atoms describe, and the partition of the context keys of one
request into regions. It covers one request only. Nothing here evaluates a
policy, decides a request, explores a path or uses transitions.

Modules: `src/validation/atoms.ts`, `src/validation/fragment-algebra.ts`,
`src/validation/partitions.ts`, `src/validation/fragment-profile.ts`; the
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

## Atoms

`extractAtoms(policy, limits)` returns one atom per statement, operator and
key, in document order, with the statement index, effect, operator, family,
negation, `IfExists`, the key in lower case, the normalized values and a JSON
pointer. Every construct outside the fragment is listed with a reason and
produces no atom:

| Reason | Construct |
| --- | --- |
| `set-operator` | `ForAllValues:` and `ForAnyValue:` |
| `ignore-case` | `StringEqualsIgnoreCase`, `StringNotEqualsIgnoreCase` |
| `binary` | `BinaryEquals` |
| `unknown-operator` | any other operator, `NullIfExists` |
| `pattern` | a `*` or `?` in a `Like` or `Arn` operator (without wildcards they are exact matches) |
| `policy-variable` | a `${...}` value |
| `absent-key-undocumented` | `NotIpAddress` without `IfExists`: its result on an absent key is not documented |
| `epoch-date` | a date given as a number |
| `value-type` | a value that is not of the family, or too many values |
| `malformed` | a statement, condition block or value that is not of the policy grammar |

Bounds: at most 256 statements, 1024 atoms and 256 values per atom by default.
A statement or atom past a bound is not read and the result says `truncated`.

## Fragment algebra

A fragment is a pair: whether the absent state is included, and the set of
present values. Present sets are `all`, `none`, finite or cofinite sets of
strings, or unions of closed integer intervals for numbers (scaled by 10^30,
exact), dates (milliseconds), booleans (0 and 1) and IP addresses (IPv4, then
IPv6). Complement, intersection, union, emptiness, inclusion, equivalence,
membership and a witness of every non-empty fragment are exact. Combining
two different interval families, or strings with intervals, is refused.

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

Completeness is stated per key and for the request:

| Status | When |
| --- | --- |
| `unsupported` | a construct on the key is outside the fragment, the atoms of the key mix families, a known value is not of the family, or a construct names no key |
| `incomplete` | a budget stops the enumeration (atoms per key, regions per key, keys), or the extraction was truncated |
| `complete` | otherwise |

An incomplete or unsupported key lists no regions; it is never read as a key
without regions.

## Bounds and the semantic profile

A bounded result is the unbounded result, or it says that it is not complete.
`fragmentProfile(limits)` names the versions of the three components, every
budget, the domains of the interval families, the numeric scale and the
readings above; `fragmentProfileDigest` is the RFC 8785 SHA-256 of the
profile, so a change of any of them changes the digest.
`checkFragmentProfile(profile, expectedDigest)` recomputes the digest and
reports a profile that does not parse or does not match as `invalid`. The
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
- Partitions are compared with brute force: every state the key may take lies
  in exactly one region, with the provenance computed atom by atom.

## Not done

Wildcard patterns, set operators, `IgnoreCase`, policy variables, multivalued
keys, partitions after a transition, attribution of residual conditions to
classes, binding of the profile into run manifests, and any decision about a
request.
