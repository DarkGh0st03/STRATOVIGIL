# Independent verification of condition partitions (M4c)

A conclusion that holds "for every value of a context key" rests on a partition: the possible states of the key are split into regions on which every condition has one truth value, and one state of each region is looked at. If a region is missing, the conclusion is wrong. This page describes the proof of such a partition and how the verifier rebuilds it without any code of the engine.

The proof is about conditions only. It says nothing about a request.

## 1. The proof

`stratovigil.condition-region-proof/v0.1` (`src/domain/condition-region-proof.ts`) contains the semantic profile, the digest of the policies, and for each key tested by a condition:

| Field | Meaning |
| --- | --- |
| `states` | the possible states: classification, whether the key may be absent, whether a multivalued key may be empty, and its values (a list, or `any`) |
| `atoms` | the conditions on the key: policy index and pointer, in document order |
| `regions` | presence, one truth value for each condition, one witness state |
| `unsplit` | instead of `regions`: the producer could not split the key, and why |

and `unread`, the conditions that were not read.

A region **is** the set of possible states with its presence and truth values. Every condition is constant on it by definition. What has to be shown is that the listed regions are exactly those that some possible state is in.

The engine writes it with `proveConditionRegions` (`src/validation/region-proof.ts`). When a bound stopped the reading of a policy, the whole policy is declared unread.

## 2. The verification

`verifyConditionRegions` (`src/verification/region-verifier.ts`):

1. recomputes the digest of the policies and compares the profile;
2. reads the policies again and requires everything it cannot read to be declared in `unread`;
3. requires one entry for each tested key, with exactly its conditions;
4. compares the possible states with those **its caller** established; the proof cannot choose them;
5. computes the regions of those states and requires the same ones: none missing, none repeated, none that no state is in, and every witness in its region.

Regions that are each valid are not a partition. Step 5 is done over all the possible states.

| Status | When |
| --- | --- |
| `FAILED` | something differs from what was rebuilt, or an unread condition is hidden |
| `INCONCLUSIVE` | the proof splits a key the verifier cannot decide, or a bound of the verifier is reached |
| `VERIFIED` | otherwise |

A proof may claim less: a condition declared unread or a key declared unsplit is accepted and returned as unknown. `VERIFIED` means that the listed regions are right and nothing is hidden, not that everything was read.

## 3. Two constructions

| Object | Engine | Verifier |
| --- | --- | --- |
| Operators | a table of names | the name is read as a grammar: set operator, type, relation, `IfExists` |
| Texts | deterministic automata, combined by product and complement, minimized | **derivatives**: after each character, what is left to match of every pattern; the combinations reached from the empty text give every truth vector |
| Numbers, dates, addresses | intersection of lists of intervals | the boundaries of all conditions in order; one point of each elementary segment is evaluated |
| Dates | the platform's parser, with a calendar check | days computed from the civil calendar |
| A finite list of values | set algebra | each value is evaluated |
| Sets of values | the combinations of cells of the value space | the vectors of single values, joined until nothing new appears |

Why the derivatives are exact: whether a text satisfies a pattern depends only on what is left of the pattern after the text. Two characters that no pattern names, and that are not a colon, leave the same thing, so one of them stands for all. There are finitely many combinations of what can be left, and all of them are visited. Bounds: 20 000 combinations, 20 million steps, 4096 truth vectors for each key; past one of them there is no answer.

Why the segments are exact: a condition changes its truth only at one of its values or at the next point of the grid.

## 4. What is shared

Domain contracts, foundation (canonical form, digests, bounded JSON), and the readings of the operators declared in the semantic profile, including its grid: 30 decimals, milliseconds. If a reading of the AWS pages is wrong, both sides are wrong in the same way, and this verification does not find it.

One more reading is shared and matters: a key tested by a number, date, address or Boolean operator is taken to have values of that type. A value of another type is in no region.

## 5. Tests

The tests decide finite universes state by state with a third, naive reading: all texts up to five characters over five symbols, a grid finer than the values, all addresses of a small network, all subsets of four values. Proofs of the engine for 400 random policies over every type are `VERIFIED`. Every kind of alteration of a proof is refused: regions omitted, repeated or invented; truth values, witnesses, states, conditions, keys, profile or policies changed; unread conditions hidden.

Writing the second reading found a defect of the first: `2026-02-30` was read as 2 March, and digits below the millisecond were dropped, which moved the boundary of a comparison. Both are unsupported from atom extraction 0.5.0. A condition run stored by an earlier version is reported as intact and not current.

## 6. Limits

- ARN patterns are decided only when every possible value is listed and has six components, exact ARNs only when every possible value is listed and is an ARN.
- `Null` on a key that may be the empty set, set operators on single-valued keys and plain operators on multivalued ones are not decided.
- A plain operator on a key known to hold a list is unread, also when the states of the key are given as single values. Each side has its own list of those keys; a key in neither is a single value unless its states say otherwise.
- The bounds of the verifier are its own: a key the engine can split may be `INCONCLUSIVE` here.
- The proof covers the states of the keys, not the decision. What a request
  gives in each region is in
  [REQUEST_CLASSIFICATION_MODEL.md](REQUEST_CLASSIFICATION_MODEL.md).
