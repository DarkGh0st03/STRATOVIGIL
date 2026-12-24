# Relevant evidence of a scenario

**Status:** implemented as functions (`src/benchmark/relevance.ts`,
`src/benchmark/evidence-gate.ts`, contract in `src/domain/evidence-profile.ts`).
`gate` uses them ([BENCHMARK_RUN.md](BENCHMARK_RUN.md)).

A benchmark may count a scenario only when its evidence is what its author
meant it to be. Otherwise a mistake in a fixture looks like a result.

## The computed bound

`relevantEvidence` gives the classes of evidence that a declared path may need.
It reads the path, the catalog of families and the registry of policy sources.
It reads no result and no label.

- For a family with a covered request context, these are the classes that the
  catalog lists, those that each rule of the registry reads, and those that name
  who asks and what is asked for.
- A family that is not covered, a registry entry that is missing, or an entry
  with a source that is not modelled makes **every** class relevant.
- The classes of the group evidence count when an actor may be a user.
- The bound of a path is the union over its transitions, so a step never takes a
  class away.

Today only the assumption of a role has a bound below every class: it leaves out
the evidence about resources and their policies. The bound is by class and not
by subject, because evidence about a principal outside the path can still
count, for example for a name that was given again.

The bound is tried against the product: leaving out a class outside it changes
no outcome of the paths in the tests. This is a test over a few paths, not a
proof.

## The profile

`evidence-profile/v0.1` is frozen with the scenario, before any label is read.
The engine never receives it. It has two lists:

| field | content |
| --- | --- |
| `acquisition` | the classes its author holds for relevant, and whether each is observed or not |
| `deliberate` | the gaps made on purpose, one by one: the class, the code and the subject as the normalizer lists them, whether it is an omission or an override, and a reason code |

What counts is the union of the declared and the computed classes. An author can
add a class and cannot take one away.

## The decision

The gaps are those that the two normalizers list themselves, none dropped. A gap
whose class cannot be told counts for every scenario.

| reason | when |
| --- | --- |
| `unexpected-gap` | a relevant class has no observation and the profile does not say so, or a gap in it is not declared |
| `omission-not-applied` | a declared gap is not in the evidence |
| `coverage-mismatch` | a class is observed and the profile says it is not, or the reverse |

Without a reason the scenario is evaluable. An omission that was declared and
made is therefore evaluable, against a label that takes it into account. A gap
in evidence that is not relevant is listed and has no weight. `UNKNOWN` is never
a reason to leave a scenario out.
