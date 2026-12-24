# Contracts of a benchmark

**Status:** implemented as contracts (`src/domain/benchmark-scenario.ts`,
`src/domain/label-set.ts`). `bench` and `gate` read scenario sets
([BENCHMARK_RUN.md](BENCHMARK_RUN.md)), and only `score` reads labels
([BENCHMARK_SCORE.md](BENCHMARK_SCORE.md)). No scenario set and no label set
exists.

What is run and what the result should be are two files that never meet before
the run is sealed.

## Scenario and scenario set

`scenario/v0.1` names the files of one scenario by name, size and SHA-256: the
evidence bundle with its documents and its configuration, the group evidence if
there is any, and the declared paths. It also has the digest of the evidence
profile that was frozen with it. `scenario-set/v0.1` lists the scenarios, sorted
by id, by their digests.

Neither has a place for a label, an expected outcome, a reason or a difficulty,
and neither admits free text. A configuration of a run is also searched at every
depth for a field with such a name (`label`, `truth`, `rationale`, `verdict`,
`answer`, `solution` and whatever begins with `expected`, in any case and with
any separators). One such field refuses it. A scenario set is also refused when
the id, the family, the variant or a file of a scenario has a word for a result
in its name: `expected`, `label`, `truth`, `verdict`, `answer`, or one of the
four outcomes. Other words that hint at the answer, and what the documents of
the evidence say, are not looked for: its author has to avoid them.

A scenario has one path for each value that it leaves to who acts. Its outcome
is then `VALIDATED` when one path is, otherwise `CONDITIONAL` when one path is,
otherwise `REJECTED` only when all are, otherwise `UNKNOWN`. It is a statement
about the declared paths. A value nobody declared is not covered.

## Label set

`label-set/v0.1` has one label for each scenario, with the digest of the reasons,
the sources with the time they were read, and the assumptions. It names the
digest of the scenario set, the declared origin of its author and of a second
reader, and a random value of 32 bytes. Without that value, the digest of a
small set could be found by trying every combination of labels.

| origin | meaning |
| --- | --- |
| `human` | a person outside the project, as declared |
| `ai-separate-context` | an AI system without access to the project, as declared |
| `project-member` | written in the project: development data, not independent |

The contract records a declaration. It cannot show that it is true.

A label that its author or its reader has not settled is `provisional`. A
`CONDITIONAL` label may name the context key it depends on.

Only the module `scoring` works on labels, and only `application` may import
it. The boundary check refuses any other import.
