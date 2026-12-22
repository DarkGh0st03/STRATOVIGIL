# Classification of one supplied request

Contracts: `stratovigil.request-classification/v0.1` and
`stratovigil.classification-verification/v0.1`. Classifier 0.1.0, verifier
0.1.0.

## What it answers

The input is one supplied synthetic request, an evidence snapshot, the stored
policy documents and, optionally, declared domains for context keys. The
question is whether the decision of the policies is the same for every state
the request context may be in.

The answer is about the model. It does not say that AWS authorizes the
request, that the request would succeed, or that a configuration is safe.
Every artefact carries `authorization: not-established`. No request is
executed, and none is generated: only the supplied one is classified. A
`CONDITIONAL` outcome names the key the decision depends on. It gives no value
that would obtain access.

## States of the context

| Class | Key | States |
| --- | --- | --- |
| D | fixed by the evidence, by a documented absence or by a declared assumption | one |
| A | chosen by the caller of the operation, under a catalogue rule | the declared choice |
| V | environmental, or with a declared domain | every state of its type, or the domain |
| U | nothing is known | every state of its type |

A declared domain is an assumption with an identifier. A domain for a key that
is already determined is refused, and so is a declaration that contradicts the
evidence.

## From regions to a decision

Each key is split into regions on which every condition that names it has one
truth value ([INDEPENDENT_PARTITION_MODEL.md](INDEPENDENT_PARTITION_MODEL.md)).
A **cell** takes one region of each key. On a cell every condition of every
participating policy is constant, so one evaluation decides it.

| Decisions of the cells | Status of the engine |
| --- | --- |
| all allow | `allowed-in-every-region` |
| all deny | `denied-in-every-region` |
| both | `depends-on-context` |
| one or more not established | `unknown` |

The number of cells is bounded (`maxCells`, at most 256). Over the bound no
cell is evaluated and the status is `unknown`. A lower bound can only remove a
conclusion.

An explicit Deny that was read stands even when another source is incomplete
or another condition was not read. Every other decision needs all of them.

## Independent verification

The verifier covers `sts:AssumeRole` on a role, asked by a role or a role
session, without VPC endpoint policy, session policy or service-linked role.
From the inputs, and without the resolver, context builder, partition builder
or classifier of the engine, it rebuilds:

1. the bindings to request, snapshot, domains and semantic profile;
2. the participating policies, all of them, and the table of sources with
   what is known of each;
3. the states of every key, and the regions;
4. the cells: every combination, once, in order;
5. the decision of every cell, the statements that decide it, and for a
   denial its basis: an explicit Deny, a filter or a trust policy without an
   Allow, or no Allow in all sources together;
6. the status, the list of assumptions, and for a conclusion everything it
   leaves open: conditions that were not read and keys that were not split.

For step 5 it does not leave conditions to the evaluator. It decides each
condition by its own reading, and asks the pinned evaluator about the policies
reduced to the statements that apply, without conditions. The evaluator then
decides only actions, resources, principals and the combination of policies.
This matters: the evaluator compares some values otherwise than IAM
([EVALUATOR_CONDITION_LIMITS.md](../m2b/EVALUATOR_CONDITION_LIMITS.md)).

`FAILED`: something rebuilt differs. `INCONCLUSIVE`: something could not be
rebuilt. Shared with the engine, and trusted: the contracts, canonical
encoding, the operation catalogue and key rules, the evidence queries, the
evaluator and its adapter.

## Exposed outcome

| Classification, when `VERIFIED` | Outcome |
| --- | --- |
| allowed in every region | `VALIDATED` |
| denied in every region | `REJECTED` |
| depends on context, and exactly one environmental key decides | `CONDITIONAL` |
| anything else | `UNKNOWN` |

A key decides if two cells that differ only in it have different decisions.
With two deciding keys the outcome is `UNKNOWN`: a correlation between them
that nobody declared could make a combination impossible. With an unknown key
it is `UNKNOWN` as well: that is missing evidence, not a condition.

A classification that is not `VERIFIED` for the present inputs is exposed as
`UNKNOWN`. The engine's status stays visible as such. A stored verification
record does not replace the verification.

## Reasons

Every result that is not definite lists reasons with a code, a subject, a
source and the stage: `input`, `sources`, `context`, `regions`, `budget`, `evaluation` or
`verification`.

The reasons of a conclusion are rebuilt. Those of an `unknown` are not: such
a claim is exposed as `UNKNOWN` whatever it says, and `VERIFIED` then means
only that it is of these inputs and made by known rules. Its cells and
reasons explain the engine and are no verified finding.

## Limits

- IAM users: their group policies are not established for a request, so only
  an explicit Deny gives a conclusion, and the verifier does not cover users.
- Values are assumed to be of the type of the operator that tests them. The
  assumption is listed as `model-typed-values` when it is used.
- A key tested by operators of two types is not split.
- Operators that ignore case and policy variables are not read.
