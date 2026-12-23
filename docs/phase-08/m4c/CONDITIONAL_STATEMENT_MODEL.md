# Conditional statements (M4c)

A verified classification of a supplied request is `CONDITIONAL` when its
decision changes with exactly one key, and that key was declared as
environmental. `REQUEST_CLASSIFICATION_MODEL.md` has the rule. This page is
about what a reader may be told of such an outcome.

## The statement

`stratovigil.conditional-statement/v0.2` is made by `conditionalStatement`
(`src/application/conditional-statement.ts`) from an exposed classification,
and only when it was verified as `CONDITIONAL`. It contains:

- the digests of the request, the snapshot, the configuration, the domains,
  the profile and the evidence about groups (null when there was none), and of
  the classification;
- the key the decision depends on;
- all assumptions;
- a fixed list of limitations, and `authorization: not-established`.

It contains no value of the key, no region, no witness, no policy and no
statement. It does not say in which states the request is allowed. The
classification has witnesses because the verifier replays them; the statement
is for readers who do not verify.

## When there is none

- The outcome is another one, or the verification failed or was inconclusive.
- Two or more keys change the decision. They may be correlated, and nothing
  declares how.
- The key is unknown, or has one known state.
- The classification is one of a history.

## Tests

An oracle evaluates concrete requests, one for each state of a small universe
of three keys, without regions or cells. A statement must exist exactly when
one declared key changes the decision and no other key does. Where a condition
was not read there may be no statement, but never a different one.

## Limits

- The dependence is a property of the model over the supplied evidence. It is
  not known whether the environment can take every state.
- It is neither a permission nor a way to obtain one, and an allowed request
  may still fail.
- `classify` and `verify-classification` print it
  ([CLASSIFICATION_COMMANDS.md](CLASSIFICATION_COMMANDS.md)).
