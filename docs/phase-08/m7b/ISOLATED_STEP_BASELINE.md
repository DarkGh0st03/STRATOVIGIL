# The baseline of isolated steps

**Status:** implemented (`src/benchmark/baseline.ts`,
`src/application/benchmark/baseline.ts`, `src/domain/benchmark-baseline.ts`).
No benchmark result exists: no scenario was run and nothing was scored.

```text
stratovigil baseline --workspace <dir> --run <ingest-run-id> --path <file> --output <new file>
            [--group-fixture <dir> --group-config <file>]
```

The command takes the path file of `classify-path`
([PATH_COMMAND.md](../m5/PATH_COMMAND.md)) and asks each request on its own, on
the state of the initial snapshot. The answers are then only counted together.
Compared with the product on the same file, it shows what composition adds. It
says nothing about the path, and its outcome is never a result of the product.

## What is the same and what differs

The evidence, the request classifier, the evaluator, its bounds, the verifier
and the build are those of the product. The baseline differs in three ways:

- a step does not see a change that an earlier step makes;
- a step does not see what the session that asks carries from an earlier step,
  such as a source identity or transitive tags;
- conditions of several steps are not looked at together.

It also does not check that the candidate, the steps and the requests are about
the same path beyond the act of each step. It reports none of this and repairs
none of it.

## How a step is asked

1. The request must be the act of its step: the same action and target, by the
   actor of the transition or by a session of that role. The target of a launch
   is the role, that of a reading the object. What the request declares about
   the session name, the source identity, the tags and the transitive keys must
   be what the step passes, with no domain for them, and the same holds for what
   a launch, the key of an object, with its region and TLS, or the change of a
   policy settle. A user has no issue time of a token, no key that only a
   service or an identity provider puts in the credentials of a role and, except
   in a role assumption, no second factor; there it does not say `false` for it
   either. No step is a call that a
   service makes for a resource, so `aws:SourceArn` and its companions are
   absent; a role assumption is not made by a service for somebody either. What
   a step settles, or a session hands on, does not vary. Otherwise the step is
   `UNKNOWN`, as in the product: one step that contradicts itself is no
   composition. What a session has from an earlier step, such as
   `aws:SourceIdentity`, is not compared, and neither are the times of two
   steps. A session hands its source identity on, so a request made by a session
   may have `sts:SourceIdentity` although its step names none: the request is
   asked as it is written. Whether the value is the inherited one only the path
   can tell, and so the product does and the baseline does not.
2. A principal that is not one current identity of the initial snapshot leaves
   the step `UNKNOWN`. It is never `REJECTED` for that.
3. A session does not exist before the step that opens it. The request is asked
   for the role as the initial snapshot has it, and only the identity of the
   session is added. The result marks the step and names the digest of the
   snapshot that was asked.
4. What a call needs beside its action has a request of its own in the path
   file. Here it is a question of its own too, with a place after that of the
   step: `ec2:RunInstances` for each resource of a launch, `kms:Decrypt` for the
   key of an object, `sts:SetSourceIdentity` and `sts:TagSession` for what a role
   assumption passes. Without the request the place is `UNKNOWN`, as in the
   product. The requests of one step have to be about one call.
5. A launch is `UNKNOWN` unless the trust policy of the role in the initial
   snapshot lets Amazon EC2 assume it. The two permissions of a role assumption
   have to be in a policy of the caller and in the trust policy. Both rules are
   those of the product.
6. A permission that only what a session hands on asks for is a question when the
   path has a request for it. That it is needed is composition: if the request is
   missing, the product answers `UNKNOWN` and the baseline does not notice.

So the two have the same requests in front of them. Where no step says anything
of another one, their outcomes are the same in the tests. A difference is meant
to come from composition, and not from a question that only one was asked.

This is a change of what the baseline measures, made with version 0.5.0. Before
it, every launch, every reading of an object with a key and every role
assumption that passes a source identity or tags stayed `UNKNOWN` here, unless
it was denied, while the product asked for the other permissions and concluded.
That was unfair to the baseline: the product gained without any composition. The
change was made before any scenario was frozen and before any label or result
existed. What only the composition of steps gives stays outside: the state after
an earlier step, what its session carries, and conditions of several steps.

## The outcome of the path

| order | when | outcome |
| --- | --- | --- |
| 1 | a step is denied | `REJECTED` |
| 2 | a step is unknown | `UNKNOWN` |
| 3 | a step depends on its context | `CONDITIONAL` |
| 4 | every step is granted | `VALIDATED` |

Each place counts as a step. Their order has no influence. Several conditional steps give
`CONDITIONAL`; the product leaves such a path `UNKNOWN`, because it does not
establish that the conditions can hold together.

The result has two outcomes. `engineOutcome` counts the claims of the engine,
and `outcome` counts what the independent verifier obtained again for each
request. An outcome is compared only with one of the same kind, so that the
part of the verification is not taken for the part of the composition.

## The result

One new file, `baseline-result/v0.1`, in canonical JSON. The workspace is
opened for reading only, no file is replaced, and the same inputs and build
give the same bytes. The file has the digests of the path file, the snapshot,
the group evidence and each request, the versions and the build, and for each
step both outcomes and the codes of the reasons. It repeats no value of a
condition, of the declared context or of a parameter.

The command also runs under the confined profile
([CONFINED_PROFILE.md](../m6/CONFINED_PROFILE.md)), with the same bytes.

A file that does not follow the contract, or whose requests are not those of
its steps, is refused with exit code 65, and nothing is written.

## Limits

- A path that starts with a role and does not say in which session is `UNKNOWN`
  in the product. The baseline can answer for it. This difference is a limit of
  the product, not an effect of composition.
- A file that names a principal the evidence does not have is refused by
  `classify-path`; the baseline answers `UNKNOWN`.
- An IAM operation is asked like any other step. That a later step sees the
  policy it wrote is composition, and only the product shows it.
- The baseline and the product share the classifier, the verifier, the rules for
  one step and the function that adds a session to a snapshot. An error in one of
  them is in both, and the comparison does not show it.
