# Conditions the pinned evaluator compares otherwise than IAM

Applies to `@actsecurity/iam-simulate` 0.1.214 behind the production adapter.
Adapter version 0.5.0 (`policy-grammar.ts`, issue `evaluator-condition`, since
0.3.0; the last two rows since 0.5.0).

The evaluator decides the conditions below differently from the documented IAM
semantics. Before adapter 0.3.0 a request whose decision rested on one of them
received that decision. For example, with a statement
`Deny … IpAddress { aws:SourceIp: 0.0.0.0/0 }` and the address `10.0.0.1`, the
evaluator did not apply the Deny and the request was reported as allowed.

| Comparison | What the evaluator does | IAM |
| --- | --- | --- |
| an IPv4 block with prefix `/0` and an IPv4 address | treats `/0` as `/32` | the block holds every IPv4 address |
| a single IPv6 address (no prefix) and an IPv6 address | compares the text | two spellings of one address are equal |
| `NotIpAddress` with a single address, and an address of the other family | the condition does not hold | the address is not the given one: it holds |
| a number of more than 15 significant digits, in the policy or in the request | compares binary floating point numbers | not documented to lose precision |
| `*` or `?` in a string or ARN pattern, and a value with a line break or a supplementary character | the wildcard does not match a line break; `?` does not match a supplementary character | a wildcard matches any character |
| an ARN operator and a value that does not start with `arn:` | no operator holds, the negated ones included | not documented |
| a date operator, and a value in whole digits in the policy or in the request | takes the digits for milliseconds, so a time in seconds comes before every date | [seconds since 1970](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html), `aws:EpochTime` among them |
| `Null`, and a key that is there with an empty list | the key is there | not documented |

Each of these comparisons is now **unsupported**: the evaluator is not asked
and the request is `UNKNOWN` (obligation P5). The check looks at the values of
the request. If the key is absent no value is compared, and nothing is
reported. It does not look at whether the statement would have mattered for
the decision, so it can report `UNKNOWN` where the decision would have been
right.

## A list tested without a set operator

The evaluator does not apply a statement that tests a key it knows as a list
with a plain operator. For a Deny this meant a request reported as allowed.
AWS documents no result for such a condition. The adapter does not report it;
the conclusion rules do, from version 0.4.0, for every key in their own list:
no Allow, and no Deny resting on that statement (`set-operator-missing`).

## How the list was found, and its limit

The list comes from comparing the evaluator's result for one condition with an
independent reading of the same condition, over boundary values of every
operator that reading supports: about 44,800 comparisons. The operators that
ignore case and `BinaryEquals` were not compared (`BinaryEquals` was already
unsupported). It is a finite comparison: it does not prove that no other
difference exists.

Conclusions drawn with adapter 0.2.0 or earlier are to be repeated if a policy
of the request contains one of these comparisons. The committed vectors,
fixtures and scenarios contain none.

Conclusions drawn with adapter 0.4.0 or earlier are to be repeated if a date
operator met a time in whole digits, or `Null` a key with an empty list.

Conclusions `ALLOW` drawn with conclusion rules 0.3.0 or earlier are to be
repeated if a policy tests a list with a plain operator, if the request passes
tags, a source identity or provided contexts to a role assumption, or if a
trust or resource policy uses `NotPrincipal`. No committed vector,
fixture or scenario had such an `ALLOW`. One test of the classifier did, and
its expected outcome was corrected.

The adapter version is part of every certificate. The artefacts of the
[verifier corpus](../../../test/verification/mutation-corpus/README.md) were
therefore produced again by its generator: they differ from the earlier ones
only in that version and in the digests that cover it. The expected verdicts
are unchanged.
