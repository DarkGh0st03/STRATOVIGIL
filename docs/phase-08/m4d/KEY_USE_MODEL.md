# Using a key: kms:Decrypt

This page says how a request for `kms:Decrypt` with one key is decided. The
engine answers for the request that is supplied, on an ARN of the form
`arn:aws:kms:region:account:key/id`. An alias, a key of another account and
any other action of AWS KMS have no verified decision.

## Who decides

[Every key has a key policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html),
and nobody can use the key unless that policy allows it.

| Source | Part |
| --- | --- |
| Policy of the key | has to allow: the caller by name, or the account, which leaves the decision to the policies of the caller. It can deny |
| Policies of the caller and of its groups | grant only when the policy of the key allows the account. They can deny |
| Boundary, session policy, SCPs, RCPs | limit and deny. RCPs do not apply to a key that AWS manages: the attribute `KeyManager` of the evidence says which one is |
| Grants of the key | not in the evidence. They can only allow |

The evidence does not hold the grants, so the request can declare that there
are none:

```json
"keyGrants": { "state": "none", "assumptionId": "no-grants" }
```

The declaration is not compared with anything, and every outcome lists it as an
assumption. On any other call it is an error.

| Case, caller and key in one account | Outcome |
| --- | --- |
| a Deny that applies | `REJECTED` |
| an Allow, no Deny | `VALIDATED`, also without the declaration: a grant only allows |
| no Allow, the key declared to have no grants | `REJECTED` |
| no Allow otherwise | `UNKNOWN`, `unmodelled-grant-source`: a grant may allow |
| the policy of the key was not observed, or the evidence says that there is none | `UNKNOWN` |

## A call that Amazon S3 makes

To download an object that a KMS key encrypts, the caller needs
[`kms:Decrypt` on the key](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html)
too. Amazon S3 makes that call with the permissions of the caller, in a
[forward access session](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_forward_access_sessions.html).
The request says so in `network`:

```json
"network": { "state": "by-amazon-s3", "assumptionId": "read-from-s3" }
```

| Key | What is known |
| --- | --- |
| `kms:CallerAccount` | the account of the caller, in every request with a key |
| `kms:ViaService` | `s3.region.amazonaws.com`, with the region of the key. In another partition than `aws` nothing |
| `aws:ViaAWSService` | `true` |
| `aws:CalledVia`, `aws:CalledViaFirst`, `aws:CalledViaLast` | nothing: to be declared |
| `aws:SourceIp` and the keys of a VPC endpoint | nothing. AWS says that such a request does not use the endpoint keys of the first one, and warns that conditions on the address may not work for calls of a service |
| `kms:EncryptionContext:aws:s3:arn` | nothing. Amazon S3 gives the ARN of the object, or that of the bucket when it uses an S3 Bucket Key: to be declared |
| the other `kms:` keys | nothing: to be declared |

No policy of a VPC endpoint of the caller takes part in such a call. The
outcome lists the declaration as an assumption. For any other action the state
is `UNKNOWN`.

## Limits

- Whether the key is enabled, and whether it encrypted the data, is not
  evaluated.
- That Amazon S3 makes the call is what the request says. Only in a history is
  it compared with a
  [request for the object](../m4c/HISTORY_CLASSIFICATION_MODEL.md#the-request-of-a-reading).
- A Deny of the key policy that names the account of the caller is denied by
  the evaluator without the statement that does it. The outcome is `UNKNOWN`,
  with `deny-not-robust`.
- The verifier rebuilds the request with code of its own. The registry and its
  sources are shared with the engine.
